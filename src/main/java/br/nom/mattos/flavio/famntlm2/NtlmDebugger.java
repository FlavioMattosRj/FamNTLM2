package br.nom.mattos.flavio.famntlm2;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

/**
 * Ferramenta CLI standalone para depurar o handshake NTLM contra um proxy corporativo
 * real, <b>sem</b> passar pelo {@link ProxyServer} local — abre sua própria conexão TCP
 * diretamente ao proxy informado em {@code --proxy}, monta e envia as três mensagens do
 * handshake (via {@link NtlmEngine}) nessa mesma conexão (a autenticação NTLM é vinculada
 * à conexão TCP, não à requisição — por isso NEGOTIATE/AUTHENTICATE precisam viajar no
 * mesmo socket), e imprime cada etapa em detalhe: o CHALLENGE recebido (flags,
 * ServerChallenge, TargetName/TargetInfo), a AUTHENTICATE enviada e o resultado final.
 *
 * <p>Uso:
 * <pre>
 * java -cp FamNTLM2.jar br.nom.mattos.flavio.famntlm2.NtlmDebugger \
 *   --proxy proxy.corp.example.com:8080 --user CORP\jdoe --pass senha \
 *   --target http://example.com [--verbose]
 * </pre>
 * {@code --pass} pode ser substituído por {@code --hash NTLMv2HashHex} (o valor de
 * {@code PassNTLMv2} do {@code cntlm.ini} — já é o NTLMv2 Hash, não a senha; nesse caso
 * o handshake sempre usa NTLMv2, já que NTLM v1/LM exigem a senha em texto claro).</p>
 */
public final class NtlmDebugger {

    private static final Logger LOGGER = LoggerFactory.getLogger(NtlmDebugger.class);
    private static final int CONNECT_TIMEOUT_MS = 10_000;

    private NtlmDebugger() {
    }

    public static void main(String[] args) {
        Args parsed;
        try {
            parsed = Args.parse(args);
        } catch (IllegalArgumentException e) {
            System.err.println("Erro: " + e.getMessage());
            System.err.println(Args.usage());
            System.exit(1);
            return;
        }

        try {
            run(parsed);
        } catch (Exception e) {
            System.err.println("Falha no handshake NTLM: " + e.getMessage());
            if (parsed.verbose()) {
                e.printStackTrace();
            }
            System.exit(1);
        } finally {
            if (parsed.password() != null) {
                Arrays.fill(parsed.password(), '\0');
            }
        }
    }

    private static void run(Args args) throws IOException, NtlmMessageException {
        probe(args.proxyHost(), args.proxyPort(), args.username(), args.domain(), args.password(),
                args.ntlmv2Hash(), args.target(), args.verbose());
    }

    /**
     * Executa o handshake NTLM completo contra {@code proxyHost:proxyPort} (NEGOTIATE →
     * CHALLENGE → AUTHENTICATE, tudo numa única conexão TCP aberta diretamente pelo
     * chamador, sem passar pelo {@link ProxyServer} local), imprimindo cada etapa como no
     * modo CLI, e devolve um {@link ProbeResult} estruturado para uso programático (ex.:
     * {@link HashValidator}).
     *
     * @param password   senha em texto claro; {@code null} se autenticando via {@code ntlmv2Hash}
     * @param ntlmv2Hash o NTLMv2 Hash (ex.: {@code PassNTLMv2} do {@code cntlm.ini}) para
     *                   autenticar sem a senha; {@code null} se autenticando via {@code password}
     * @return o {@link ProbeResult}; {@link ProbeResult#challenge()} e
     *         {@link ProbeResult#authenticateResponse()} ficam {@code null} se o servidor não
     *         devolveu 407 com um CHALLENGE NTLM na primeira resposta
     */
    public static ProbeResult probe(String proxyHost, int proxyPort, String username, String domain,
            char[] password, byte[] ntlmv2Hash, String targetUrl, boolean verbose)
            throws IOException, NtlmMessageException {
        URI target = URI.create(targetUrl);
        NtlmEngine engine = new NtlmEngine(); // NTLMv2 (prioritário) — ver NtlmEngine

        System.out.println("=== NtlmDebugger ===");
        System.out.println("Proxy:    " + proxyHost + ":" + proxyPort);
        System.out.println("Usuário:  " + (domain == null ? "" : domain + "\\") + username);
        System.out.println("Auth:     " + (ntlmv2Hash != null ? "NTLMv2 Hash (sem senha)" : "senha em texto claro"));
        System.out.println("Alvo:     " + target);
        System.out.println();

        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(proxyHost, proxyPort), CONNECT_TIMEOUT_MS);
            LOGGER.info("Conectado diretamente ao proxy {}:{} (sem passar pelo ProxyServer local)", proxyHost,
                    proxyPort);

            OutputStream out = socket.getOutputStream();
            CapturingInputStream in = new CapturingInputStream(socket.getInputStream());
            String workstation = localWorkstation();

            // Passo 1 (cliente → servidor): NEGOTIATE, carregado no Proxy-Authorization
            // da primeira requisição — só assim o proxy devolve o CHALLENGE no 407.
            byte[] negotiate = engine.buildNegotiate(domain, workstation);
            sendRequest(out, buildRequest(target, "NTLM " + engine.toBase64(negotiate)), verbose, "NEGOTIATE");

            ProxyResponse response1 = readResponse(in);
            if (verbose) {
                dumpBytes("<-- recebido (resposta ao NEGOTIATE)", in.drainCaptured());
            }
            System.out.println("--- Resposta ao NEGOTIATE ---");
            System.out.println(response1.statusLine());
            printHeaders(response1.headers());
            System.out.println();

            ProxyResponseInfo negotiateInfo = response1.toInfo();

            if (response1.statusCode() != 407) {
                System.out.println("Esperava 407 com o CHALLENGE NTLM, recebi " + response1.statusCode()
                        + " — o proxy pode não exigir autenticação ou não suportar NTLM nesse endpoint. "
                        + "Encerrando.");
                return new ProbeResult(negotiateInfo, null, null);
            }

            byte[] challengeBytes = extractNtlmChallenge(response1.headers());
            if (challengeBytes == null) {
                System.out.println("407 recebido, mas sem CHALLENGE NTLM em Proxy-Authenticate. Headers "
                        + "Proxy-Authenticate recebidos: " + response1.headers().get("Proxy-Authenticate"));
                return new ProbeResult(negotiateInfo, null, null);
            }

            // Passo 2 (servidor → cliente): decodifica e imprime o CHALLENGE.
            NtlmChallengeMessage challenge = engine.parseChallenge(challengeBytes);
            printChallenge(challenge);

            // Passo 3 (cliente → servidor): AUTHENTICATE, na MESMA conexão TCP do NEGOTIATE.
            byte[] authenticate = engine.buildAuthenticate(challenge, username, domain, password, ntlmv2Hash);
            sendRequest(out, buildRequest(target, "NTLM " + engine.toBase64(authenticate)), verbose, "AUTHENTICATE");

            ProxyResponse response2 = readResponse(in);
            if (verbose) {
                dumpBytes("<-- recebido (resposta final)", in.drainCaptured());
            }

            System.out.println("=== Resultado final ===");
            System.out.println(response2.statusLine());
            printHeaders(response2.headers());
            if (response2.body().length > 0) {
                System.out.println();
                System.out.println("Corpo: " + response2.body().length + " bytes");
            }

            return new ProbeResult(negotiateInfo, challenge, response2.toInfo());
        }
    }

    private static void printChallenge(NtlmChallengeMessage challenge) {
        System.out.println("=== CHALLENGE_MESSAGE ===");
        System.out.println("ServerChallenge: " + HexFormat.of().formatHex(challenge.serverChallenge()));
        System.out.println("TargetName:      " + challenge.targetName());
        System.out.println();

        System.out.println("Flags (0x" + String.format("%08x", NtlmFlags.encode(challenge.flags())) + "):");
        for (NtlmFlags flag : NtlmFlags.values()) {
            boolean set = challenge.flags().contains(flag);
            System.out.printf("  [%s] 0x%08x  %s%n", set ? "x" : " ", flag.mask(), flag.name());
        }
        System.out.println();

        System.out.println("TargetInfo:");
        if (challenge.targetInfo().isEmpty()) {
            System.out.println("  (ausente)");
        }
        for (MsvAvPair pair : challenge.targetInfo()) {
            System.out.println("  " + describeAvPair(pair));
        }
        System.out.println();
    }

    private static String describeAvPair(MsvAvPair pair) {
        Optional<MsvAvId> type = pair.knownType();
        if (type.isEmpty()) {
            return pair.toString();
        }
        return switch (type.get()) {
            case MsvAvNbComputerName, MsvAvNbDomainName, MsvAvDnsComputerName, MsvAvDnsDomainName, MsvAvDnsTreeName,
                    MsvAvTargetName ->
                    type.get().name() + " = \"" + new String(pair.value(), StandardCharsets.UTF_16LE) + "\"";
            case MsvAvTimestamp -> {
                long fileTime = readInt64LE(pair.value());
                yield "MsvAvTimestamp = " + NtlmCrypto.fileTimeToInstant(fileTime)
                        + " (FILETIME 0x" + Long.toHexString(fileTime) + ")";
            }
            case MsvAvFlags -> "MsvAvFlags = 0x" + String.format("%08x", readInt32LE(pair.value()));
            default -> pair.toString();
        };
    }

    private static byte[] extractNtlmChallenge(Map<String, List<String>> headers) {
        List<String> values = headers.get("Proxy-Authenticate");
        if (values == null) {
            return null;
        }
        for (String value : values) {
            if (value.regionMatches(true, 0, "NTLM ", 0, 5)) {
                String base64 = value.substring(5).trim();
                if (!base64.isEmpty()) {
                    return Base64.getDecoder().decode(base64);
                }
            }
        }
        return null;
    }

    private static byte[] buildRequest(URI target, String proxyAuthorizationValue) {
        int port = target.getPort();
        String host = target.getHost() + (port > 0 ? ":" + port : "");

        StringBuilder request = new StringBuilder();
        request.append("GET ").append(target).append(" HTTP/1.1\r\n");
        request.append("Host: ").append(host).append("\r\n");
        request.append("Proxy-Connection: keep-alive\r\n");
        request.append("Proxy-Authorization: ").append(proxyAuthorizationValue).append("\r\n");
        request.append("\r\n");
        return request.toString().getBytes(StandardCharsets.US_ASCII);
    }

    private static void sendRequest(OutputStream out, byte[] request, boolean verbose, String label)
            throws IOException {
        if (verbose) {
            dumpBytes("--> enviado (" + label + ")", request);
        }
        out.write(request);
        out.flush();
    }

    private static ProxyResponse readResponse(InputStream in) throws IOException {
        String statusLine = HttpRequestParser.readLine(in);
        if (statusLine == null) {
            throw new IOException("Proxy fechou a conexão antes de responder");
        }

        Map<String, List<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        String line;
        while ((line = HttpRequestParser.readLine(in)) != null && !line.isEmpty()) {
            int colon = line.indexOf(':');
            if (colon < 0) {
                continue;
            }
            String name = line.substring(0, colon).trim();
            String value = line.substring(colon + 1).trim();
            headers.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
        }

        byte[] body = readBody(in, headers);
        return new ProxyResponse(parseStatusCode(statusLine), statusLine, headers, body);
    }

    private static byte[] readBody(InputStream in, Map<String, List<String>> headers) throws IOException {
        List<String> transferEncoding = headers.get("Transfer-Encoding");
        if (transferEncoding != null
                && transferEncoding.stream().anyMatch(v -> v.toLowerCase(Locale.ROOT).contains("chunked"))) {
            return readChunkedBody(in);
        }
        List<String> contentLength = headers.get("Content-Length");
        if (contentLength != null && !contentLength.isEmpty()) {
            try {
                return in.readNBytes(Integer.parseInt(contentLength.get(0).trim()));
            } catch (NumberFormatException e) {
                return new byte[0];
            }
        }
        return new byte[0];
    }

    private static byte[] readChunkedBody(InputStream in) throws IOException {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        while (true) {
            String sizeLine = HttpRequestParser.readLine(in);
            if (sizeLine == null) {
                break;
            }
            int semicolon = sizeLine.indexOf(';');
            String sizeHex = (semicolon >= 0 ? sizeLine.substring(0, semicolon) : sizeLine).trim();
            int size;
            try {
                size = Integer.parseInt(sizeHex, 16);
            } catch (NumberFormatException e) {
                break;
            }
            if (size == 0) {
                HttpRequestParser.readLine(in); // CRLF final (sem trailers)
                break;
            }
            body.writeBytes(in.readNBytes(size));
            HttpRequestParser.readLine(in); // CRLF após o chunk
        }
        return body.toByteArray();
    }

    private static int parseStatusCode(String statusLine) throws IOException {
        String[] parts = statusLine.split(" ", 3);
        if (parts.length < 2) {
            throw new IOException("Status line inválida do proxy: " + statusLine);
        }
        try {
            return Integer.parseInt(parts[1]);
        } catch (NumberFormatException e) {
            throw new IOException("Código de status inválido do proxy: " + statusLine);
        }
    }

    private static void printHeaders(Map<String, List<String>> headers) {
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            for (String value : entry.getValue()) {
                System.out.println(entry.getKey() + ": " + value);
            }
        }
    }

    /** Dump hex+ascii de 16 bytes por linha (offset, hex, ascii — nos moldes do Wireshark), usado em {@code --verbose}. */
    private static void dumpBytes(String label, byte[] data) {
        System.out.println(label + " (" + data.length + " bytes)");
        HexFormat hex = HexFormat.of();
        for (int offset = 0; offset < data.length; offset += 16) {
            int end = Math.min(offset + 16, data.length);
            StringBuilder line = new StringBuilder();
            line.append(String.format("%04x  ", offset));
            for (int i = offset; i < offset + 16; i++) {
                line.append(i < end ? hex.toHexDigits(data[i]) : "  ").append(' ');
                if (i - offset == 7) {
                    line.append(' ');
                }
            }
            line.append(' ');
            for (int i = offset; i < end; i++) {
                char c = (char) (data[i] & 0xFF);
                line.append(c >= 0x20 && c < 0x7F ? c : '.');
            }
            System.out.println(line);
        }
        System.out.println();
    }

    private static long readInt64LE(byte[] data) {
        long value = 0;
        int len = Math.min(8, data.length);
        for (int i = len - 1; i >= 0; i--) {
            value = (value << 8) | (data[i] & 0xFFL);
        }
        return value;
    }

    private static int readInt32LE(byte[] data) {
        int value = 0;
        int len = Math.min(4, data.length);
        for (int i = len - 1; i >= 0; i--) {
            value = (value << 8) | (data[i] & 0xFF);
        }
        return value;
    }

    private static String localWorkstation() {
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (UnknownHostException e) {
            return null;
        }
    }

    /** {@link InputStream} que guarda uma cópia de todo byte lido, para o dump {@code --verbose}. */
    private static final class CapturingInputStream extends FilterInputStream {
        private final ByteArrayOutputStream captured = new ByteArrayOutputStream();

        CapturingInputStream(InputStream in) {
            super(in);
        }

        @Override
        public int read() throws IOException {
            int b = super.read();
            if (b != -1) {
                captured.write(b);
            }
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            int n = super.read(b, off, len);
            if (n > 0) {
                captured.write(b, off, n);
            }
            return n;
        }

        byte[] drainCaptured() {
            byte[] bytes = captured.toByteArray();
            captured.reset();
            return bytes;
        }
    }

    private record ProxyResponse(int statusCode, String statusLine, Map<String, List<String>> headers, byte[] body) {
        ProxyResponseInfo toInfo() {
            return new ProxyResponseInfo(statusCode, statusLine, headers);
        }
    }

    /** Resultado de {@link #probe}: status/headers da resposta ao NEGOTIATE e (se recebida) ao AUTHENTICATE. */
    public record ProxyResponseInfo(int statusCode, String statusLine, Map<String, List<String>> headers) {
    }

    /**
     * Resultado estruturado de {@link #probe}, para uso programático (ex.: {@link HashValidator}).
     * {@code challenge} e {@code authenticateResponse} ficam {@code null} quando o servidor não
     * devolveu 407 com um CHALLENGE NTLM válido em resposta ao NEGOTIATE — nesse caso só
     * {@code negotiateResponse} está preenchido.
     */
    public record ProbeResult(ProxyResponseInfo negotiateResponse, NtlmChallengeMessage challenge,
            ProxyResponseInfo authenticateResponse) {

        /** @return {@code true} se o AUTHENTICATE foi enviado e a resposta final foi 2xx. */
        public boolean succeeded() {
            return authenticateResponse != null && authenticateResponse.statusCode() / 100 == 2;
        }
    }

    private record Args(String proxyHost, int proxyPort, String username, String domain, char[] password,
            byte[] ntlmv2Hash, String target, boolean verbose) {

        static Args parse(String[] args) {
            String proxy = requireArg(args, "--proxy");
            String user = requireArg(args, "--user");
            String pass = extractArgValue(args, "--pass");
            String hash = extractArgValue(args, "--hash");
            String target = requireArg(args, "--target");
            boolean verbose = hasFlag(args, "--verbose");

            if ((pass == null) == (hash == null)) {
                throw new IllegalArgumentException("Informe exatamente um de --pass ou --hash");
            }

            int colonIdx = proxy.lastIndexOf(':');
            if (colonIdx <= 0 || colonIdx == proxy.length() - 1) {
                throw new IllegalArgumentException("--proxy deve estar no formato host:porta: \"" + proxy + "\"");
            }
            String proxyHost = proxy.substring(0, colonIdx);
            int proxyPort;
            try {
                proxyPort = Integer.parseInt(proxy.substring(colonIdx + 1));
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Porta inválida em --proxy: \"" + proxy + "\"");
            }

            int backslashIdx = user.indexOf('\\');
            String domain = backslashIdx > 0 ? user.substring(0, backslashIdx) : null;
            String username = backslashIdx > 0 ? user.substring(backslashIdx + 1) : user;

            return new Args(proxyHost, proxyPort, username, domain,
                    pass == null ? null : pass.toCharArray(),
                    hash == null ? null : HexFormat.of().parseHex(hash),
                    target, verbose);
        }

        private static String requireArg(String[] args, String flag) {
            String value = extractArgValue(args, flag);
            if (value == null) {
                throw new IllegalArgumentException("Argumento obrigatório ausente: " + flag);
            }
            return value;
        }

        private static String extractArgValue(String[] args, String flag) {
            for (int i = 0; i < args.length - 1; i++) {
                if (flag.equals(args[i])) {
                    return args[i + 1];
                }
            }
            return null;
        }

        private static boolean hasFlag(String[] args, String flag) {
            for (String arg : args) {
                if (flag.equals(arg)) {
                    return true;
                }
            }
            return false;
        }

        static String usage() {
            return "Uso: NtlmDebugger --proxy host:porta --user [DOMAIN\\]usuario (--pass senha | --hash "
                    + "NTLMv2HashHex) --target http://host[:porta] [--verbose]";
        }
    }
}
