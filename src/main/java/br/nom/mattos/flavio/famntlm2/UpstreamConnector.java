package br.nom.mattos.flavio.famntlm2;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Decide como abrir uma conexão TCP com um destino: diretamente ou através de um
 * dos proxies configurados no {@link CntlmConfig} (com failover para o próximo da
 * lista se o atual falhar), respeitando os padrões {@code NoProxy} (glob/wildcard),
 * que sempre forçam conexão direta.
 *
 * <p>Também sabe montar o header {@code Proxy-Authorization: Basic} (placeholder —
 * a autenticação NTLM real ainda não está implementada, conforme a Fase 1) e
 * negociar o handshake {@code CONNECT} com um proxy upstream para túneis HTTPS.</p>
 */
public final class UpstreamConnector {

    private static final Logger LOGGER = LoggerFactory.getLogger(UpstreamConnector.class);

    private static final int CONNECT_TIMEOUT_MS = 10_000;

    private static final CntlmConfig EMPTY_CONFIG = new CntlmConfig(
            null, null, null, List.of(), List.of(), List.of(), null, null, null, null, null, null, null, null, null,
            List.of());

    private final CntlmConfig config;
    private final CredentialStore credentials;
    private final List<Pattern> noProxyPatterns;

    public UpstreamConnector(CntlmConfig config, CredentialStore credentials) {
        this.config = Objects.requireNonNull(config, "config");
        this.credentials = credentials;
        this.noProxyPatterns = config.noProxyPatterns().stream().map(UpstreamConnector::compileGlob).toList();
    }

    /** Conector "modo Fase 1": sem proxies configurados, sem credenciais — sempre conexão direta. */
    public static UpstreamConnector direct() {
        return new UpstreamConnector(EMPTY_CONFIG, null);
    }

    public boolean isNoProxy(String host) {
        for (Pattern pattern : noProxyPatterns) {
            if (pattern.matcher(host).matches()) {
                return true;
            }
        }
        return false;
    }

    /**
     * Abre uma conexão TCP para {@code targetHost:targetPort}: direto se o host bater
     * com algum padrão {@code NoProxy} ou não houver proxies configurados; senão tenta
     * cada proxy da lista do {@code cntlm.ini}, em ordem, até um conectar (failover).
     */
    public UpstreamConnection connect(String targetHost, int targetPort) throws IOException {
        if (isNoProxy(targetHost)) {
            Socket socket = openSocket(targetHost, targetPort);
            LOGGER.info("Conexão direta (NoProxy) para {}:{}", targetHost, targetPort);
            return new UpstreamConnection(socket, null);
        }

        List<CntlmConfig.HostPort> proxies = config.proxies();
        if (proxies.isEmpty()) {
            Socket socket = openSocket(targetHost, targetPort);
            LOGGER.info("Nenhum proxy configurado no cntlm.ini; conexão direta para {}:{}", targetHost, targetPort);
            return new UpstreamConnection(socket, null);
        }

        IOException lastFailure = null;
        for (CntlmConfig.HostPort proxy : proxies) {
            try {
                Socket socket = openSocket(proxy.host(), proxy.port());
                LOGGER.info("Conectado via proxy {}:{} (destino {}:{})",
                        proxy.host(), proxy.port(), targetHost, targetPort);
                return new UpstreamConnection(socket, proxy);
            } catch (IOException e) {
                LOGGER.warn("Proxy {}:{} indisponível ({}), tentando o próximo da lista (se houver)",
                        proxy.host(), proxy.port(), e.getMessage());
                lastFailure = e;
            }
        }
        throw new IOException("Nenhum dos " + proxies.size() + " proxies configurados no cntlm.ini respondeu para "
                + targetHost + ":" + targetPort, lastFailure);
    }

    /**
     * Igual a {@link #connect}, mas para túneis CONNECT: se a conexão for via proxy,
     * negocia o handshake {@code CONNECT} (com {@code Proxy-Authorization} quando
     * disponível) e valida que o proxy respondeu 2xx antes de liberar o túnel.
     *
     * @throws ProxyConnectRejectedException se o proxy upstream recusar o CONNECT
     *         (ex.: 407 — sem NTLM implementado ainda, o chamador deve repassar essa
     *         recusa ao cliente original, e não fingir que o túnel foi estabelecido)
     */
    public UpstreamConnection connectTunnel(String targetHost, int targetPort) throws IOException {
        UpstreamConnection connection = connect(targetHost, targetPort);
        if (connection.isDirect()) {
            return connection;
        }

        Socket proxySocket = connection.socket();
        try {
            String authority = formatAuthority(targetHost, targetPort);
            StringBuilder request = new StringBuilder();
            request.append("CONNECT ").append(authority).append(" HTTP/1.1\r\n");
            request.append("Host: ").append(authority).append("\r\n");
            String authHeader = buildProxyAuthorizationHeaderValue();
            if (authHeader != null) {
                request.append("Proxy-Authorization: ").append(authHeader).append("\r\n");
            }
            request.append("Proxy-Connection: keep-alive\r\n");
            request.append("\r\n");

            OutputStream out = proxySocket.getOutputStream();
            out.write(request.toString().getBytes(StandardCharsets.US_ASCII));
            out.flush();

            InputStream in = proxySocket.getInputStream();
            String statusLine = HttpRequestParser.readLine(in);
            if (statusLine == null) {
                throw new IOException("Proxy " + connection.proxy().host() + ":" + connection.proxy().port()
                        + " fechou a conexão antes de responder ao CONNECT");
            }
            String line;
            while ((line = HttpRequestParser.readLine(in)) != null && !line.isEmpty()) {
                // descarta headers da resposta do CONNECT (ex.: Proxy-Authenticate em caso de 407)
            }

            int statusCode = parseStatusCode(statusLine);
            if (statusCode < 200 || statusCode >= 300) {
                throw new ProxyConnectRejectedException(connection.proxy(), statusLine, statusCode);
            }

            LOGGER.info("Túnel CONNECT estabelecido via proxy {}:{} (destino {}:{})",
                    connection.proxy().host(), connection.proxy().port(), targetHost, targetPort);
            return connection;
        } catch (IOException e) {
            closeQuietly(proxySocket);
            throw e;
        }
    }

    /**
     * @return valor pronto para o header {@code Proxy-Authorization} (ex.:
     *         {@code "Basic dXNlcjpzZW5oYQ=="}), ou {@code null} se não houver
     *         credenciais ou se só houver hash NTLM (sem senha em texto claro —
     *         Basic exige a senha em claro; NTLM real fica para uma fase futura).
     */
    public String buildProxyAuthorizationHeaderValue() {
        if (credentials == null) {
            return null;
        }
        char[] password = credentials.getPassword();
        if (password == null) {
            LOGGER.debug("Sem senha em texto claro disponível (hash-only); Proxy-Authorization Basic não pode ser "
                    + "gerado ainda (autenticação NTLM real será implementada em fase futura)");
            return null;
        }
        try {
            String user = (credentials.getDomain() != null && !credentials.getDomain().isBlank())
                    ? credentials.getDomain() + "\\" + credentials.getUsername()
                    : credentials.getUsername();
            byte[] userBytes = (user + ":").getBytes(StandardCharsets.UTF_8);
            byte[] passwordBytes = charsToUtf8Bytes(password);
            byte[] combined = new byte[userBytes.length + passwordBytes.length];
            try {
                System.arraycopy(userBytes, 0, combined, 0, userBytes.length);
                System.arraycopy(passwordBytes, 0, combined, userBytes.length, passwordBytes.length);
                return "Basic " + Base64.getEncoder().encodeToString(combined);
            } finally {
                Arrays.fill(combined, (byte) 0);
                Arrays.fill(passwordBytes, (byte) 0);
            }
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private static byte[] charsToUtf8Bytes(char[] chars) {
        ByteBuffer byteBuffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        byte[] bytes = new byte[byteBuffer.remaining()];
        byteBuffer.get(bytes);
        if (byteBuffer.hasArray()) {
            Arrays.fill(byteBuffer.array(), (byte) 0);
        }
        return bytes;
    }

    private static Socket openSocket(String host, int port) throws IOException {
        Socket socket = new Socket();
        socket.connect(new InetSocketAddress(host, port), CONNECT_TIMEOUT_MS);
        return socket;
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

    private static String formatAuthority(String host, int port) {
        String hostPart = host.contains(":") ? "[" + host + "]" : host;
        return hostPart + ":" + port;
    }

    private static void closeQuietly(Socket socket) {
        try {
            if (!socket.isClosed()) {
                socket.close();
            }
        } catch (IOException e) {
            LOGGER.debug("Erro ao fechar socket {}", socket, e);
        }
    }

    private static Pattern compileGlob(String glob) {
        StringBuilder regex = new StringBuilder("^");
        for (int i = 0; i < glob.length(); i++) {
            char c = glob.charAt(i);
            switch (c) {
                case '*' -> regex.append(".*");
                case '?' -> regex.append('.');
                case '.', '\\', '+', '^', '$', '|', '(', ')', '[', ']', '{', '}' -> regex.append('\\').append(c);
                default -> regex.append(c);
            }
        }
        regex.append('$');
        return Pattern.compile(regex.toString(), Pattern.CASE_INSENSITIVE);
    }

    /** Resultado de {@link #connect}/{@link #connectTunnel}: o socket já conectado e, se houver, o proxy usado. */
    public record UpstreamConnection(Socket socket, CntlmConfig.HostPort proxy) {
        public boolean isDirect() {
            return proxy == null;
        }
    }

    /** Lançada quando o proxy upstream recusa o CONNECT (ex.: 407 — sem NTLM ainda). */
    public static final class ProxyConnectRejectedException extends IOException {
        private final CntlmConfig.HostPort proxy;
        private final String statusLine;
        private final int statusCode;

        public ProxyConnectRejectedException(CntlmConfig.HostPort proxy, String statusLine, int statusCode) {
            super("Proxy " + proxy.host() + ":" + proxy.port() + " recusou o CONNECT: " + statusLine);
            this.proxy = proxy;
            this.statusLine = statusLine;
            this.statusCode = statusCode;
        }

        public CntlmConfig.HostPort proxy() {
            return proxy;
        }

        public String statusLine() {
            return statusLine;
        }

        public int statusCode() {
            return statusCode;
        }
    }
}
