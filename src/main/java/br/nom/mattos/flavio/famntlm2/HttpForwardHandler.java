package br.nom.mattos.flavio.famntlm2;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.Socket;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Trata requisições HTTP "normais" (GET, POST, etc. - tudo que não é CONNECT):
 * resolve o destino (direto ou via proxy do sistema), reescreve a request line
 * quando necessário, repassa headers e corpo, e faz streaming da resposta de volta
 * ao cliente. Reutiliza a conexão upstream entre requisições quando possível
 * (keep-alive) e mantém o loop rodando enquanto cliente e upstream permitirem.
 *
 * <p>Não implementa autenticação NTLM: um 407 vindo do proxy upstream é apenas
 * repassado ao cliente como qualquer outra resposta.</p>
 */
public class HttpForwardHandler implements Runnable {

    private static final Logger LOGGER = LoggerFactory.getLogger(HttpForwardHandler.class);

    private static final int CONNECT_TIMEOUT_MS = 10_000;
    private static final int RELAY_BUFFER_SIZE = 8192;

    private static final Set<String> HOP_BY_HOP_REQUEST_HEADERS = Set.of(
            "connection", "keep-alive", "proxy-connection", "transfer-encoding");

    private static final byte[] BAD_GATEWAY_RESPONSE =
            "HTTP/1.1 502 Bad Gateway\r\n\r\n".getBytes(StandardCharsets.US_ASCII);

    private final Socket clientSocket;
    private final HttpRequest initialRequest;

    private Socket upstreamSocket;
    private String upstreamConnectHost;
    private int upstreamConnectPort;

    public HttpForwardHandler(Socket clientSocket, HttpRequest initialRequest) {
        if (initialRequest.isConnect()) {
            throw new IllegalArgumentException("HttpForwardHandler não trata requisições CONNECT");
        }
        this.clientSocket = clientSocket;
        this.initialRequest = initialRequest;
    }

    @Override
    public void run() {
        String clientAddress = String.valueOf(clientSocket.getRemoteSocketAddress());
        HttpRequest currentRequest = initialRequest;
        try {
            while (currentRequest != null) {
                boolean keepClientAlive = forwardOne(currentRequest, clientAddress);
                if (!keepClientAlive) {
                    break;
                }
                currentRequest = tryParseNextRequest(clientAddress);
            }
        } finally {
            closeQuietly(clientSocket);
            closeUpstream();
        }
    }

    private HttpRequest tryParseNextRequest(String clientAddress) {
        try {
            return HttpRequestParser.parse(clientSocket.getInputStream());
        } catch (IOException e) {
            LOGGER.debug("Fim do keep-alive com o cliente {}: {}", clientAddress, e.getMessage());
            return null;
        }
    }

    /**
     * @return {@code true} se a conexão com o cliente deve continuar aberta para a próxima requisição
     */
    private boolean forwardOne(HttpRequest request, String clientAddress) {
        if (request.isConnect()) {
            LOGGER.warn("HttpForwardHandler recebeu CONNECT após o início do keep-alive; encerrando cliente={}",
                    clientAddress);
            return false;
        }

        UpstreamTarget target = resolveUpstreamTarget(request);

        try {
            ensureUpstreamConnection(target);
            sendRequest(request, target);
        } catch (IOException e) {
            LOGGER.error("Falha ao encaminhar requisição ao destino {}:{} (cliente={}, \"{}\")",
                    target.connectHost(), target.connectPort(), clientAddress, request.rawFirstLine(), e);
            closeUpstream();
            sendBadGateway(clientSocket);
            return false;
        }

        ResponseSummary response;
        try {
            response = receiveAndRelayResponse(request, clientAddress, target);
        } catch (IOException e) {
            LOGGER.error("Falha ao ler/repassar resposta de {}:{} (cliente={}, \"{}\")",
                    target.connectHost(), target.connectPort(), clientAddress, request.rawFirstLine(), e);
            closeUpstream();
            return false;
        }

        if (response.bodyCloseDelimited() || response.upstreamWantsClose()) {
            closeUpstream();
        }
        return decideClientKeepAlive(request, response);
    }

    // ---------------------------------------------------------------
    // Resolução de destino (direto vs. proxy do sistema)
    // ---------------------------------------------------------------

    private UpstreamTarget resolveUpstreamTarget(HttpRequest request) {
        URI probeUri = URI.create("http://" + formatAuthority(request.targetHost(), request.targetPort()));
        List<Proxy> proxies = ProxySelector.getDefault().select(probeUri);
        for (Proxy proxy : proxies) {
            if (proxy.type() == Proxy.Type.HTTP && proxy.address() instanceof InetSocketAddress proxyAddress) {
                return new UpstreamTarget(proxyAddress.getHostString(), proxyAddress.getPort(), true,
                        request.targetHost(), request.targetPort());
            }
        }
        return new UpstreamTarget(request.targetHost(), request.targetPort(), false,
                request.targetHost(), request.targetPort());
    }

    private void ensureUpstreamConnection(UpstreamTarget target) throws IOException {
        boolean reusable = upstreamSocket != null
                && !upstreamSocket.isClosed()
                && target.connectHost().equals(upstreamConnectHost)
                && target.connectPort() == upstreamConnectPort;

        if (reusable) {
            LOGGER.debug("Reutilizando conexão upstream {}:{}", upstreamConnectHost, upstreamConnectPort);
            return;
        }

        closeUpstream();

        Socket socket = new Socket();
        InetSocketAddress connectAddress = new InetSocketAddress(target.connectHost(), target.connectPort());
        try {
            socket.connect(connectAddress, CONNECT_TIMEOUT_MS);
        } catch (IOException e) {
            if (target.throughProxy()) {
                URI destinationUri = URI.create(
                        "http://" + formatAuthority(target.destinationHost(), target.destinationPort()));
                ProxySelector.getDefault().connectFailed(destinationUri, connectAddress, e);
            }
            throw e;
        }

        upstreamSocket = socket;
        upstreamConnectHost = target.connectHost();
        upstreamConnectPort = target.connectPort();
        LOGGER.info("Nova conexão upstream aberta: {}:{} (viaProxyDoSistema={})",
                target.connectHost(), target.connectPort(), target.throughProxy());
    }

    private void closeUpstream() {
        if (upstreamSocket != null) {
            closeQuietly(upstreamSocket);
            upstreamSocket = null;
            upstreamConnectHost = null;
            upstreamConnectPort = 0;
        }
    }

    // ---------------------------------------------------------------
    // Envio da requisição ao upstream
    // ---------------------------------------------------------------

    private void sendRequest(HttpRequest request, UpstreamTarget target) throws IOException {
        InputStream clientIn = clientSocket.getInputStream();

        String transferEncodingValue = request.firstHeader("Transfer-Encoding");
        boolean chunkedRequestBody = transferEncodingValue != null
                && transferEncodingValue.toLowerCase(Locale.ROOT).contains("chunked");

        // Como removemos Transfer-Encoding ao repassar, um corpo chunked precisa ser
        // totalmente decodificado aqui para virar um Content-Length de saída; browsers
        // praticamente nunca enviam corpo chunked em requisições, então esse caminho é raro.
        byte[] bufferedChunkedBody = chunkedRequestBody ? readChunkedBodyFully(clientIn) : null;

        Map<String, List<String>> headersToForward = filterHopByHopHeaders(request.headers());
        String requestLine = buildRequestLine(request, target);

        StringBuilder head = new StringBuilder();
        head.append(requestLine).append("\r\n");
        boolean hasHost = false;
        for (Map.Entry<String, List<String>> entry : headersToForward.entrySet()) {
            if (entry.getKey().equalsIgnoreCase("Host")) {
                hasHost = true;
            }
            for (String value : entry.getValue()) {
                head.append(entry.getKey()).append(": ").append(value).append("\r\n");
            }
        }
        if (!hasHost) {
            head.append("Host: ").append(formatAuthority(request.targetHost(), request.targetPort())).append("\r\n");
        }
        if (chunkedRequestBody) {
            head.append("Content-Length: ").append(bufferedChunkedBody.length).append("\r\n");
        }
        head.append("Connection: keep-alive\r\n");
        head.append("\r\n");

        OutputStream upstreamOut = upstreamSocket.getOutputStream();
        upstreamOut.write(head.toString().getBytes(StandardCharsets.ISO_8859_1));

        if (chunkedRequestBody) {
            upstreamOut.write(bufferedChunkedBody);
        } else {
            String contentLengthValue = request.firstHeader("Content-Length");
            if (contentLengthValue != null) {
                relayExactBytes(clientIn, upstreamOut, parseContentLength(contentLengthValue));
            }
        }
        upstreamOut.flush();
    }

    private static Map<String, List<String>> filterHopByHopHeaders(Map<String, List<String>> original) {
        Map<String, List<String>> filtered = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> entry : original.entrySet()) {
            if (!HOP_BY_HOP_REQUEST_HEADERS.contains(entry.getKey().toLowerCase(Locale.ROOT))) {
                filtered.put(entry.getKey(), entry.getValue());
            }
        }
        return filtered;
    }

    private static String buildRequestLine(HttpRequest request, UpstreamTarget target) {
        String path = originFormPath(extractRequestTarget(request));
        String requestTarget = target.throughProxy()
                ? "http://" + formatAuthority(request.targetHost(), request.targetPort()) + path
                : path;
        return request.method() + " " + requestTarget + " " + request.httpVersion();
    }

    private static String extractRequestTarget(HttpRequest request) {
        String[] parts = request.rawFirstLine().split(" ", 3);
        return parts.length >= 2 ? parts[1] : "/";
    }

    private static String originFormPath(String target) {
        if (!HttpRequestParser.isAbsoluteUrl(target)) {
            return target;
        }
        try {
            URI uri = new URI(target);
            String path = uri.getRawPath();
            if (path == null || path.isEmpty()) {
                path = "/";
            }
            String query = uri.getRawQuery();
            return query != null ? path + "?" + query : path;
        } catch (URISyntaxException e) {
            return target;
        }
    }

    // ---------------------------------------------------------------
    // Recebimento e streaming da resposta
    // ---------------------------------------------------------------

    private ResponseSummary receiveAndRelayResponse(HttpRequest request, String clientAddress, UpstreamTarget target)
            throws IOException {
        InputStream upstreamIn = upstreamSocket.getInputStream();
        OutputStream clientOut = clientSocket.getOutputStream();

        String statusLine = HttpRequestParser.readLine(upstreamIn);
        if (statusLine == null) {
            throw new IOException("Upstream " + target.connectHost() + ":" + target.connectPort()
                    + " fechou a conexão antes de enviar a resposta");
        }

        List<String> headerLines = new ArrayList<>();
        String contentLengthValue = null;
        String transferEncodingValue = null;
        boolean upstreamWantsClose = false;

        while (true) {
            String line = HttpRequestParser.readLine(upstreamIn);
            if (line == null) {
                throw new IOException("Upstream fechou a conexão no meio dos headers da resposta");
            }
            if (line.isEmpty()) {
                break;
            }
            headerLines.add(line);

            int colonIdx = line.indexOf(':');
            if (colonIdx > 0) {
                String name = line.substring(0, colonIdx).trim();
                String value = line.substring(colonIdx + 1).trim();
                if (name.equalsIgnoreCase("Content-Length")) {
                    contentLengthValue = value;
                } else if (name.equalsIgnoreCase("Transfer-Encoding")) {
                    transferEncodingValue = value;
                } else if (name.equalsIgnoreCase("Connection")) {
                    upstreamWantsClose = containsToken(value, "close");
                }
            }
        }

        StringBuilder head = new StringBuilder();
        head.append(statusLine).append("\r\n");
        for (String line : headerLines) {
            head.append(line).append("\r\n");
        }
        head.append("\r\n");
        clientOut.write(head.toString().getBytes(StandardCharsets.ISO_8859_1));
        clientOut.flush();

        int statusCode = parseStatusCode(statusLine);
        boolean hasBody = hasResponseBody(request.method(), statusCode);

        long bodyBytes = 0;
        boolean bodyCloseDelimited = false;

        if (hasBody) {
            if (transferEncodingValue != null && transferEncodingValue.toLowerCase(Locale.ROOT).contains("chunked")) {
                bodyBytes = relayChunkedBody(upstreamIn, clientOut);
            } else if (contentLengthValue != null) {
                bodyBytes = relayExactBytes(upstreamIn, clientOut, parseContentLength(contentLengthValue));
            } else {
                bodyBytes = relayUntilEof(upstreamIn, clientOut);
                bodyCloseDelimited = true;
            }
        }

        LOGGER.info("cliente={} destino={} \"{}\" -> {} ({} bytes de corpo)",
                clientAddress, target.connectHost() + ":" + target.connectPort(),
                request.rawFirstLine(), statusCode, bodyBytes);

        return new ResponseSummary(statusCode, upstreamWantsClose, bodyCloseDelimited);
    }

    private static boolean hasResponseBody(String method, int statusCode) {
        if ("HEAD".equalsIgnoreCase(method)) {
            return false;
        }
        if (statusCode / 100 == 1) {
            return false;
        }
        return statusCode != 204 && statusCode != 304;
    }

    private static int parseStatusCode(String statusLine) throws IOException {
        String[] parts = statusLine.split(" ", 3);
        if (parts.length < 2) {
            throw new IOException("Status line inválida: " + statusLine);
        }
        try {
            return Integer.parseInt(parts[1]);
        } catch (NumberFormatException e) {
            throw new IOException("Código de status inválido: " + statusLine);
        }
    }

    // ---------------------------------------------------------------
    // Keep-alive
    // ---------------------------------------------------------------

    private static boolean decideClientKeepAlive(HttpRequest request, ResponseSummary response) {
        if (response.bodyCloseDelimited() || response.upstreamWantsClose()) {
            return false;
        }
        List<String> connectionHeader = request.headers().get("Connection");
        String connectionValue = (connectionHeader == null || connectionHeader.isEmpty())
                ? null : connectionHeader.get(0);
        if (connectionValue != null) {
            if (containsToken(connectionValue, "close")) {
                return false;
            }
            if (containsToken(connectionValue, "keep-alive")) {
                return true;
            }
        }
        return !"HTTP/1.0".equalsIgnoreCase(request.httpVersion().trim());
    }

    private static boolean containsToken(String headerValue, String token) {
        for (String part : headerValue.split(",")) {
            if (part.trim().equalsIgnoreCase(token)) {
                return true;
            }
        }
        return false;
    }

    // ---------------------------------------------------------------
    // Utilitários de transporte (corpo com Content-Length, chunked, close-delimited)
    // ---------------------------------------------------------------

    private static long relayExactBytes(InputStream in, OutputStream out, long length) throws IOException {
        byte[] buffer = new byte[RELAY_BUFFER_SIZE];
        long remaining = length;
        while (remaining > 0) {
            int toRead = (int) Math.min(buffer.length, remaining);
            int read = in.read(buffer, 0, toRead);
            if (read == -1) {
                throw new IOException("Fim de stream inesperado; faltavam " + remaining + " bytes");
            }
            out.write(buffer, 0, read);
            remaining -= read;
        }
        out.flush();
        return length;
    }

    private static long relayUntilEof(InputStream in, OutputStream out) throws IOException {
        byte[] buffer = new byte[RELAY_BUFFER_SIZE];
        long total = 0;
        int read;
        while ((read = in.read(buffer)) != -1) {
            out.write(buffer, 0, read);
            total += read;
        }
        out.flush();
        return total;
    }

    private static long relayChunkedBody(InputStream in, OutputStream out) throws IOException {
        long total = 0;
        while (true) {
            String sizeLine = HttpRequestParser.readLine(in);
            if (sizeLine == null) {
                throw new IOException("Fim de stream inesperado lendo tamanho do chunk");
            }
            out.write((sizeLine + "\r\n").getBytes(StandardCharsets.ISO_8859_1));

            int chunkSize = parseChunkSize(sizeLine);
            if (chunkSize == 0) {
                String trailerLine;
                do {
                    trailerLine = HttpRequestParser.readLine(in);
                    if (trailerLine == null) {
                        throw new IOException("Fim de stream inesperado lendo trailers do chunk final");
                    }
                    out.write((trailerLine + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
                } while (!trailerLine.isEmpty());
                out.flush();
                break;
            }

            byte[] chunkData = in.readNBytes(chunkSize);
            if (chunkData.length != chunkSize) {
                throw new IOException("Fim de stream inesperado lendo dados do chunk");
            }
            out.write(chunkData);
            total += chunkData.length;

            if (HttpRequestParser.readLine(in) == null) {
                throw new IOException("Fim de stream inesperado após dados do chunk");
            }
            out.write("\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();
        }
        return total;
    }

    private static byte[] readChunkedBodyFully(InputStream in) throws IOException {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        while (true) {
            String sizeLine = HttpRequestParser.readLine(in);
            if (sizeLine == null) {
                throw new IOException("Fim de stream inesperado lendo tamanho do chunk");
            }
            int chunkSize = parseChunkSize(sizeLine);
            if (chunkSize == 0) {
                String trailerLine;
                do {
                    trailerLine = HttpRequestParser.readLine(in);
                } while (trailerLine != null && !trailerLine.isEmpty());
                break;
            }
            byte[] chunkData = in.readNBytes(chunkSize);
            if (chunkData.length != chunkSize) {
                throw new IOException("Fim de stream inesperado lendo dados do chunk");
            }
            body.write(chunkData);
            if (HttpRequestParser.readLine(in) == null) {
                throw new IOException("Fim de stream inesperado após dados do chunk");
            }
        }
        return body.toByteArray();
    }

    private static int parseChunkSize(String sizeLine) throws IOException {
        String sizeToken = sizeLine.split(";", 2)[0].trim();
        try {
            return Integer.parseInt(sizeToken, 16);
        } catch (NumberFormatException e) {
            throw new IOException("Tamanho de chunk inválido: " + sizeLine);
        }
    }

    private static long parseContentLength(String value) throws IOException {
        try {
            return Long.parseLong(value.trim());
        } catch (NumberFormatException e) {
            throw new IOException("Content-Length inválido: " + value);
        }
    }

    private static String formatAuthority(String host, int port) {
        String hostPart = host.contains(":") ? "[" + host + "]" : host;
        return hostPart + ":" + port;
    }

    private static void sendBadGateway(Socket clientSocket) {
        try {
            OutputStream out = clientSocket.getOutputStream();
            out.write(BAD_GATEWAY_RESPONSE);
            out.flush();
        } catch (IOException e) {
            LOGGER.debug("Não foi possível enviar 502 ao cliente {}", clientSocket.getRemoteSocketAddress(), e);
        }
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

    private record UpstreamTarget(String connectHost, int connectPort, boolean throughProxy,
                                   String destinationHost, int destinationPort) {
    }

    private record ResponseSummary(int statusCode, boolean upstreamWantsClose, boolean bodyCloseDelimited) {
    }
}
