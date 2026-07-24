package br.nom.mattos.flavio.famntlm2;

import java.io.IOException;
import java.io.OutputStream;
import java.net.Socket;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;

/**
 * Endpoint interno de debug: {@code GET http://localhost:3128/cntlm-status}
 * (ou {@code 127.0.0.1}/{@code ::1}) responde diretamente, sem encaminhar a
 * nenhum destino, com um JSON contendo uptime, conexões ativas, o proxy upstream
 * configurado e o modo de autenticação em uso.
 */
final class StatusEndpoint {

    private static final String STATUS_PATH = "/cntlm-status";

    private StatusEndpoint() {
    }

    static boolean matches(HttpRequest request) {
        return "GET".equalsIgnoreCase(request.method())
                && isLoopback(request.targetHost())
                && STATUS_PATH.equals(extractPath(request));
    }

    static void respond(Socket clientSocket, ProxyRuntimeContext context) throws IOException {
        String json = buildJson(context);
        byte[] body = json.getBytes(StandardCharsets.UTF_8);

        String head = "HTTP/1.1 200 OK\r\n"
                + "Content-Type: application/json; charset=utf-8\r\n"
                + "Content-Length: " + body.length + "\r\n"
                + "Connection: close\r\n"
                + "\r\n";

        OutputStream out = clientSocket.getOutputStream();
        out.write(head.getBytes(StandardCharsets.US_ASCII));
        out.write(body);
        out.flush();
    }

    private static boolean isLoopback(String host) {
        return "localhost".equalsIgnoreCase(host) || "127.0.0.1".equals(host) || "::1".equals(host);
    }

    private static String extractPath(HttpRequest request) {
        String[] parts = request.rawFirstLine().split(" ", 3);
        String target = parts.length >= 2 ? parts[1] : "/";

        if (HttpRequestParser.isAbsoluteUrl(target)) {
            try {
                URI uri = new URI(target);
                String path = uri.getRawPath();
                return (path == null || path.isEmpty()) ? "/" : path;
            } catch (URISyntaxException e) {
                return target;
            }
        }
        int queryIdx = target.indexOf('?');
        return queryIdx >= 0 ? target.substring(0, queryIdx) : target;
    }

    private static String buildJson(ProxyRuntimeContext context) {
        long uptimeSeconds = context.status().uptime().toSeconds();
        int activeConnections = context.status().activeConnections();

        return "{\n"
                + "  \"uptimeSeconds\": " + uptimeSeconds + ",\n"
                + "  \"activeConnections\": " + activeConnections + ",\n"
                + "  \"upstreamProxy\": " + quote(context.describePrimaryUpstreamProxy()) + ",\n"
                + "  \"authMode\": " + quote(context.describeAuthMode()) + "\n"
                + "}\n";
    }

    private static String quote(String value) {
        return "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }
}
