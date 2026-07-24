package br.nom.mattos.flavio.famntlm2;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class StatusEndpointTest {

    @Test
    void casaComGetParaCntlmStatusEmHostLoopback() {
        assertTrue(StatusEndpoint.matches(requestFor("GET", "http://localhost:3128/cntlm-status")));
        assertTrue(StatusEndpoint.matches(requestFor("GET", "http://127.0.0.1:3128/cntlm-status")));
    }

    @Test
    void naoCasaQuandoMetodoNaoEhGet() {
        assertFalse(StatusEndpoint.matches(requestFor("POST", "http://localhost:3128/cntlm-status")));
    }

    @Test
    void naoCasaQuandoHostNaoEhLoopback() {
        assertFalse(StatusEndpoint.matches(requestFor("GET", "http://www.exemplo.com/cntlm-status")));
    }

    @Test
    void naoCasaQuandoPathEhDiferente() {
        assertFalse(StatusEndpoint.matches(requestFor("GET", "http://localhost:3128/outra-rota")));
    }

    @Test
    void casaComFormaOrigemEHostHeaderLoopback() throws IOException {
        HttpRequest request = HttpRequestParser.parse(new ByteArrayInputStream(
                "GET /cntlm-status HTTP/1.1\r\nHost: 127.0.0.1:3128\r\n\r\n".getBytes(StandardCharsets.US_ASCII)));

        assertTrue(StatusEndpoint.matches(request));
    }

    @Test
    void respondEscreveJsonComOsCamposEsperados() throws Exception {
        ProxyRuntimeContext context = ProxyRuntimeContext.direct(3128);
        context.status().connectionOpened();

        try (ServerSocket listener = new ServerSocket(0)) {
            Socket[] accepted = new Socket[1];
            Thread acceptThread = new Thread(() -> {
                try {
                    accepted[0] = listener.accept();
                } catch (IOException ignored) {
                }
            });
            acceptThread.start();

            try (Socket testClient = new Socket("127.0.0.1", listener.getLocalPort())) {
                acceptThread.join(2000);

                StatusEndpoint.respond(accepted[0], context);
                accepted[0].close();

                String response = new String(testClient.getInputStream().readAllBytes(), StandardCharsets.US_ASCII);

                assertTrue(response.startsWith("HTTP/1.1 200 OK"), response);
                assertTrue(response.contains("Content-Type: application/json"), response);
                assertTrue(response.contains("\"uptimeSeconds\":"), response);
                assertTrue(response.contains("\"activeConnections\": 1"), response);
                assertTrue(response.contains("\"upstreamProxy\": \"direto"), response);
                assertTrue(response.contains("\"authMode\": \"nenhuma"), response);
            }
        }
    }

    private static HttpRequest requestFor(String method, String absoluteUrl) {
        try {
            String raw = method + " " + absoluteUrl + " HTTP/1.1\r\n\r\n";
            return HttpRequestParser.parse(new ByteArrayInputStream(raw.getBytes(StandardCharsets.US_ASCII)));
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }
}
