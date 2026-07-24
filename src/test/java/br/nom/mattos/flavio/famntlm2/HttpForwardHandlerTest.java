package br.nom.mattos.flavio.famntlm2;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Testes ponta a ponta com sockets reais: um servidor de origem falso recebe as
 * requisições encaminhadas pelo HttpForwardHandler e responde com respostas roteirizadas.
 */
class HttpForwardHandlerTest {

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void encaminhaDiretoReescrevePathERemoveHeadersHopByHop() throws Exception {
        StringBuilder receivedRequest = new StringBuilder();
        try (ServerSocket originServer = new ServerSocket(0)) {
            int originPort = originServer.getLocalPort();
            Thread originThread = new Thread(() -> {
                try (Socket accepted = originServer.accept()) {
                    receivedRequest.append(readRequestHead(accepted.getInputStream()));
                    String body = "conteudo-de-teste";
                    String response = "HTTP/1.1 200 OK\r\n"
                            + "Content-Length: " + body.length() + "\r\n"
                            + "Connection: close\r\n"
                            + "\r\n" + body;
                    accepted.getOutputStream().write(response.getBytes(StandardCharsets.US_ASCII));
                    accepted.getOutputStream().flush();
                } catch (IOException ignored) {
                }
            });
            originThread.start();

            try (ClientHarness client = ClientHarness.connect()) {
                String requestFromBrowser = "GET http://127.0.0.1:" + originPort + "/caminho?x=1 HTTP/1.1\r\n"
                        + "Host: 127.0.0.1:" + originPort + "\r\n"
                        + "Connection: keep-alive\r\n"
                        + "Proxy-Connection: keep-alive\r\n"
                        + "User-Agent: teste\r\n"
                        + "\r\n";
                client.testClientSocket.getOutputStream()
                        .write(requestFromBrowser.getBytes(StandardCharsets.US_ASCII));
                client.testClientSocket.getOutputStream().flush();

                HttpRequest request = HttpRequestParser.parse(client.handlerClientSocket.getInputStream());
                Thread handlerThread = new Thread(
                        new HttpForwardHandler(client.handlerClientSocket, request, UpstreamConnector.direct()));
                handlerThread.start();

                String response = readAll(client.testClientSocket.getInputStream());
                assertTrue(response.startsWith("HTTP/1.1 200 OK"), "resposta: " + response);
                assertTrue(response.endsWith("conteudo-de-teste"), "resposta: " + response);

                handlerThread.join(5000);
                assertFalse(handlerThread.isAlive());
            }

            originThread.join(5000);
        }

        String requestHead = receivedRequest.toString();
        assertTrue(requestHead.startsWith("GET /caminho?x=1 HTTP/1.1"),
                "request line não foi reescrita para forma relativa: " + requestHead);
        assertFalse(requestHead.toLowerCase().contains("proxy-connection"),
                "Proxy-Connection não deveria ter sido repassado: " + requestHead);
        long connectionHeaderCount = requestHead.lines()
                .filter(line -> line.toLowerCase().startsWith("connection:"))
                .count();
        assertEquals(1, connectionHeaderCount,
                "deveria haver exatamente um header Connection (o do cliente descartado, "
                        + "substituído pelo do próprio handler): " + requestHead);
        assertTrue(requestHead.toLowerCase().contains("connection: keep-alive"),
                "handler deveria enviar seu próprio Connection: keep-alive ao upstream: " + requestHead);
        assertTrue(requestHead.contains("User-Agent: teste"));
        assertFalse(requestHead.toLowerCase().contains("proxy-authorization"),
                "conexão direta não deveria ter Proxy-Authorization: " + requestHead);
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void reutilizaConexaoUpstreamEntreDuasRequisicoesKeepAlive() throws Exception {
        AtomicInteger acceptCount = new AtomicInteger();
        try (ServerSocket originServer = new ServerSocket(0)) {
            int originPort = originServer.getLocalPort();
            Thread originThread = new Thread(() -> {
                try (Socket accepted = originServer.accept()) {
                    acceptCount.incrementAndGet();
                    for (int i = 0; i < 2; i++) {
                        String reqLine = readRequestHead(accepted.getInputStream());
                        if (reqLine.isEmpty()) {
                            break;
                        }
                        String body = "resposta-" + i;
                        String response = "HTTP/1.1 200 OK\r\n"
                                + "Content-Length: " + body.length() + "\r\n"
                                + "\r\n" + body;
                        accepted.getOutputStream().write(response.getBytes(StandardCharsets.US_ASCII));
                        accepted.getOutputStream().flush();
                    }
                } catch (IOException ignored) {
                }
            });
            originThread.start();

            try (ClientHarness client = ClientHarness.connect()) {
                for (int i = 0; i < 2; i++) {
                    String requestFromBrowser = "GET /recurso" + i + " HTTP/1.1\r\n"
                            + "Host: 127.0.0.1:" + originPort + "\r\n"
                            + "\r\n";
                    client.testClientSocket.getOutputStream()
                            .write(requestFromBrowser.getBytes(StandardCharsets.US_ASCII));
                    client.testClientSocket.getOutputStream().flush();
                }

                HttpRequest firstRequest = HttpRequestParser.parse(client.handlerClientSocket.getInputStream());
                Thread handlerThread = new Thread(
                        new HttpForwardHandler(client.handlerClientSocket, firstRequest, UpstreamConnector.direct()));
                handlerThread.start();

                InputStream clientIn = client.testClientSocket.getInputStream();
                assertEquals("resposta-0", readHttpBody(clientIn));
                assertEquals("resposta-1", readHttpBody(clientIn));

                client.testClientSocket.close();
                handlerThread.join(5000);
            }
            originThread.join(5000);
        }

        assertEquals(1, acceptCount.get(), "upstream deveria ter aceitado apenas uma conexão (reuso via keep-alive)");
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void encaminhaViaProxyDoIniComFormaAbsolutaAuthBasicERepassa407() throws Exception {
        StringBuilder receivedRequest = new StringBuilder();
        try (ServerSocket fakeProxy = new ServerSocket(0)) {
            int proxyPort = fakeProxy.getLocalPort();

            Thread proxyThread = new Thread(() -> {
                try (Socket accepted = fakeProxy.accept()) {
                    receivedRequest.append(readRequestHead(accepted.getInputStream()));
                    String response = "HTTP/1.1 407 Proxy Authentication Required\r\n"
                            + "Proxy-Authenticate: NTLM\r\n"
                            + "Content-Length: 0\r\n"
                            + "\r\n";
                    accepted.getOutputStream().write(response.getBytes(StandardCharsets.US_ASCII));
                    accepted.getOutputStream().flush();
                } catch (IOException ignored) {
                }
            });
            proxyThread.start();

            CntlmConfig config = CntlmConfig.from(
                    IniParser.parse(new StringReader("Proxy 127.0.0.1:" + proxyPort + "\n")));
            CredentialStore credentials = CredentialStore.resolve(
                    new String[] { "--user", "CORP\\jdoe", "--pass", "segredo123" }, null, Map.of());
            UpstreamConnector connector = new UpstreamConnector(config, credentials);

            try (ClientHarness client = ClientHarness.connect()) {
                String requestFromBrowser = "GET http://www.exemplo.com/pagina HTTP/1.1\r\n"
                        + "Host: www.exemplo.com\r\n"
                        + "\r\n";
                client.testClientSocket.getOutputStream()
                        .write(requestFromBrowser.getBytes(StandardCharsets.US_ASCII));
                client.testClientSocket.getOutputStream().flush();

                HttpRequest request = HttpRequestParser.parse(client.handlerClientSocket.getInputStream());
                Thread handlerThread = new Thread(
                        new HttpForwardHandler(client.handlerClientSocket, request, connector));
                handlerThread.start();

                String response = readResponseHead(client.testClientSocket.getInputStream());
                assertTrue(response.startsWith("HTTP/1.1 407 Proxy Authentication Required"), response);
                assertTrue(response.contains("Proxy-Authenticate: NTLM"), response);

                client.testClientSocket.close();
                handlerThread.join(5000);
            }
            proxyThread.join(5000);
        }

        String requestHead = receivedRequest.toString();
        assertTrue(requestHead.startsWith("GET http://www.exemplo.com:80/pagina HTTP/1.1"),
                "requisição enviada ao proxy deveria manter a forma absoluta: " + requestHead);

        String expectedAuth = "Basic " + Base64.getEncoder().encodeToString("CORP\\jdoe:segredo123"
                .getBytes(StandardCharsets.UTF_8));
        assertTrue(requestHead.contains("Proxy-Authorization: " + expectedAuth),
                "esperava o header Proxy-Authorization com Basic placeholder: " + requestHead);
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    private record ClientHarness(Socket testClientSocket, Socket handlerClientSocket) implements AutoCloseable {
        static ClientHarness connect() throws IOException, InterruptedException {
            try (ServerSocket listener = new ServerSocket(0)) {
                int port = listener.getLocalPort();
                Socket[] accepted = new Socket[1];
                Thread acceptThread = new Thread(() -> {
                    try {
                        accepted[0] = listener.accept();
                    } catch (IOException ignored) {
                    }
                });
                acceptThread.start();
                Socket testClient = new Socket("127.0.0.1", port);
                acceptThread.join(2000);
                return new ClientHarness(testClient, accepted[0]);
            }
        }

        @Override
        public void close() throws IOException {
            testClientSocket.close();
        }
    }

    private static String readRequestHead(InputStream in) throws IOException {
        StringBuilder head = new StringBuilder();
        String line;
        long contentLength = -1;
        while (!(line = HttpRequestParser.readLine(in)).isEmpty()) {
            head.append(line).append("\r\n");
            if (line.toLowerCase().startsWith("content-length:")) {
                contentLength = Long.parseLong(line.substring(line.indexOf(':') + 1).trim());
            }
        }
        if (contentLength > 0) {
            in.readNBytes((int) contentLength);
        }
        return head.toString();
    }

    private static String readAll(InputStream in) throws IOException {
        return new String(in.readAllBytes(), StandardCharsets.US_ASCII);
    }

    private static String readResponseHead(InputStream in) throws IOException {
        StringBuilder head = new StringBuilder();
        String line;
        long contentLength = 0;
        while (!(line = HttpRequestParser.readLine(in)).isEmpty()) {
            head.append(line).append("\r\n");
            if (line.toLowerCase().startsWith("content-length:")) {
                contentLength = Long.parseLong(line.substring(line.indexOf(':') + 1).trim());
            }
        }
        if (contentLength > 0) {
            head.append(new String(in.readNBytes((int) contentLength), StandardCharsets.US_ASCII));
        }
        return head.toString();
    }

    private static String readHttpBody(InputStream in) throws IOException {
        int contentLength = -1;
        String line;
        while (!(line = HttpRequestParser.readLine(in)).isEmpty()) {
            if (line.toLowerCase().startsWith("content-length:")) {
                contentLength = Integer.parseInt(line.substring(line.indexOf(':') + 1).trim());
            }
        }
        byte[] body = in.readNBytes(contentLength);
        return new String(body, StandardCharsets.US_ASCII);
    }
}
