package br.nom.mattos.flavio.famntlm2;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Testes de integração do ponto de entrada {@link ConnectionHandler#handle(Socket)}:
 * confirma que ele despacha corretamente para {@link ConnectHandler} (CONNECT) ou
 * {@link HttpForwardHandler} (demais métodos) e que nunca deixa uma exceção escapar,
 * mesmo diante de uma requisição malformada.
 */
class ConnectionHandlerTest {

    private ProxySelector originalProxySelector;

    @AfterEach
    void restoreProxySelector() {
        if (originalProxySelector != null) {
            ProxySelector.setDefault(originalProxySelector);
            originalProxySelector = null;
        }
    }

    private void forceDirectConnections() {
        originalProxySelector = ProxySelector.getDefault();
        ProxySelector.setDefault(new ProxySelector() {
            @Override
            public List<Proxy> select(URI uri) {
                return List.of(Proxy.NO_PROXY);
            }

            @Override
            public void connectFailed(URI uri, SocketAddress sa, IOException ioe) {
            }
        });
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void despachaGetParaHttpForwardHandler() throws Exception {
        forceDirectConnections();

        try (ServerSocket originServer = new ServerSocket(0)) {
            int originPort = originServer.getLocalPort();
            Thread originThread = new Thread(() -> {
                try (Socket accepted = originServer.accept()) {
                    readRequestHead(accepted.getInputStream());
                    String body = "ola-do-destino";
                    String response = "HTTP/1.1 200 OK\r\nContent-Length: " + body.length()
                            + "\r\nConnection: close\r\n\r\n" + body;
                    accepted.getOutputStream().write(response.getBytes(StandardCharsets.US_ASCII));
                    accepted.getOutputStream().flush();
                } catch (IOException ignored) {
                }
            });
            originThread.start();

            try (ClientHarness client = ClientHarness.connect()) {
                String requestFromBrowser = "GET http://127.0.0.1:" + originPort + "/recurso HTTP/1.1\r\n"
                        + "Host: 127.0.0.1:" + originPort + "\r\n\r\n";
                client.testClientSocket.getOutputStream()
                        .write(requestFromBrowser.getBytes(StandardCharsets.US_ASCII));
                client.testClientSocket.getOutputStream().flush();

                Thread handlerThread = new Thread(() -> ConnectionHandler.handle(client.handlerClientSocket));
                handlerThread.start();

                String response = new String(client.testClientSocket.getInputStream().readAllBytes(),
                        StandardCharsets.US_ASCII);
                assertTrue(response.startsWith("HTTP/1.1 200 OK"), response);
                assertTrue(response.endsWith("ola-do-destino"), response);

                handlerThread.join(5000);
                assertFalse(handlerThread.isAlive());
            }
            originThread.join(5000);
        }
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void despachaConnectParaConnectHandler() throws Exception {
        try (ServerSocket targetServer = new ServerSocket(0)) {
            int targetPort = targetServer.getLocalPort();
            Thread targetThread = new Thread(() -> {
                try (Socket accepted = targetServer.accept()) {
                    InputStream in = accepted.getInputStream();
                    OutputStream out = accepted.getOutputStream();
                    byte[] buffer = new byte[256];
                    int read = in.read(buffer);
                    if (read > 0) {
                        out.write(buffer, 0, read);
                        out.flush();
                    }
                } catch (IOException ignored) {
                }
            });
            targetThread.start();

            try (ClientHarness client = ClientHarness.connect()) {
                String connectRequest = "CONNECT 127.0.0.1:" + targetPort + " HTTP/1.1\r\n"
                        + "Host: 127.0.0.1:" + targetPort + "\r\n\r\n";
                client.testClientSocket.getOutputStream()
                        .write(connectRequest.getBytes(StandardCharsets.US_ASCII));
                client.testClientSocket.getOutputStream().flush();

                Thread handlerThread = new Thread(() -> ConnectionHandler.handle(client.handlerClientSocket));
                handlerThread.start();

                byte[] expected200 = "HTTP/1.1 200 Connection established\r\n\r\n"
                        .getBytes(StandardCharsets.US_ASCII);
                byte[] actual200 = client.testClientSocket.getInputStream().readNBytes(expected200.length);
                assertEquals(new String(expected200, StandardCharsets.US_ASCII),
                        new String(actual200, StandardCharsets.US_ASCII));

                byte[] payload = "dados-do-tunel".getBytes(StandardCharsets.US_ASCII);
                client.testClientSocket.getOutputStream().write(payload);
                client.testClientSocket.getOutputStream().flush();

                byte[] echoed = client.testClientSocket.getInputStream().readNBytes(payload.length);
                assertEquals(new String(payload, StandardCharsets.US_ASCII), new String(echoed, StandardCharsets.US_ASCII));

                client.testClientSocket.close();
                handlerThread.join(5000);
                assertFalse(handlerThread.isAlive());
            }
            targetThread.join(5000);
        }
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void requisicaoMalformadaNaoDerrubaOServidorEFechaOSocket() throws Exception {
        try (ClientHarness client = ClientHarness.connect()) {
            client.testClientSocket.getOutputStream()
                    .write("isto nao eh uma requisicao HTTP valida\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            client.testClientSocket.getOutputStream().flush();

            Thread handlerThread = new Thread(() -> ConnectionHandler.handle(client.handlerClientSocket));
            handlerThread.start();
            handlerThread.join(5000);

            assertFalse(handlerThread.isAlive(), "handle() não deveria travar em uma requisição malformada");
            assertTrue(client.handlerClientSocket.isClosed(), "o socket do cliente deveria ter sido fechado");
        }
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

    private static void readRequestHead(InputStream in) throws IOException {
        String line;
        long contentLength = 0;
        while (!(line = HttpRequestParser.readLine(in)).isEmpty()) {
            if (line.toLowerCase().startsWith("content-length:")) {
                contentLength = Long.parseLong(line.substring(line.indexOf(':') + 1).trim());
            }
        }
        if (contentLength > 0) {
            in.readNBytes((int) contentLength);
        }
    }
}
