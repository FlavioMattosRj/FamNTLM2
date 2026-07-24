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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UpstreamConnectorTest {

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void conectaDiretoQuandoNaoHaProxyConfigurado() throws Exception {
        try (ServerSocket target = new ServerSocket(0)) {
            UpstreamConnector connector = UpstreamConnector.direct();

            UpstreamConnector.UpstreamConnection connection = connector.connect("127.0.0.1", target.getLocalPort());

            assertTrue(connection.isDirect());
            assertNull(connection.proxy());
            connection.socket().close();
        }
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void respeitaNoProxyIndoDiretoMesmoComProxyConfigurado() throws Exception {
        try (ServerSocket target = new ServerSocket(0)) {
            CntlmConfig config = CntlmConfig.from(IniParser.parse(new StringReader(
                    "Proxy 127.0.0.1:1\n" // porta inexistente: se tentasse usar, o teste falharia
                            + "NoProxy 127.0.0.*\n")));
            UpstreamConnector connector = new UpstreamConnector(config, null);

            UpstreamConnector.UpstreamConnection connection = connector.connect("127.0.0.1", target.getLocalPort());

            assertTrue(connection.isDirect());
            connection.socket().close();
        }
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void tentaProximoProxyQuandoPrimeiroFalha() throws Exception {
        try (ServerSocket healthyProxy = new ServerSocket(0)) {
            int deadPort = findClosedPort();

            CntlmConfig config = CntlmConfig.from(IniParser.parse(new StringReader(
                    "Proxy 127.0.0.1:" + deadPort + "\n"
                            + "Proxy 127.0.0.1:" + healthyProxy.getLocalPort() + "\n")));
            UpstreamConnector connector = new UpstreamConnector(config, null);

            UpstreamConnector.UpstreamConnection connection = connector.connect("www.exemplo.com", 80);

            assertFalse(connection.isDirect());
            assertEquals(healthyProxy.getLocalPort(), connection.proxy().port());
            connection.socket().close();
        }
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void lancaExcecaoQuandoTodosOsProxiesFalham() throws Exception {
        int deadPort1 = findClosedPort();
        int deadPort2 = findClosedPort();

        CntlmConfig config = CntlmConfig.from(IniParser.parse(new StringReader(
                "Proxy 127.0.0.1:" + deadPort1 + "\n"
                        + "Proxy 127.0.0.1:" + deadPort2 + "\n")));
        UpstreamConnector connector = new UpstreamConnector(config, null);

        assertThrows(IOException.class, () -> connector.connect("www.exemplo.com", 80));
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void connectTunnelViaProxyFazHandshakeConnectComBasicAuth() throws Exception {
        StringBuilder receivedRequest = new StringBuilder();
        try (ServerSocket fakeProxy = new ServerSocket(0)) {
            Thread proxyThread = new Thread(() -> {
                try (Socket accepted = fakeProxy.accept()) {
                    receivedRequest.append(readRequestHead(accepted.getInputStream()));
                    accepted.getOutputStream().write(
                            "HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    accepted.getOutputStream().flush();
                } catch (IOException ignored) {
                }
            });
            proxyThread.start();

            CntlmConfig config = CntlmConfig.from(IniParser.parse(new StringReader(
                    "Proxy 127.0.0.1:" + fakeProxy.getLocalPort() + "\n")));
            CredentialStore credentials = CredentialStore.resolve(
                    new String[] { "--user", "CORP\\jdoe", "--pass", "segredo123" }, null, Map.of());
            UpstreamConnector connector = new UpstreamConnector(config, credentials);

            UpstreamConnector.UpstreamConnection connection = connector.connectTunnel("www.exemplo.com", 443);
            assertFalse(connection.isDirect());
            connection.socket().close();

            proxyThread.join(5000);
        }

        String requestHead = receivedRequest.toString();
        assertTrue(requestHead.startsWith("CONNECT www.exemplo.com:443 HTTP/1.1"), requestHead);
        String expectedAuth = "Basic " + Base64.getEncoder().encodeToString("CORP\\jdoe:segredo123"
                .getBytes(StandardCharsets.UTF_8));
        assertTrue(requestHead.contains("Proxy-Authorization: " + expectedAuth), requestHead);
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void connectTunnelViaProxyLanca407ComoProxyConnectRejectedException() throws Exception {
        try (ServerSocket fakeProxy = new ServerSocket(0)) {
            Thread proxyThread = new Thread(() -> {
                try (Socket accepted = fakeProxy.accept()) {
                    readRequestHead(accepted.getInputStream());
                    String response = "HTTP/1.1 407 Proxy Authentication Required\r\n"
                            + "Proxy-Authenticate: NTLM\r\n\r\n";
                    accepted.getOutputStream().write(response.getBytes(StandardCharsets.US_ASCII));
                    accepted.getOutputStream().flush();
                } catch (IOException ignored) {
                }
            });
            proxyThread.start();

            CntlmConfig config = CntlmConfig.from(IniParser.parse(new StringReader(
                    "Proxy 127.0.0.1:" + fakeProxy.getLocalPort() + "\n")));
            UpstreamConnector connector = new UpstreamConnector(config, null);

            UpstreamConnector.ProxyConnectRejectedException exception = assertThrows(
                    UpstreamConnector.ProxyConnectRejectedException.class,
                    () -> connector.connectTunnel("www.exemplo.com", 443));
            assertEquals(407, exception.statusCode());

            proxyThread.join(5000);
        }
    }

    @Test
    void buildProxyAuthorizationHeaderValueRetornaNullSemCredenciais() {
        UpstreamConnector connector = UpstreamConnector.direct();

        assertNull(connector.buildProxyAuthorizationHeaderValue());
    }

    @Test
    void buildProxyAuthorizationHeaderValueRetornaNullQuandoSoHaHash() throws IOException {
        CntlmConfig config = CntlmConfig.from(IniParser.parse(new StringReader(
                "Username jdoe\nPassNTLMv2 8846F7EAEE8FB117AD06BDD830B7586C\n")));
        CredentialStore credentials = CredentialStore.resolve(new String[0], config, Map.of());
        UpstreamConnector connector = new UpstreamConnector(config, credentials);

        assertNull(connector.buildProxyAuthorizationHeaderValue());
    }

    private static int findClosedPort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
        // a porta é liberada ao fechar o ServerSocket; nada deve estar escutando nela em seguida
    }

    private static String readRequestHead(InputStream in) throws IOException {
        StringBuilder head = new StringBuilder();
        String line;
        while (!(line = HttpRequestParser.readLine(in)).isEmpty()) {
            head.append(line).append("\r\n");
        }
        return head.toString();
    }
}
