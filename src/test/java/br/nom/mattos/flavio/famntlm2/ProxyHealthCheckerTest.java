package br.nom.mattos.flavio.famntlm2;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.io.StringReader;
import java.net.ServerSocket;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProxyHealthCheckerTest {

    @Test
    void semProxiesConfiguradosERetornaTrueModoDireto() throws IOException {
        CntlmConfig config = CntlmConfig.from(IniParser.parse(new StringReader("Username jdoe\n")));

        assertTrue(ProxyHealthChecker.checkAll(config));
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void proxyAlcancavelRetornaTrue() throws Exception {
        try (ServerSocket proxyServer = new ServerSocket(0)) {
            CntlmConfig.HostPort proxy = new CntlmConfig.HostPort("127.0.0.1", proxyServer.getLocalPort());

            assertTrue(ProxyHealthChecker.check(proxy, 2000));
        }
    }

    @Test
    void proxyInalcancavelRetornaFalse() throws IOException {
        int closedPort;
        try (ServerSocket socket = new ServerSocket(0)) {
            closedPort = socket.getLocalPort();
        }
        CntlmConfig.HostPort proxy = new CntlmConfig.HostPort("127.0.0.1", closedPort);

        assertFalse(ProxyHealthChecker.check(proxy, 2000));
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void checkAllRetornaFalseQuandoNenhumProxyConfiguradoResponde() throws Exception {
        int closedPort1;
        int closedPort2;
        try (ServerSocket s1 = new ServerSocket(0); ServerSocket s2 = new ServerSocket(0)) {
            closedPort1 = s1.getLocalPort();
            closedPort2 = s2.getLocalPort();
        }

        CntlmConfig config = CntlmConfig.from(IniParser.parse(new StringReader(
                "Proxy 127.0.0.1:" + closedPort1 + "\nProxy 127.0.0.1:" + closedPort2 + "\n")));

        assertFalse(ProxyHealthChecker.checkAll(config, 2000));
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void checkAllRetornaTrueQuandoAoMenosUmProxyResponde() throws Exception {
        int closedPort;
        try (ServerSocket s1 = new ServerSocket(0)) {
            closedPort = s1.getLocalPort();
        }
        try (ServerSocket healthyProxy = new ServerSocket(0)) {
            CntlmConfig config = CntlmConfig.from(IniParser.parse(new StringReader(
                    "Proxy 127.0.0.1:" + closedPort + "\nProxy 127.0.0.1:" + healthyProxy.getLocalPort() + "\n")));

            assertTrue(ProxyHealthChecker.checkAll(config, 2000));
        }
    }
}
