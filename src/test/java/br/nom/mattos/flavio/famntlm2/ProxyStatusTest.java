package br.nom.mattos.flavio.famntlm2;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProxyStatusTest {

    @Test
    void contaConexoesAbertasEFechadas() {
        ProxyStatus status = new ProxyStatus();

        assertEquals(0, status.activeConnections());

        status.connectionOpened();
        status.connectionOpened();
        assertEquals(2, status.activeConnections());

        status.connectionClosed();
        assertEquals(1, status.activeConnections());

        status.connectionClosed();
        assertEquals(0, status.activeConnections());
    }

    @Test
    void uptimeCrescaAPartirDaCriacao() throws InterruptedException {
        ProxyStatus status = new ProxyStatus();
        Thread.sleep(10);

        assertTrue(status.uptime().toMillis() >= 10);
    }
}
