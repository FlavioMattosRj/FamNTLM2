package br.nom.mattos.flavio.famntlm2;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Estado compartilhado e thread-safe do processo do proxy: hora de início (para
 * uptime) e contador de conexões de cliente atualmente em andamento. Usado pelo
 * endpoint {@code /cntlm-status} para reportar métricas básicas de debug.
 */
public final class ProxyStatus {

    private final Instant startTime = Instant.now();
    private final AtomicInteger activeConnections = new AtomicInteger();

    public void connectionOpened() {
        activeConnections.incrementAndGet();
    }

    public void connectionClosed() {
        activeConnections.decrementAndGet();
    }

    public int activeConnections() {
        return activeConnections.get();
    }

    public Duration uptime() {
        return Duration.between(startTime, Instant.now());
    }
}
