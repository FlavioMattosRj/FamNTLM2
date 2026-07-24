package br.nom.mattos.flavio.famntlm2;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.time.Duration;

/**
 * Testa, na inicialização, se os proxies configurados no {@code cntlm.ini} estão
 * alcançáveis (apenas conectividade TCP — não valida credenciais nem faz handshake
 * HTTP) e loga o resultado de cada um.
 */
public final class ProxyHealthChecker {

    private static final Logger LOGGER = LoggerFactory.getLogger(ProxyHealthChecker.class);
    private static final int DEFAULT_TIMEOUT_MS = 5_000;

    private ProxyHealthChecker() {
    }

    /**
     * @return {@code true} se não houver proxies configurados (modo direto, sempre
     *         "saudável") ou se ao menos um dos proxies configurados respondeu;
     *         {@code false} se houver proxies configurados e nenhum deles respondeu
     */
    public static boolean checkAll(CntlmConfig config) {
        return checkAll(config, DEFAULT_TIMEOUT_MS);
    }

    public static boolean checkAll(CntlmConfig config, int timeoutMs) {
        if (config == null || config.proxies().isEmpty()) {
            LOGGER.info("Nenhum proxy upstream configurado no cntlm.ini; operando em modo direto");
            return true;
        }

        boolean anyHealthy = false;
        for (CntlmConfig.HostPort proxy : config.proxies()) {
            if (check(proxy, timeoutMs)) {
                anyHealthy = true;
            }
        }
        if (!anyHealthy) {
            LOGGER.warn("Nenhum dos {} proxies configurados no cntlm.ini respondeu", config.proxies().size());
        }
        return anyHealthy;
    }

    public static boolean check(CntlmConfig.HostPort proxy, int timeoutMs) {
        long start = System.nanoTime();
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(proxy.host(), proxy.port()), timeoutMs);
            long elapsedMs = Duration.ofNanos(System.nanoTime() - start).toMillis();
            LOGGER.info("Proxy {}:{} está acessível (conectado em {} ms)", proxy.host(), proxy.port(), elapsedMs);
            return true;
        } catch (IOException e) {
            LOGGER.warn("Proxy {}:{} inacessível: {}", proxy.host(), proxy.port(), e.getMessage());
            return false;
        }
    }
}
