package br.nom.mattos.flavio.famntlm2;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

public class ProxyServer {

    private static final Logger LOGGER = LoggerFactory.getLogger(ProxyServer.class);
    private static final int DEFAULT_PORT = 3128;

    private final int port;
    private final ExecutorService connectionExecutor;
    private volatile ServerSocket serverSocket;
    private volatile boolean running;

    public ProxyServer() {
        this(DEFAULT_PORT);
    }

    public ProxyServer(int port) {
        this.port = port;
        this.connectionExecutor = Executors.newVirtualThreadPerTaskExecutor();
    }

    public void start() {
        try {
            serverSocket = new ServerSocket(port);
            running = true;
        } catch (IOException e) {
            LOGGER.error("Falha ao iniciar ProxyServer na porta {}", port, e);
            throw new RuntimeException("Não foi possível iniciar o ProxyServer na porta " + port, e);
        }
        Runtime.getRuntime().addShutdownHook(new Thread(this::stop, "proxy-shutdown-hook"));
        LOGGER.info("ProxyServer iniciado na porta {}", port);
        acceptLoop();
    }

    private void acceptLoop() {
        while (running) {
            try {
                Socket clientSocket = serverSocket.accept();
                connectionExecutor.submit(new ConnectionHandler(clientSocket));
            } catch (IOException e) {
                if (running) {
                    LOGGER.error("Erro ao aceitar conexão", e);
                } else {
                    LOGGER.info("Loop de aceitação de conexões encerrado");
                }
            }
        }
    }

    public synchronized void stop() {
        if (!running) {
            return;
        }
        running = false;
        LOGGER.info("Parando ProxyServer...");
        try {
            if (serverSocket != null && !serverSocket.isClosed()) {
                serverSocket.close();
            }
        } catch (IOException e) {
            LOGGER.error("Erro ao fechar o ServerSocket", e);
        }
        connectionExecutor.shutdown();
        try {
            if (!connectionExecutor.awaitTermination(5, TimeUnit.SECONDS)) {
                connectionExecutor.shutdownNow();
            }
        } catch (InterruptedException e) {
            connectionExecutor.shutdownNow();
            Thread.currentThread().interrupt();
        }
        LOGGER.info("ProxyServer parado");
    }

    public static void main(String[] args) {
        int port = resolvePort(args);
        new ProxyServer(port).start();
    }

    private static int resolvePort(String[] args) {
        for (int i = 0; i < args.length - 1; i++) {
            if ("--port".equals(args[i])) {
                try {
                    return Integer.parseInt(args[i + 1]);
                } catch (NumberFormatException e) {
                    LOGGER.warn("Valor inválido para --port '{}', usando padrão {}", args[i + 1], DEFAULT_PORT);
                    return DEFAULT_PORT;
                }
            }
        }
        if (args.length > 0) {
            try {
                return Integer.parseInt(args[0]);
            } catch (NumberFormatException e) {
                LOGGER.warn("Porta inválida informada '{}', usando padrão {}", args[0], DEFAULT_PORT);
            }
        }
        String systemProperty = System.getProperty("proxy.port");
        if (systemProperty != null) {
            try {
                return Integer.parseInt(systemProperty);
            } catch (NumberFormatException e) {
                LOGGER.warn("Propriedade proxy.port inválida '{}', usando padrão {}", systemProperty, DEFAULT_PORT);
            }
        }
        return DEFAULT_PORT;
    }
}
