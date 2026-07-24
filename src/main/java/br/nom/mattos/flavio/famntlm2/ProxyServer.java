package br.nom.mattos.flavio.famntlm2;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

public class ProxyServer {

    private static final Logger LOGGER = LoggerFactory.getLogger(ProxyServer.class);
    private static final int DEFAULT_PORT = 3128;

    private final int port;
    private final ProxyRuntimeContext context;
    private final ExecutorService connectionExecutor;
    private volatile ServerSocket serverSocket;
    private volatile boolean running;

    public ProxyServer() {
        this(DEFAULT_PORT, ProxyRuntimeContext.direct(DEFAULT_PORT));
    }

    public ProxyServer(int port) {
        this(port, ProxyRuntimeContext.direct(port));
    }

    public ProxyServer(int port, ProxyRuntimeContext context) {
        this.port = port;
        this.context = context;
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
        logStartupSummary();
        acceptLoop();
    }

    private void logStartupSummary() {
        LOGGER.info("ProxyServer iniciado — porta de escuta: {}", port);

        List<CntlmConfig.ListenAddress> configuredListen = context.config() == null
                ? List.of() : context.config().listenAddresses();
        if (!configuredListen.isEmpty()) {
            LOGGER.info("Listen configurado(s) no cntlm.ini (informativo; bind múltiplo ainda não implementado): {}",
                    configuredListen);
        }

        List<CntlmConfig.HostPort> proxies = context.upstreamProxies();
        if (proxies.isEmpty()) {
            LOGGER.info("Proxy upstream: nenhum configurado (modo direto)");
        } else {
            for (CntlmConfig.HostPort proxy : proxies) {
                LOGGER.info("Proxy upstream configurado: {}:{}", proxy.host(), proxy.port());
            }
        }

        LOGGER.info("Modo de autenticação: {}", context.describeAuthMode());

        List<String> noProxy = context.noProxyPatterns();
        LOGGER.info("NoProxy: {}", noProxy.isEmpty() ? "(nenhum padrão configurado)" : noProxy);
    }

    private void acceptLoop() {
        while (running) {
            try {
                Socket clientSocket = serverSocket.accept();
                connectionExecutor.submit(new ConnectionHandler(clientSocket, context));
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
        ProxyRuntimeContext context = resolveRuntimeContext(args, port);
        new ProxyServer(port, context).start();
    }

    private static ProxyRuntimeContext resolveRuntimeContext(String[] args, int port) {
        String configPath = extractArgValue(args, "--config");
        if (configPath == null) {
            LOGGER.info("Nenhum --config informado; operando em modo direto (sem proxy upstream)");
            return ProxyRuntimeContext.direct(port);
        }

        try {
            CntlmConfig config = CntlmConfig.parse(Path.of(configPath));
            ProxyHealthChecker.checkAll(config);
            CredentialStore credentials = CredentialStore.resolve(args, config);
            UpstreamConnector connector = new UpstreamConnector(config, credentials);
            return new ProxyRuntimeContext(connector, new ProxyStatus(), config, credentials, port);
        } catch (IOException e) {
            LOGGER.error("Falha ao carregar configuração de {}", configPath, e);
            throw new RuntimeException("Não foi possível carregar " + configPath, e);
        }
    }

    private static String extractArgValue(String[] args, String flag) {
        for (int i = 0; i < args.length - 1; i++) {
            if (flag.equals(args[i])) {
                return args[i + 1];
            }
        }
        return null;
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
