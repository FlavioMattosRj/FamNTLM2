package br.nom.mattos.flavio.famntlm2;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.Socket;

/**
 * Ponto de entrada de cada conexão aceita pelo {@link ProxyServer}: faz o parsing
 * da primeira requisição e despacha para {@link ConnectHandler} (CONNECT/HTTPS)
 * ou {@link HttpForwardHandler} (demais métodos), sem deixar nenhuma exceção
 * escapar para a thread do executor (o que derrubaria apenas essa conexão, nunca
 * o servidor, mas ainda assim tratamos tudo explicitamente para logar com contexto
 * e garantir o fechamento do socket).
 */
public class ConnectionHandler implements Runnable {

    private static final Logger LOGGER = LoggerFactory.getLogger(ConnectionHandler.class);

    private final Socket clientSocket;

    public ConnectionHandler(Socket clientSocket) {
        this.clientSocket = clientSocket;
    }

    @Override
    public void run() {
        handle(clientSocket);
    }

    public static void handle(Socket clientSocket) {
        String clientAddress = String.valueOf(clientSocket.getRemoteSocketAddress());
        try {
            HttpRequest request = HttpRequestParser.parse(clientSocket.getInputStream());
            LOGGER.debug("Requisição de {}: \"{}\"", clientAddress, request.rawFirstLine());

            if (request.isConnect()) {
                new ConnectHandler(clientSocket, request).run();
            } else {
                new HttpForwardHandler(clientSocket, request).run();
            }
        } catch (HttpRequestParser.MalformedRequestException e) {
            LOGGER.debug("Conexão de {} encerrada sem uma requisição válida: {}", clientAddress, e.getMessage());
        } catch (IOException e) {
            LOGGER.error("Erro de I/O ao processar conexão de {}", clientAddress, e);
        } catch (RuntimeException e) {
            LOGGER.error("Erro inesperado ao processar conexão de {}", clientAddress, e);
        } finally {
            closeQuietly(clientSocket);
        }
    }

    private static void closeQuietly(Socket socket) {
        try {
            if (!socket.isClosed()) {
                socket.close();
            }
        } catch (IOException e) {
            LOGGER.debug("Erro ao fechar socket {}", socket, e);
        }
    }
}
