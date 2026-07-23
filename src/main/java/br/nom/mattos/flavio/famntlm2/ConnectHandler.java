package br.nom.mattos.flavio.famntlm2;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Trata requisições CONNECT: abre um túnel TCP com o host de destino e faz o relay
 * bidirecional dos bytes crus entre cliente e destino (usado tipicamente para HTTPS,
 * onde o proxy não decodifica o conteúdo, apenas encaminha os bytes).
 */
public class ConnectHandler implements Runnable {

    private static final Logger LOGGER = LoggerFactory.getLogger(ConnectHandler.class);

    private static final int RELAY_BUFFER_SIZE = 8192;
    private static final int CONNECT_TIMEOUT_MS = 10_000;

    private static final byte[] CONNECTION_ESTABLISHED_RESPONSE =
            "HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] BAD_GATEWAY_RESPONSE =
            "HTTP/1.1 502 Bad Gateway\r\n\r\n".getBytes(StandardCharsets.US_ASCII);

    private final Socket clientSocket;
    private final HttpRequest request;

    public ConnectHandler(Socket clientSocket, HttpRequest request) {
        if (!request.isConnect()) {
            throw new IllegalArgumentException(
                    "ConnectHandler requer uma requisição CONNECT, recebido: " + request.method());
        }
        this.clientSocket = clientSocket;
        this.request = request;
    }

    @Override
    public void run() {
        String clientAddress = String.valueOf(clientSocket.getRemoteSocketAddress());
        String targetAddress = request.targetHost() + ":" + request.targetPort();
        Instant start = Instant.now();

        Socket targetSocket;
        try {
            targetSocket = new Socket();
            targetSocket.connect(new InetSocketAddress(request.targetHost(), request.targetPort()), CONNECT_TIMEOUT_MS);
        } catch (IOException e) {
            LOGGER.error("Falha ao conectar ao destino {} (cliente={})", targetAddress, clientAddress, e);
            sendBadGateway(clientSocket);
            closeQuietly(clientSocket);
            return;
        }

        LOGGER.info("Túnel CONNECT aberto: cliente={} destino={}", clientAddress, targetAddress);

        try {
            sendConnectionEstablished(clientSocket);
        } catch (IOException e) {
            LOGGER.error("Falha ao confirmar túnel ao cliente (cliente={} destino={})", clientAddress, targetAddress, e);
            closeQuietly(clientSocket);
            closeQuietly(targetSocket);
            return;
        }

        RelayResult result = relay(clientSocket, targetSocket);

        Duration duration = Duration.between(start, Instant.now());
        LOGGER.info(
                "Túnel CONNECT encerrado: cliente={} destino={} bytesClienteParaDestino={} bytesDestinoParaCliente={} duracaoMs={}",
                clientAddress, targetAddress, result.clientToTargetBytes(), result.targetToClientBytes(), duration.toMillis());
    }

    /**
     * Encaminha os bytes nos dois sentidos em virtual threads separadas. Quando qualquer
     * um dos dois lados encerra (EOF ou erro), ambos os sockets são fechados, o que força
     * o encerramento do outro sentido também.
     */
    private RelayResult relay(Socket clientSocket, Socket targetSocket) {
        AtomicLong clientToTargetBytes = new AtomicLong();
        AtomicLong targetToClientBytes = new AtomicLong();

        try (ExecutorService relayExecutor = Executors.newVirtualThreadPerTaskExecutor()) {
            relayExecutor.submit(() -> pipe(clientSocket, targetSocket, clientToTargetBytes));
            relayExecutor.submit(() -> pipe(targetSocket, clientSocket, targetToClientBytes));
        }

        return new RelayResult(clientToTargetBytes.get(), targetToClientBytes.get());
    }

    private void pipe(Socket from, Socket to, AtomicLong counter) {
        byte[] buffer = new byte[RELAY_BUFFER_SIZE];
        try {
            InputStream in = from.getInputStream();
            OutputStream out = to.getOutputStream();
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
                out.flush();
                counter.addAndGet(read);
            }
        } catch (IOException e) {
            LOGGER.debug("Relay encerrado ({} -> {}): {}",
                    from.getRemoteSocketAddress(), to.getRemoteSocketAddress(), e.getMessage());
        } finally {
            closeQuietly(from);
            closeQuietly(to);
        }
    }

    private static void sendConnectionEstablished(Socket clientSocket) throws IOException {
        OutputStream out = clientSocket.getOutputStream();
        out.write(CONNECTION_ESTABLISHED_RESPONSE);
        out.flush();
    }

    private static void sendBadGateway(Socket clientSocket) {
        try {
            OutputStream out = clientSocket.getOutputStream();
            out.write(BAD_GATEWAY_RESPONSE);
            out.flush();
        } catch (IOException e) {
            LOGGER.debug("Não foi possível enviar 502 ao cliente {}", clientSocket.getRemoteSocketAddress(), e);
        }
    }

    private static void closeQuietly(Socket socket) {
        try {
            if (!socket.isClosed()) {
                socket.close();
            }
        } catch (IOException e) {
            LOGGER.debug("Erro ao fechar socket {}", socket.getRemoteSocketAddress(), e);
        }
    }

    private record RelayResult(long clientToTargetBytes, long targetToClientBytes) {
    }
}
