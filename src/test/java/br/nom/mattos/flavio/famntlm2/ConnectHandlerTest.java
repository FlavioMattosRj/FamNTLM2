package br.nom.mattos.flavio.famntlm2;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * Teste ponta a ponta com sockets reais: um "cliente" de teste envia um CONNECT,
 * o ConnectHandler abre o túnel com um servidor de destino que faz eco, e o teste
 * verifica a resposta 200, o relay bidirecional e o fechamento em cascata quando
 * o cliente desconecta.
 */
class ConnectHandlerTest {

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void tunelCompletoComRelayBidirecionalEFechamentoEmCascata() throws Exception {
        try (ServerSocket targetServer = new ServerSocket(0);
             ServerSocket clientListener = new ServerSocket(0)) {

            int targetPort = targetServer.getLocalPort();

            Thread echoThread = new Thread(() -> runEchoServer(targetServer), "target-echo-server");
            echoThread.start();

            Socket[] handlerClientSocketHolder = new Socket[1];
            Thread clientAcceptThread = new Thread(() -> {
                try {
                    handlerClientSocketHolder[0] = clientListener.accept();
                } catch (IOException ignored) {
                    // encerrado ao fechar clientListener
                }
            }, "client-accept");
            clientAcceptThread.start();

            try (Socket testClientSocket = new Socket("127.0.0.1", clientListener.getLocalPort())) {
                clientAcceptThread.join(2000);
                Socket handlerClientSocket = handlerClientSocketHolder[0];
                assertNotNull(handlerClientSocket, "conexão do cliente não foi aceita");

                String connectRequest = "CONNECT 127.0.0.1:" + targetPort + " HTTP/1.1\r\n"
                        + "Host: 127.0.0.1:" + targetPort + "\r\n"
                        + "\r\n";
                testClientSocket.getOutputStream().write(connectRequest.getBytes(StandardCharsets.US_ASCII));
                testClientSocket.getOutputStream().flush();

                HttpRequest request = HttpRequestParser.parse(handlerClientSocket.getInputStream());
                assertEquals("127.0.0.1", request.targetHost());
                assertEquals(targetPort, request.targetPort());

                Thread handlerThread = new Thread(
                        new ConnectHandler(handlerClientSocket, request, UpstreamConnector.direct()),
                        "connect-handler");
                handlerThread.start();

                byte[] expectedResponse = "HTTP/1.1 200 Connection established\r\n\r\n"
                        .getBytes(StandardCharsets.US_ASCII);
                byte[] actualResponse = readExactly(testClientSocket.getInputStream(), expectedResponse.length);
                assertArrayEquals(expectedResponse, actualResponse);

                byte[] payload = "ping-atraves-do-tunel".getBytes(StandardCharsets.US_ASCII);
                testClientSocket.getOutputStream().write(payload);
                testClientSocket.getOutputStream().flush();

                byte[] echoed = readExactly(testClientSocket.getInputStream(), payload.length);
                assertArrayEquals(payload, echoed);

                testClientSocket.close();

                handlerThread.join(5000);
                assertFalse(handlerThread.isAlive(), "ConnectHandler não encerrou após o cliente desconectar");
            }

            echoThread.join(5000);
            assertFalse(echoThread.isAlive(), "servidor de destino não encerrou após o túnel fechar");
        }
    }

    private static void runEchoServer(ServerSocket serverSocket) {
        try (Socket accepted = serverSocket.accept()) {
            InputStream in = accepted.getInputStream();
            OutputStream out = accepted.getOutputStream();
            byte[] buffer = new byte[1024];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
                out.flush();
            }
        } catch (IOException ignored) {
            // encerrado quando o túnel fecha o socket de destino
        }
    }

    private static byte[] readExactly(InputStream in, int length) throws IOException {
        byte[] result = new byte[length];
        int offset = 0;
        while (offset < length) {
            int read = in.read(result, offset, length - offset);
            if (read == -1) {
                throw new IOException("Fim de stream inesperado após " + offset + " de " + length + " bytes");
            }
            offset += read;
        }
        return result;
    }
}
