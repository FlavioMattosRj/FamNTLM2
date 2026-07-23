package br.nom.mattos.flavio.famntlm2;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HttpRequestParserTest {

    private static InputStream streamOf(String raw) {
        return new ByteArrayInputStream(raw.getBytes(StandardCharsets.ISO_8859_1));
    }

    @Test
    void connectExtraiHostEPortaDaAutoridade() throws IOException {
        InputStream in = streamOf(
                "CONNECT www.example.com:443 HTTP/1.1\r\n" +
                "Host: www.example.com:443\r\n" +
                "\r\n");

        HttpRequest request = HttpRequestParser.parse(in);

        assertEquals("CONNECT", request.method());
        assertTrue(request.isConnect());
        assertEquals("www.example.com", request.targetHost());
        assertEquals(443, request.targetPort());
        assertEquals("HTTP/1.1", request.httpVersion());
        assertEquals("CONNECT www.example.com:443 HTTP/1.1", request.rawFirstLine());
    }

    @Test
    void connectComIpv6EntreColchetes() throws IOException {
        InputStream in = streamOf(
                "CONNECT [::1]:8443 HTTP/1.1\r\n" +
                "\r\n");

        HttpRequest request = HttpRequestParser.parse(in);

        assertEquals("::1", request.targetHost());
        assertEquals(8443, request.targetPort());
    }

    @Test
    void getComUrlAbsolutaEPortaExplicita() throws IOException {
        InputStream in = streamOf(
                "GET http://www.example.com:8080/caminho?x=1 HTTP/1.1\r\n" +
                "Host: outro-host-ignorado\r\n" +
                "User-Agent: teste\r\n" +
                "\r\n");

        HttpRequest request = HttpRequestParser.parse(in);

        assertEquals("GET", request.method());
        assertEquals("www.example.com", request.targetHost());
        assertEquals(8080, request.targetPort());
        assertEquals("teste", request.firstHeader("user-agent"));
    }

    @Test
    void getComUrlAbsolutaHttpsSemPortaUsaPortaPadrao443() throws IOException {
        InputStream in = streamOf(
                "GET https://www.example.com/ HTTP/1.1\r\n" +
                "\r\n");

        HttpRequest request = HttpRequestParser.parse(in);

        assertEquals("www.example.com", request.targetHost());
        assertEquals(443, request.targetPort());
    }

    @Test
    void getFormaOrigemUsaHeaderHostComPortaPadrao80() throws IOException {
        InputStream in = streamOf(
                "GET /caminho HTTP/1.1\r\n" +
                "Host: www.example.com\r\n" +
                "\r\n");

        HttpRequest request = HttpRequestParser.parse(in);

        assertEquals("www.example.com", request.targetHost());
        assertEquals(80, request.targetPort());
    }

    @Test
    void http10ComHostEPortaNaoPadrao() throws IOException {
        InputStream in = streamOf(
                "GET / HTTP/1.0\r\n" +
                "Host: example.com:8081\r\n" +
                "\r\n");

        HttpRequest request = HttpRequestParser.parse(in);

        assertEquals("HTTP/1.0", request.httpVersion());
        assertEquals("example.com", request.targetHost());
        assertEquals(8081, request.targetPort());
    }

    @Test
    void headersComMultiplosValoresSaoPreservados() throws IOException {
        InputStream in = streamOf(
                "GET /caminho HTTP/1.1\r\n" +
                "Host: example.com\r\n" +
                "Cookie: a=1\r\n" +
                "Cookie: b=2\r\n" +
                "\r\n");

        HttpRequest request = HttpRequestParser.parse(in);

        assertEquals(2, request.headers().get("cookie").size());
        assertEquals("a=1", request.headers().get("COOKIE").get(0));
        assertEquals("b=2", request.headers().get("Cookie").get(1));
    }

    @Test
    void semUrlAbsolutaESemHostLancaExcecao() {
        InputStream in = streamOf(
                "GET /caminho HTTP/1.1\r\n" +
                "\r\n");

        assertThrows(HttpRequestParser.MalformedRequestException.class,
                () -> HttpRequestParser.parse(in));
    }

    @Test
    void streamVazioLancaExcecao() {
        InputStream in = streamOf("");

        assertThrows(HttpRequestParser.MalformedRequestException.class,
                () -> HttpRequestParser.parse(in));
    }

    @Test
    void naoConsomeBytesAlemDoFimDosHeaders() throws IOException {
        InputStream in = streamOf(
                "GET /caminho HTTP/1.1\r\n" +
                "Host: example.com\r\n" +
                "\r\n" +
                "CORPO-DA-REQUISICAO");

        HttpRequestParser.parse(in);

        byte[] restante = in.readAllBytes();
        assertEquals("CORPO-DA-REQUISICAO", new String(restante, StandardCharsets.ISO_8859_1));
    }
}
