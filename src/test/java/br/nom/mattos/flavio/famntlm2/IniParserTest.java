package br.nom.mattos.flavio.famntlm2;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.StringReader;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IniParserTest {

    @Test
    void ignoraComentariosELinhasEmBranco() throws IOException {
        String content = """
                # comentario inicial

                Username jdoe

                # outro comentario
                Domain   CORP
                """;

        Map<String, List<String>> result = IniParser.parse(new StringReader(content));

        assertEquals(List.of("jdoe"), result.get("Username"));
        assertEquals(List.of("CORP"), result.get("Domain"));
        assertEquals(2, result.size());
    }

    @Test
    void preservaValoresRepetidosNaOrdem() throws IOException {
        String content = """
                Proxy proxy1.example.com:8080
                Proxy proxy2.example.com:3128
                """;

        Map<String, List<String>> result = IniParser.parse(new StringReader(content));

        assertEquals(List.of("proxy1.example.com:8080", "proxy2.example.com:3128"), result.get("Proxy"));
    }

    @Test
    void chaveEBuscaSaoCaseInsensitive() throws IOException {
        String content = "Username jdoe\n";

        Map<String, List<String>> result = IniParser.parse(new StringReader(content));

        assertEquals(List.of("jdoe"), result.get("username"));
        assertEquals(List.of("jdoe"), result.get("USERNAME"));
    }

    @Test
    void chaveSemValorProduzValorVazio() throws IOException {
        String content = "Gateway\n";

        Map<String, List<String>> result = IniParser.parse(new StringReader(content));

        assertEquals(List.of(""), result.get("Gateway"));
    }

    @Test
    void mapaRetornadoEImutavel() throws IOException {
        Map<String, List<String>> result = IniParser.parse(new StringReader("Username jdoe\n"));

        assertThrowsUnsupported(() -> result.put("Domain", List.of("X")));
        assertThrowsUnsupported(() -> result.get("Username").add("outro"));
    }

    private interface ThrowingRunnable {
        void run();
    }

    private static void assertThrowsUnsupported(ThrowingRunnable action) {
        boolean threw = false;
        try {
            action.run();
        } catch (UnsupportedOperationException e) {
            threw = true;
        }
        assertTrue(threw, "esperava UnsupportedOperationException");
    }
}
