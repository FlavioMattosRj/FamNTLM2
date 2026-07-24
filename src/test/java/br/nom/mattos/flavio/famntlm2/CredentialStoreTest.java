package br.nom.mattos.flavio.famntlm2;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.StringReader;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CredentialStoreTest {

    @Test
    void resolveViaArgsCliComDominioEUsuario() {
        String[] args = { "--user", "CORP\\jdoe", "--pass", "segredo123" };

        CredentialStore store = CredentialStore.resolve(args, null, Map.of());

        assertEquals("jdoe", store.getUsername());
        assertEquals("CORP", store.getDomain());
        assertArrayEquals("segredo123".toCharArray(), store.getPassword());
        assertFalse(store.isHashOnly());
    }

    @Test
    void resolveViaVariaveisDeAmbienteQuandoArgsAusentes() {
        Map<String, String> env = Map.of("CNTLM_USER", "CORP\\envuser", "CNTLM_PASS", "senhaDoAmbiente");

        CredentialStore store = CredentialStore.resolve(new String[0], null, env);

        assertEquals("envuser", store.getUsername());
        assertEquals("CORP", store.getDomain());
        assertArrayEquals("senhaDoAmbiente".toCharArray(), store.getPassword());
        assertFalse(store.isHashOnly());
    }

    @Test
    void argsCliTemPrioridadeSobreVariaveisDeAmbiente() {
        String[] args = { "--user", "CLI\\cliuser", "--pass", "senhaCli" };
        Map<String, String> env = Map.of("CNTLM_USER", "ENV\\envuser", "CNTLM_PASS", "senhaEnv");

        CredentialStore store = CredentialStore.resolve(args, null, env);

        assertEquals("cliuser", store.getUsername());
        assertEquals("CLI", store.getDomain());
        assertArrayEquals("senhaCli".toCharArray(), store.getPassword());
    }

    @Test
    void usuarioSemDominioUsaDominioDoCntlmIni() throws IOException {
        CntlmConfig config = CntlmConfig.from(IniParser.parse(new StringReader(
                "Domain CORP\nPassNTLMv2 8846F7EAEE8FB117AD06BDD830B7586C\n")));

        CredentialStore store = CredentialStore.resolve(new String[] { "--user", "jdoe" }, config, Map.of());

        assertEquals("jdoe", store.getUsername());
        assertEquals("CORP", store.getDomain());
    }

    @Test
    void hashNoIniPermiteOperarSemSenhaEmTextoClaro() throws IOException {
        CntlmConfig config = CntlmConfig.from(IniParser.parse(new StringReader(
                "Username jdoe\nDomain CORP\nPassNTLMv2 8846F7EAEE8FB117AD06BDD830B7586C\n")));

        CredentialStore store = CredentialStore.resolve(new String[0], config, Map.of());

        assertEquals("jdoe", store.getUsername());
        assertEquals("CORP", store.getDomain());
        assertNull(store.getPassword());
        assertTrue(store.isHashOnly());
    }

    @Test
    void senhaEmTextoClaroTemPrioridadeSobreHashDoIni() throws IOException {
        CntlmConfig config = CntlmConfig.from(IniParser.parse(new StringReader(
                "Username jdoe\nPassNTLMv2 8846F7EAEE8FB117AD06BDD830B7586C\n")));

        CredentialStore store = CredentialStore.resolve(
                new String[] { "--pass", "senhaExplicita" }, config, Map.of());

        assertArrayEquals("senhaExplicita".toCharArray(), store.getPassword());
        assertFalse(store.isHashOnly());
    }

    @Test
    void semUsuarioEmNenhumaFonteLancaExcecao() {
        assertThrows(IllegalStateException.class,
                () -> CredentialStore.resolve(new String[0], null, Map.of()));
    }

    @Test
    void semSenhaSemHashESemConsoleLancaExcecao() throws IOException {
        CntlmConfig config = CntlmConfig.from(IniParser.parse(new StringReader("Username jdoe\n")));

        // Sob o JUnit/Surefire não há console interativo anexado (System.console() == null),
        // então a tentativa de leitura interativa deve falhar de forma explícita.
        IllegalStateException exception = assertThrows(IllegalStateException.class,
                () -> CredentialStore.resolve(new String[0], config, Map.of()));
        assertTrue(exception.getMessage().contains("console"));
    }

    @Test
    void getPasswordRetornaCopiaDefensiva() {
        CredentialStore store = CredentialStore.resolve(
                new String[] { "--user", "jdoe", "--pass", "segredo" }, null, Map.of());

        char[] firstCall = store.getPassword();
        firstCall[0] = 'X';
        char[] secondCall = store.getPassword();

        assertEquals('s', secondCall[0], "mutar a cópia retornada não deveria afetar o estado interno");
    }

    @Test
    void clearZeraASenhaEmMemoria() {
        CredentialStore store = CredentialStore.resolve(
                new String[] { "--user", "jdoe", "--pass", "segredo" }, null, Map.of());

        store.clear();

        char[] afterClear = store.getPassword();
        for (char c : afterClear) {
            assertEquals('\0', c);
        }
    }

    @Test
    void toStringNuncaContemASenhaEmTextoClaro() {
        CredentialStore store = CredentialStore.resolve(
                new String[] { "--user", "jdoe", "--pass", "segredoSecreto" }, null, Map.of());

        String text = store.toString();

        assertTrue(text.contains("****"));
        assertFalse(text.contains("segredoSecreto"));
    }
}
