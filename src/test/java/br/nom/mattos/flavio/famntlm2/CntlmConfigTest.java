package br.nom.mattos.flavio.famntlm2;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.StringReader;
import java.net.URISyntaxException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CntlmConfigTest {

    @Test
    void parseiaTodosOsCamposDeUmCntlmIniReal() throws IOException, URISyntaxException {
        Path iniFile = Path.of(getClass().getResource("/cntlm-exemplo.ini").toURI());

        CntlmConfig config = CntlmConfig.parse(iniFile);

        assertEquals("jdoe", config.username());
        assertEquals("CORP", config.domain());
        assertEquals("MEUPC", config.workstation());

        assertEquals(List.of(
                new CntlmConfig.HostPort("proxy1.corp.example.com", 8080),
                new CntlmConfig.HostPort("proxy2.corp.example.com", 3128)
        ), config.proxies());

        assertEquals(List.of(
                new CntlmConfig.ListenAddress(null, 3128),
                new CntlmConfig.ListenAddress("127.0.0.1", 3129)
        ), config.listenAddresses());
        assertTrue(config.listenAddresses().get(1).hasExplicitAddress());

        assertEquals(List.of("localhost", "127.0.0.*", "*.local", "10.0.0.*"), config.noProxyPatterns());

        assertEquals(CntlmConfig.AuthType.NTLMV2, config.auth());

        assertEquals("8846F7EAEE8FB117AD06BDD830B7586C", config.passNtlmV2());
        assertEquals("E19CCF75EE54E106", config.passNt());
        assertEquals("2A9C4AA96C8CD1EF", config.passLm());

        assertEquals(0x06820000, config.flags());

        assertEquals("8010", config.socks5Proxy());
        assertEquals("socksuser", config.socks5User());
        assertEquals("sockspass", config.socks5Password());
        assertEquals(8010, config.socks5Port());

        assertEquals(List.of(
                new CntlmConfig.TunnelSpec(20022, "localhost", 22),
                new CntlmConfig.TunnelSpec(23306, "dbserver.corp.example.com", 3306)
        ), config.tunnels());
    }

    @Test
    void camposAusentesViramNuloOuListaVazia() throws IOException {
        Map<String, List<String>> raw = IniParser.parse(new StringReader("Username soloUser\n"));

        CntlmConfig config = CntlmConfig.from(raw);

        assertEquals("soloUser", config.username());
        assertNull(config.domain());
        assertNull(config.auth());
        assertNull(config.flags());
        assertNull(config.socks5Port());
        assertEquals(List.of(), config.proxies());
        assertEquals(List.of(), config.listenAddresses());
        assertEquals(List.of(), config.noProxyPatterns());
        assertEquals(List.of(), config.tunnels());
    }

    @Test
    void listasRetornadasSaoImutaveis() throws IOException {
        Map<String, List<String>> raw = IniParser.parse(new StringReader("Proxy proxy.example.com:8080\n"));
        CntlmConfig config = CntlmConfig.from(raw);

        assertThrows(UnsupportedOperationException.class, () -> config.proxies().add(
                new CntlmConfig.HostPort("outro", 1)));
    }

    @Test
    void authInvalidoLancaConfigParseException() throws IOException {
        Map<String, List<String>> raw = IniParser.parse(new StringReader("Auth Kerberos\n"));

        assertThrows(CntlmConfig.ConfigParseException.class, () -> CntlmConfig.from(raw));
    }

    @Test
    void proxySemPortaLancaConfigParseException() throws IOException {
        Map<String, List<String>> raw = IniParser.parse(new StringReader("Proxy proxy.example.com\n"));

        assertThrows(CntlmConfig.ConfigParseException.class, () -> CntlmConfig.from(raw));
    }

    @Test
    void tunnelMalFormadoLancaConfigParseException() throws IOException {
        Map<String, List<String>> raw = IniParser.parse(new StringReader("Tunnel 20022:localhost\n"));

        assertThrows(CntlmConfig.ConfigParseException.class, () -> CntlmConfig.from(raw));
    }

    @Test
    void flagsInvalidoLancaConfigParseException() throws IOException {
        Map<String, List<String>> raw = IniParser.parse(new StringReader("Flags nao-e-hex\n"));

        assertThrows(CntlmConfig.ConfigParseException.class, () -> CntlmConfig.from(raw));
    }
}
