package br.nom.mattos.flavio.famntlm2;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Representação imutável da configuração de um arquivo {@code cntlm.ini}.
 * Construída a partir do multi-mapa produzido por {@link IniParser}.
 */
public record CntlmConfig(
        String username,
        String domain,
        String workstation,
        List<HostPort> proxies,
        List<ListenAddress> listenAddresses,
        List<String> noProxyPatterns,
        AuthType auth,
        String passNtlmV2,
        String passNt,
        String passLm,
        Integer flags,
        String socks5Proxy,
        String socks5User,
        String socks5Password,
        Integer socks5Port,
        List<TunnelSpec> tunnels
) {

    public CntlmConfig {
        proxies = List.copyOf(proxies);
        listenAddresses = List.copyOf(listenAddresses);
        noProxyPatterns = List.copyOf(noProxyPatterns);
        tunnels = List.copyOf(tunnels);
    }

    public static CntlmConfig parse(Path iniFile) throws IOException {
        return from(IniParser.parse(iniFile));
    }

    public static CntlmConfig from(Map<String, List<String>> raw) throws IOException {
        String username = firstValue(raw, "Username");
        String domain = firstValue(raw, "Domain");
        String workstation = firstValue(raw, "Workstation");

        List<HostPort> proxies = new ArrayList<>();
        for (String value : raw.getOrDefault("Proxy", List.of())) {
            proxies.add(parseHostPort(value));
        }

        List<ListenAddress> listenAddresses = new ArrayList<>();
        for (String value : raw.getOrDefault("Listen", List.of())) {
            listenAddresses.add(parseListenAddress(value));
        }

        List<String> noProxyPatterns = parseNoProxyPatterns(raw.getOrDefault("NoProxy", List.of()));

        String authValue = firstValue(raw, "Auth");
        AuthType auth = authValue == null ? null : parseAuthType(authValue);

        String passNtlmV2 = firstValue(raw, "PassNTLMv2");
        String passNt = firstValue(raw, "PassNT");
        String passLm = firstValue(raw, "PassLM");

        String flagsValue = firstValue(raw, "Flags");
        Integer flags = flagsValue == null ? null : parseFlags(flagsValue);

        String socks5Proxy = firstValue(raw, "SOCKS5Proxy");
        String socks5User = firstValue(raw, "SOCKS5User");
        String socks5Password = firstValue(raw, "SOCKS5Password");

        String socks5PortValue = firstValue(raw, "SOCKS5Port");
        Integer socks5Port = socks5PortValue == null ? null : parsePort(socks5PortValue, socks5PortValue);

        List<TunnelSpec> tunnels = new ArrayList<>();
        for (String value : raw.getOrDefault("Tunnel", List.of())) {
            tunnels.add(parseTunnel(value));
        }

        return new CntlmConfig(username, domain, workstation, proxies, listenAddresses, noProxyPatterns,
                auth, passNtlmV2, passNt, passLm, flags, socks5Proxy, socks5User, socks5Password, socks5Port,
                tunnels);
    }

    private static String firstValue(Map<String, List<String>> raw, String key) {
        List<String> values = raw.get(key);
        return (values == null || values.isEmpty()) ? null : values.get(0);
    }

    private static HostPort parseHostPort(String value) throws ConfigParseException {
        int idx = value.lastIndexOf(':');
        if (idx <= 0 || idx == value.length() - 1) {
            throw new ConfigParseException("Proxy inválido, esperado host:porta: \"" + value + "\"");
        }
        String host = value.substring(0, idx).trim();
        int port = parsePort(value.substring(idx + 1).trim(), value);
        return new HostPort(host, port);
    }

    private static ListenAddress parseListenAddress(String value) throws ConfigParseException {
        int idx = value.lastIndexOf(':');
        if (idx < 0) {
            return new ListenAddress(null, parsePort(value.trim(), value));
        }
        String address = value.substring(0, idx).trim();
        int port = parsePort(value.substring(idx + 1).trim(), value);
        return new ListenAddress(address, port);
    }

    private static TunnelSpec parseTunnel(String value) throws ConfigParseException {
        String[] parts = value.split(":", 3);
        if (parts.length != 3) {
            throw new ConfigParseException(
                    "Tunnel inválido, esperado localport:remotehost:remoteport: \"" + value + "\"");
        }
        int localPort = parsePort(parts[0].trim(), value);
        String remoteHost = parts[1].trim();
        int remotePort = parsePort(parts[2].trim(), value);
        return new TunnelSpec(localPort, remoteHost, remotePort);
    }

    private static List<String> parseNoProxyPatterns(List<String> rawValues) {
        List<String> patterns = new ArrayList<>();
        for (String rawValue : rawValues) {
            for (String token : rawValue.split("[,\\s]+")) {
                String trimmedToken = token.trim();
                if (!trimmedToken.isEmpty()) {
                    patterns.add(trimmedToken);
                }
            }
        }
        return patterns;
    }

    private static AuthType parseAuthType(String value) throws ConfigParseException {
        String normalized = value.trim().toUpperCase(Locale.ROOT);
        for (AuthType type : AuthType.values()) {
            if (type.name().equals(normalized)) {
                return type;
            }
        }
        throw new ConfigParseException("Valor de Auth desconhecido: \"" + value + "\"");
    }

    private static int parseFlags(String value) throws ConfigParseException {
        try {
            return Integer.decode(value.trim());
        } catch (NumberFormatException e) {
            throw new ConfigParseException(
                    "Valor de Flags inválido (esperado hexadecimal, ex.: 0x06820000): \"" + value + "\"");
        }
    }

    private static int parsePort(String portText, String original) throws ConfigParseException {
        try {
            int port = Integer.parseInt(portText);
            if (port < 1 || port > 65535) {
                throw new NumberFormatException("porta fora do intervalo 1-65535");
            }
            return port;
        } catch (NumberFormatException e) {
            throw new ConfigParseException("Porta inválida em \"" + original + "\"");
        }
    }

    public enum AuthType {
        NTLMV2, NTLM, LM, NTLM2SR
    }

    public record HostPort(String host, int port) {
    }

    public record ListenAddress(String address, int port) {
        public boolean hasExplicitAddress() {
            return address != null && !address.isEmpty();
        }
    }

    public record TunnelSpec(int localPort, String remoteHost, int remotePort) {
    }

    public static final class ConfigParseException extends IOException {
        public ConfigParseException(String message) {
            super(message);
        }
    }
}
