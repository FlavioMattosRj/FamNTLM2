package br.nom.mattos.flavio.famntlm2;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

/**
 * Faz o parsing manual (sem bibliotecas HTTP externas) da linha de requisição e dos
 * headers de uma requisição HTTP lida diretamente de um {@link InputStream}, byte a byte,
 * para não consumir do stream nenhum byte além do fim dos headers (o corpo/túnel que vier
 * a seguir permanece intacto no stream para quem processar a requisição).
 */
public final class HttpRequestParser {

    private static final int DEFAULT_HTTP_PORT = 80;
    private static final int DEFAULT_HTTPS_PORT = 443;

    private HttpRequestParser() {
    }

    public static HttpRequest parse(InputStream in) throws IOException {
        String firstLine = readLine(in);
        if (firstLine == null || firstLine.isBlank()) {
            throw new MalformedRequestException("Conexão encerrada antes do envio da requisição");
        }

        String[] parts = firstLine.split(" ", 3);
        if (parts.length < 3) {
            throw new MalformedRequestException("Linha de requisição inválida: " + firstLine);
        }
        String method = parts[0];
        String target = parts[1];
        String httpVersion = parts[2].trim();

        Map<String, List<String>> headers = readHeaders(in);
        HostPort hostPort = resolveTarget(method, target, headers);

        return new HttpRequest(method, hostPort.host(), hostPort.port(), httpVersion, headers, firstLine);
    }

    private static Map<String, List<String>> readHeaders(InputStream in) throws IOException {
        Map<String, List<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        while (true) {
            String line = readLine(in);
            if (line == null) {
                throw new MalformedRequestException("Conexão encerrada antes do fim dos headers");
            }
            if (line.isEmpty()) {
                break;
            }
            int colonIdx = line.indexOf(':');
            if (colonIdx < 0) {
                continue;
            }
            String name = line.substring(0, colonIdx).trim();
            String value = line.substring(colonIdx + 1).trim();
            if (name.isEmpty()) {
                continue;
            }
            headers.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
        }

        Map<String, List<String>> frozen = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            frozen.put(entry.getKey(), List.copyOf(entry.getValue()));
        }
        return Collections.unmodifiableMap(frozen);
    }

    private static HostPort resolveTarget(String method, String target, Map<String, List<String>> headers)
            throws MalformedRequestException {
        if ("CONNECT".equalsIgnoreCase(method)) {
            return parseAuthority(target, -1)
                    .orElseThrow(() -> new MalformedRequestException(
                            "CONNECT sem autoridade host:porta válida: " + target));
        }

        if (isAbsoluteUrl(target)) {
            Optional<HostPort> fromUrl = parseAbsoluteUrl(target);
            if (fromUrl.isPresent()) {
                return fromUrl.get();
            }
        }

        List<String> hostHeader = headers.get("Host");
        if (hostHeader != null && !hostHeader.isEmpty()) {
            return parseAuthority(hostHeader.get(0), DEFAULT_HTTP_PORT)
                    .orElseThrow(() -> new MalformedRequestException(
                            "Header Host inválido: " + hostHeader.get(0)));
        }

        throw new MalformedRequestException(
                "Não foi possível determinar o host de destino (sem URL absoluta e sem header Host): " + target);
    }

    static boolean isAbsoluteUrl(String target) {
        int schemeEnd = target.indexOf("://");
        if (schemeEnd <= 0) {
            return false;
        }
        String scheme = target.substring(0, schemeEnd);
        for (int i = 0; i < scheme.length(); i++) {
            if (!Character.isLetter(scheme.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static Optional<HostPort> parseAbsoluteUrl(String target) {
        try {
            URI uri = new URI(target);
            String host = uri.getHost();
            if (host == null) {
                return Optional.empty();
            }
            int port = uri.getPort();
            if (port == -1) {
                port = "https".equalsIgnoreCase(uri.getScheme()) ? DEFAULT_HTTPS_PORT : DEFAULT_HTTP_PORT;
            }
            return Optional.of(new HostPort(host, port));
        } catch (URISyntaxException e) {
            return Optional.empty();
        }
    }

    /**
     * Faz o parsing de uma autoridade no formato {@code host:porta}, {@code host} ou
     * {@code [ipv6]:porta}, usada tanto pelo alvo do CONNECT quanto pelo header Host.
     */
    private static Optional<HostPort> parseAuthority(String authority, int defaultPort) {
        if (authority == null || authority.isBlank()) {
            return Optional.empty();
        }
        authority = authority.trim();

        String host;
        String portPart = null;
        if (authority.startsWith("[")) {
            int closeBracket = authority.indexOf(']');
            if (closeBracket < 0) {
                return Optional.empty();
            }
            host = authority.substring(1, closeBracket);
            String remainder = authority.substring(closeBracket + 1);
            if (remainder.startsWith(":")) {
                portPart = remainder.substring(1);
            }
        } else {
            int colonIdx = authority.lastIndexOf(':');
            if (colonIdx > 0) {
                host = authority.substring(0, colonIdx);
                portPart = authority.substring(colonIdx + 1);
            } else {
                host = authority;
            }
        }

        if (host.isEmpty()) {
            return Optional.empty();
        }

        int port = defaultPort;
        if (portPart != null && !portPart.isEmpty()) {
            try {
                port = Integer.parseInt(portPart);
            } catch (NumberFormatException e) {
                return Optional.empty();
            }
        }
        if (port == -1) {
            return Optional.empty();
        }

        return Optional.of(new HostPort(host, port));
    }

    /**
     * Lê uma linha terminada em CRLF ou LF diretamente do stream, um byte por vez,
     * sem introduzir buffer próprio além do necessário para montar a linha atual.
     *
     * @return a linha (sem o terminador) ou {@code null} se o stream terminou sem
     *         nenhum byte disponível (fim de conexão)
     */
    static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream(128);
        int b;
        boolean sawAnyByte = false;
        while ((b = in.read()) != -1) {
            sawAnyByte = true;
            if (b == '\n') {
                byte[] bytes = buffer.toByteArray();
                int len = bytes.length;
                if (len > 0 && bytes[len - 1] == '\r') {
                    len--;
                }
                return new String(bytes, 0, len, StandardCharsets.ISO_8859_1);
            }
            buffer.write(b);
        }
        if (!sawAnyByte) {
            return null;
        }
        return buffer.toString(StandardCharsets.ISO_8859_1);
    }

    private record HostPort(String host, int port) {
    }

    public static final class MalformedRequestException extends IOException {
        public MalformedRequestException(String message) {
            super(message);
        }
    }
}
