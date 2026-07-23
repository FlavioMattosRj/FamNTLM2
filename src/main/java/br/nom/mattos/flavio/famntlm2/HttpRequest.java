package br.nom.mattos.flavio.famntlm2;

import java.util.List;
import java.util.Map;

/**
 * Representação estruturada de uma requisição HTTP recebida pelo proxy.
 *
 * @param method       método HTTP (GET, POST, CONNECT, ...), como recebido na linha de requisição
 * @param targetHost   host de destino resolvido (URL absoluta, header Host ou autoridade do CONNECT)
 * @param targetPort   porta de destino resolvida (explícita ou padrão do esquema)
 * @param httpVersion  versão HTTP declarada (ex.: "HTTP/1.1", "HTTP/1.0")
 * @param headers      headers da requisição, indexados por nome de forma case-insensitive;
 *                     cada nome pode ter múltiplos valores, na ordem em que apareceram
 * @param rawFirstLine linha de requisição original, sem o CRLF final
 */
public record HttpRequest(
        String method,
        String targetHost,
        int targetPort,
        String httpVersion,
        Map<String, List<String>> headers,
        String rawFirstLine
) {

    public boolean isConnect() {
        return "CONNECT".equalsIgnoreCase(method);
    }

    public String firstHeader(String name) {
        List<String> values = headers.get(name);
        return (values == null || values.isEmpty()) ? null : values.get(0);
    }
}
