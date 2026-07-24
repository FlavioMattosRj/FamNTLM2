package br.nom.mattos.flavio.famntlm2;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Faz o parsing de arquivos no formato usado pelo {@code cntlm.ini}: uma diretiva
 * por linha, no formato {@code Chave valor} (chave e valor separados pelo primeiro
 * espaço/tab da linha); linhas em branco e comentários iniciados por {@code #} são
 * ignorados. Diretivas podem se repetir (ex.: várias linhas {@code Proxy} ou
 * {@code Listen}); todos os valores são preservados, na ordem em que aparecem no
 * arquivo. A busca por chave é case-insensitive (assim como o próprio cntlm trata
 * suas diretivas).
 */
public final class IniParser {

    private IniParser() {
    }

    public static Map<String, List<String>> parse(Path path) throws IOException {
        try (BufferedReader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            return parse(reader);
        }
    }

    public static Map<String, List<String>> parse(InputStream in) throws IOException {
        return parse(new InputStreamReader(in, StandardCharsets.UTF_8));
    }

    public static Map<String, List<String>> parse(Reader reader) throws IOException {
        Map<String, List<String>> result = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        BufferedReader bufferedReader = (reader instanceof BufferedReader br) ? br : new BufferedReader(reader);

        String line;
        while ((line = bufferedReader.readLine()) != null) {
            String trimmedLine = line.trim();
            if (trimmedLine.isEmpty() || trimmedLine.startsWith("#")) {
                continue;
            }

            int splitIdx = indexOfWhitespace(trimmedLine);
            String key = splitIdx < 0 ? trimmedLine : trimmedLine.substring(0, splitIdx);
            String value = splitIdx < 0 ? "" : trimmedLine.substring(splitIdx).trim();

            result.computeIfAbsent(key, k -> new ArrayList<>()).add(value);
        }

        Map<String, List<String>> frozen = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (Map.Entry<String, List<String>> entry : result.entrySet()) {
            frozen.put(entry.getKey(), List.copyOf(entry.getValue()));
        }
        return Collections.unmodifiableMap(frozen);
    }

    private static int indexOfWhitespace(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (Character.isWhitespace(value.charAt(i))) {
                return i;
            }
        }
        return -1;
    }
}
