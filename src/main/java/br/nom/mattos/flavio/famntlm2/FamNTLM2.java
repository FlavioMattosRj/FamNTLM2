package br.nom.mattos.flavio.famntlm2;

/**
 * Ponto de entrada do jar executável. Uso: {@code java -jar FamNTLM2.jar --port 3128}
 * (porta padrão 3128 se omitida). Delega para {@link ProxyServer}.
 */
public class FamNTLM2 {

    public static void main(String[] args) {
        ProxyServer.main(args);
    }
}
