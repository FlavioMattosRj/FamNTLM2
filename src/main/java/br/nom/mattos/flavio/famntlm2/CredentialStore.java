package br.nom.mattos.flavio.famntlm2;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.Console;
import java.util.Arrays;
import java.util.Map;

/**
 * Resolve as credenciais NTLM (usuário, domínio e senha) em ordem de prioridade:
 * argumentos de linha de comando ({@code --user DOMAIN\User}, {@code --pass senha}),
 * variáveis de ambiente ({@code CNTLM_USER}, {@code CNTLM_PASS}), o
 * {@link CntlmConfig} carregado do {@code cntlm.ini} e, por fim, leitura
 * interativa via {@link Console#readPassword}.
 *
 * <p>A senha nunca é mantida como {@link String} (que permaneceria na memória
 * indefinidamente até a coleta de lixo, sem como ser explicitamente apagada)
 * nem logada em texto claro — todo log referente a ela usa o literal
 * {@code "****"}. Quando o {@code cntlm.ini} já traz um hash pré-calculado
 * (PassNTLMv2/PassNT/PassLM) e nenhuma senha em texto claro é fornecida
 * explicitamente, {@link #isHashOnly()} retorna {@code true} e
 * {@link #getPassword()} retorna {@code null} — o chamador deve então usar os
 * hashes do próprio {@link CntlmConfig} para autenticar.</p>
 *
 * <p><b>Nota de segurança:</b> passar a senha via {@code --pass} deixa-a
 * visível a outros processos do mesmo usuário (ex.: {@code ps}/Gerenciador de
 * Tarefas) na maioria dos sistemas operacionais. Prefira {@code CNTLM_PASS} ou
 * o prompt interativo quando possível.</p>
 */
public final class CredentialStore {

    private static final Logger LOGGER = LoggerFactory.getLogger(CredentialStore.class);

    private final String username;
    private final String domain;
    private final char[] password;
    private final boolean hashOnly;

    private CredentialStore(String username, String domain, char[] password, boolean hashOnly) {
        this.username = username;
        this.domain = domain;
        this.password = password;
        this.hashOnly = hashOnly;
    }

    public static CredentialStore resolve(String[] args, CntlmConfig config) {
        return resolve(args, config, System.getenv());
    }

    /**
     * Variante que recebe o mapa de variáveis de ambiente explicitamente
     * (em vez de {@link System#getenv()}), usada nos testes para simular
     * {@code CNTLM_USER}/{@code CNTLM_PASS} sem depender do ambiente real do
     * processo.
     */
    public static CredentialStore resolve(String[] args, CntlmConfig config, Map<String, String> environment) {
        String userArg = extractArgValue(args, "--user");
        String passArg = extractArgValue(args, "--pass");

        String envUser = environment.get("CNTLM_USER");
        String envPass = environment.get("CNTLM_PASS");

        String rawUsername = firstNonBlank(userArg, envUser, config == null ? null : config.username());
        if (rawUsername == null) {
            throw new IllegalStateException(
                    "Nenhum usuário foi fornecido (--user, CNTLM_USER ou Username no cntlm.ini)");
        }

        String[] domainAndUser = splitDomainUser(rawUsername);
        String domain = domainAndUser[0] != null ? domainAndUser[0] : (config == null ? null : config.domain());
        String username = domainAndUser[1];

        boolean hashAvailable = config != null
                && (config.passNtlmV2() != null || config.passNt() != null || config.passLm() != null);

        char[] password;
        boolean hashOnly;
        if (passArg != null) {
            password = passArg.toCharArray();
            hashOnly = false;
            LOGGER.info("Senha resolvida via --pass para o usuário {} (valor: ****)", username);
        } else if (envPass != null) {
            password = envPass.toCharArray();
            hashOnly = false;
            LOGGER.info("Senha resolvida via variável de ambiente CNTLM_PASS para o usuário {} (valor: ****)",
                    username);
        } else if (hashAvailable) {
            password = null;
            hashOnly = true;
            LOGGER.info("Nenhuma senha em texto claro fornecida; usando hash NTLM do cntlm.ini para o usuário {}",
                    username);
        } else {
            password = readPasswordFromConsole(username);
            hashOnly = false;
        }

        return new CredentialStore(username, domain, password, hashOnly);
    }

    public String getUsername() {
        return username;
    }

    public String getDomain() {
        return domain;
    }

    /**
     * @return cópia defensiva da senha em texto claro, ou {@code null} se
     *         {@link #isHashOnly()} for {@code true} (autenticação via hash do
     *         cntlm.ini). O chamador é responsável por zerar o array retornado
     *         (ex.: {@code Arrays.fill(pwd, '\0')}) assim que terminar de usá-lo.
     */
    public char[] getPassword() {
        return password == null ? null : password.clone();
    }

    /**
     * @return {@code true} quando não há senha em texto claro disponível e a
     *         autenticação deve usar os hashes pré-calculados do cntlm.ini
     *         (PassNTLMv2/PassNT/PassLM).
     */
    public boolean isHashOnly() {
        return hashOnly;
    }

    /** Zera a senha mantida em memória; chame quando as credenciais não forem mais necessárias. */
    public void clear() {
        if (password != null) {
            Arrays.fill(password, '\0');
        }
    }

    @Override
    public String toString() {
        return "CredentialStore[username=" + username + ", domain=" + domain
                + ", password=****, hashOnly=" + hashOnly + "]";
    }

    private static char[] readPasswordFromConsole(String username) {
        Console console = System.console();
        if (console == null) {
            throw new IllegalStateException(
                    "Nenhuma senha foi fornecida (--pass, CNTLM_PASS ou hash no cntlm.ini) e não há console "
                            + "interativo disponível para solicitá-la");
        }
        char[] password = console.readPassword("Senha para %s: ", username);
        if (password == null) {
            throw new IllegalStateException("Leitura da senha interrompida (fim de stream) sem nenhum caractere digitado");
        }
        LOGGER.info("Senha lida interativamente do console para o usuário {} (valor: ****)", username);
        return password;
    }

    private static String[] splitDomainUser(String value) {
        int idx = value.indexOf('\\');
        if (idx < 0) {
            return new String[] { null, value };
        }
        return new String[] { value.substring(0, idx), value.substring(idx + 1) };
    }

    private static String extractArgValue(String[] args, String flag) {
        for (int i = 0; i < args.length - 1; i++) {
            if (flag.equals(args[i])) {
                return args[i + 1];
            }
        }
        return null;
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }
}
