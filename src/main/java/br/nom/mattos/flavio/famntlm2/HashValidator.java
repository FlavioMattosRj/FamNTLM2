package br.nom.mattos.flavio.famntlm2;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * Ferramenta CLI standalone para diagnosticar "meu {@code cntlm.ini} está correto?":
 * recalcula o hash NTLM a partir do usuário/senha fornecidos e compara com o hash gravado
 * no {@code cntlm.ini} ({@code PassNTLMv2}, ou {@code PassNT}/{@code PassLM} na ausência
 * dele), e testa esse hash diretamente contra o proxy corporativo real, reusando o
 * handshake do {@link NtlmDebugger}.
 *
 * <p>Uso:
 * <pre>
 * java -cp FamNTLM2.jar br.nom.mattos.flavio.famntlm2.HashValidator \
 *   --config cntlm.ini --user CORP\jdoe --pass senha --proxy proxy.corp.example.com:8080
 * </pre></p>
 *
 * <p>Quando o {@code cntlm.ini} só tem {@code PassNT}/{@code PassLM} (sem
 * {@code PassNTLMv2}), o teste contra o proxy usa a senha para calcular um hash NTLMv2 na
 * hora — {@link NtlmEngine} não tem como injetar um hash NT/LM legado direto na conexão
 * (só o NTLMv2 Hash, via {@code PassNTLMv2}), então nesse caso o "teste direto do hash"
 * vira, na prática, um teste da senha.</p>
 */
public final class HashValidator {

    private static final String DEFAULT_TARGET = "http://example.com";

    private HashValidator() {
    }

    public static void main(String[] args) {
        Args parsed;
        try {
            parsed = Args.parse(args);
        } catch (IllegalArgumentException e) {
            System.err.println("Erro: " + e.getMessage());
            System.err.println(Args.usage());
            System.exit(1);
            return;
        }

        try {
            boolean ok = run(parsed);
            System.exit(ok ? 0 : 1);
        } catch (Exception e) {
            System.err.println("Falha ao validar: " + e.getMessage());
            System.exit(1);
        } finally {
            Arrays.fill(parsed.password(), '\0');
        }
    }

    private static boolean run(Args args) throws IOException {
        CntlmConfig config = CntlmConfig.parse(args.configPath());

        System.out.println("=== HashValidator ===");
        System.out.println("cntlm.ini: " + args.configPath());
        System.out.println("Usuário:   " + (args.domain() == null ? "" : args.domain() + "\\") + args.username());
        System.out.println();

        HashCheck hashCheck = checkHash(config, args);
        printHashReport(hashCheck);

        ProxyCheck proxyCheck = checkProxy(args, hashCheck);
        printProxyReport(proxyCheck);

        boolean overallOk = (hashCheck.kind() == PassKind.NONE || hashCheck.match()) && proxyCheck.success();
        System.out.println("=== Diagnóstico ===");
        System.out.println(overallOk ? "cntlm.ini parece correto." : "cntlm.ini parece ter um problema — ver acima.");
        return overallOk;
    }

    private static HashCheck checkHash(CntlmConfig config, Args args) {
        if (config.passNtlmV2() != null) {
            String calculated = HexFormat.of()
                    .formatHex(NtlmCrypto.ntlmv2Hash(args.password(), args.username(), args.domain()));
            return new HashCheck(PassKind.NTLMV2, config.passNtlmV2(), calculated,
                    calculated.equalsIgnoreCase(config.passNtlmV2()));
        }
        if (config.passNt() != null) {
            String calculated = HexFormat.of().formatHex(NtlmCrypto.ntHash(args.password()));
            return new HashCheck(PassKind.NT, config.passNt(), calculated, calculated.equalsIgnoreCase(config.passNt()));
        }
        if (config.passLm() != null) {
            String calculated = HexFormat.of().formatHex(NtlmCrypto.lmHash(args.password()));
            return new HashCheck(PassKind.LM, config.passLm(), calculated, calculated.equalsIgnoreCase(config.passLm()));
        }
        return new HashCheck(PassKind.NONE, null, null, false);
    }

    private static void printHashReport(HashCheck check) {
        System.out.println("--- Comparação de hash ---");
        if (check.kind() == PassKind.NONE) {
            System.out.println("O cntlm.ini não tem PassNTLMv2, PassNT nem PassLM configurado — nada para comparar.");
            System.out.println();
            return;
        }
        System.out.println("Tipo de hash no .ini: " + check.kind());
        System.out.println("Hash no .ini:         " + check.iniHashHex());
        System.out.println("Hash calculado:       " + check.calculatedHashHex());
        System.out.println("Batem?                " + (check.match() ? "SIM" : "NÃO"));
        System.out.println();
    }

    private static ProxyCheck checkProxy(Args args, HashCheck hashCheck) {
        boolean testingHashDirectly = hashCheck.kind() == PassKind.NTLMV2;
        byte[] ntlmv2Hash = testingHashDirectly ? HexFormat.of().parseHex(hashCheck.iniHashHex()) : null;
        char[] password = testingHashDirectly ? null : args.password();

        System.out.println("--- Teste contra o proxy ---");
        System.out.println(testingHashDirectly
                ? "Testando o PassNTLMv2 do .ini diretamente (sem a senha)."
                : "Sem PassNTLMv2 no .ini — testando com a senha (calcula um NTLMv2 Hash na hora).");
        System.out.println();

        try {
            NtlmDebugger.ProbeResult result = NtlmDebugger.probe(args.proxyHost(), args.proxyPort(), args.username(),
                    args.domain(), password, ntlmv2Hash, DEFAULT_TARGET, false);

            NtlmDebugger.ProxyResponseInfo finalResponse = result.authenticateResponse() != null
                    ? result.authenticateResponse() : result.negotiateResponse();
            String authMode = result.challenge() != null ? detectAuthMode(result.challenge())
                    : "(CHALLENGE não recebido — ver resposta ao NEGOTIATE acima)";

            return new ProxyCheck(result.succeeded(), finalResponse.statusCode(), authMode);
        } catch (IOException e) {
            System.out.println("Erro ao contatar o proxy: " + e.getMessage());
            return new ProxyCheck(false, -1, "(indisponível — falha de conexão)");
        }
    }

    private static void printProxyReport(ProxyCheck check) {
        System.out.println();
        System.out.println("Teste contra proxy: " + (check.success() ? "SUCESSO" : "FALHA")
                + (check.statusCode() >= 0 ? " (HTTP " + check.statusCode() + ")" : ""));
        System.out.println("Auth mode detectado pelo servidor: " + check.authModeDetected());
        System.out.println();
    }

    /**
     * Heurística best-effort a partir das flags/TargetInfo do CHALLENGE — o servidor não
     * declara "eu exijo NTLMv2" explicitamente; isso é inferido de sinais indiretos.
     */
    private static String detectAuthMode(NtlmChallengeMessage challenge) {
        boolean hasTargetInfo = challenge.flags().contains(NtlmFlags.NTLMSSP_NEGOTIATE_TARGET_INFO)
                && !challenge.targetInfo().isEmpty();
        boolean extendedSecurity = challenge.flags().contains(NtlmFlags.NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY);

        if (hasTargetInfo) {
            return "NTLMv2 (TargetInfo presente no CHALLENGE)";
        }
        if (extendedSecurity) {
            return "NTLM2 Session Response / Extended Session Security (sem TargetInfo — não suportado por este "
                    + "NtlmEngine)";
        }
        return "NTLM v1 clássico (sem TargetInfo nem Extended Session Security)";
    }

    private enum PassKind {
        NTLMV2, NT, LM, NONE
    }

    private record HashCheck(PassKind kind, String iniHashHex, String calculatedHashHex, boolean match) {
    }

    private record ProxyCheck(boolean success, int statusCode, String authModeDetected) {
    }

    private record Args(Path configPath, String username, String domain, char[] password, String proxyHost,
            int proxyPort) {

        static Args parse(String[] args) {
            String configPath = requireArg(args, "--config");
            String user = requireArg(args, "--user");
            String pass = requireArg(args, "--pass");
            String proxy = requireArg(args, "--proxy");

            int backslashIdx = user.indexOf('\\');
            String domain = backslashIdx > 0 ? user.substring(0, backslashIdx) : null;
            String username = backslashIdx > 0 ? user.substring(backslashIdx + 1) : user;

            int colonIdx = proxy.lastIndexOf(':');
            if (colonIdx <= 0 || colonIdx == proxy.length() - 1) {
                throw new IllegalArgumentException("--proxy deve estar no formato host:porta: \"" + proxy + "\"");
            }
            String proxyHost = proxy.substring(0, colonIdx);
            int proxyPort;
            try {
                proxyPort = Integer.parseInt(proxy.substring(colonIdx + 1));
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Porta inválida em --proxy: \"" + proxy + "\"");
            }

            return new Args(Path.of(configPath), username, domain, pass.toCharArray(), proxyHost, proxyPort);
        }

        private static String requireArg(String[] args, String flag) {
            for (int i = 0; i < args.length - 1; i++) {
                if (flag.equals(args[i])) {
                    return args[i + 1];
                }
            }
            throw new IllegalArgumentException("Argumento obrigatório ausente: " + flag);
        }

        static String usage() {
            return "Uso: HashValidator --config cntlm.ini --user [DOMAIN\\]usuario --pass senha --proxy host:porta";
        }
    }
}
