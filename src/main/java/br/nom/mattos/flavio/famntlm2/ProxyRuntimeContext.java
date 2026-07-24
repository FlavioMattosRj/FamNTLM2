package br.nom.mattos.flavio.famntlm2;

import java.util.List;

/**
 * Agrupa as dependências compartilhadas por todas as conexões atendidas pelo
 * {@link ProxyServer}: o {@link UpstreamConnector} (roteamento direto/proxy), o
 * {@link ProxyStatus} (uptime/conexões ativas), e a configuração/credenciais
 * originais ({@link CntlmConfig}/{@link CredentialStore}, ambos nuláveis quando o
 * proxy roda em modo direto sem {@code --config}) — usados para relatar o modo de
 * autenticação e os proxies configurados tanto no log de startup quanto no
 * endpoint {@code /cntlm-status}.
 */
public record ProxyRuntimeContext(
        UpstreamConnector upstreamConnector,
        ProxyStatus status,
        CntlmConfig config,
        CredentialStore credentials,
        int listenPort
) {

    /** Contexto "modo Fase 1": sem {@code cntlm.ini}, sem credenciais, sempre direto. */
    public static ProxyRuntimeContext direct(int listenPort) {
        return new ProxyRuntimeContext(UpstreamConnector.direct(), new ProxyStatus(), null, null, listenPort);
    }

    public List<CntlmConfig.HostPort> upstreamProxies() {
        return config == null ? List.of() : config.proxies();
    }

    public List<String> noProxyPatterns() {
        return config == null ? List.of() : config.noProxyPatterns();
    }

    /** Descrição curta do proxy upstream "principal" (o primeiro da lista), para o status endpoint. */
    public String describePrimaryUpstreamProxy() {
        List<CntlmConfig.HostPort> proxies = upstreamProxies();
        if (proxies.isEmpty()) {
            return "direto (sem proxy upstream configurado)";
        }
        CntlmConfig.HostPort first = proxies.get(0);
        return first.host() + ":" + first.port();
    }

    /** Descrição do modo de autenticação efetivo: o que está no .ini, ou o que o CredentialStore resolveu. */
    public String describeAuthMode() {
        if (config != null && config.auth() != null) {
            return config.auth().name();
        }
        if (credentials == null) {
            return "nenhuma (modo direto)";
        }
        return credentials.isHashOnly()
                ? "hash-only (PassNTLMv2/PassNT/PassLM do cntlm.ini; NTLM real ainda não implementado)"
                : "texto-claro (Proxy-Authorization Basic placeholder; NTLM real ainda não implementado)";
    }
}
