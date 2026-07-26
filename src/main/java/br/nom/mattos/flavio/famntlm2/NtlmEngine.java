package br.nom.mattos.flavio.famntlm2;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Base64;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.Set;

/**
 * Orquestra o handshake NTLM (MS-NLMP §3.1): NEGOTIATE → CHALLENGE → AUTHENTICATE.
 * Delega a montagem/parsing de cada mensagem para {@link NtlmNegotiateMessage}/
 * {@link NtlmChallengeMessage}/{@link NtlmAuthenticateMessage} e os cálculos
 * criptográficos para {@link NtlmCrypto}; não mantém estado entre chamadas — cada
 * handshake é conduzido pelo chamador via {@link #buildNegotiate}, depois
 * {@link #parseChallenge} sobre a resposta do servidor, depois
 * {@link #buildAuthenticate}.
 *
 * <p>O modo de autenticação ({@code NTLMv2}, {@code NTLM} ou {@code LM}) é fixado na
 * construção — o engine não faz fallback automático entre modos; "NTLMv2
 * (prioritário)" significa que é o modo recomendado/default quando nada é
 * configurado, não que o engine tenta NTLMv2 e cai para os outros em caso de falha.
 * {@code NTLM2SR} (NTLM2 Session Response, variante com
 * {@code NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY}) não é suportado — ver
 * {@link NtlmCrypto}.</p>
 */
public final class NtlmEngine {

    private static final Logger LOGGER = LoggerFactory.getLogger(NtlmEngine.class);

    private static final Set<NtlmFlags> NEGOTIATE_FLAGS = Set.of(
            NtlmFlags.NTLMSSP_NEGOTIATE_UNICODE,
            NtlmFlags.NTLMSSP_NEGOTIATE_NTLM,
            NtlmFlags.NTLMSSP_REQUEST_TARGET,
            NtlmFlags.NTLMSSP_NEGOTIATE_OEM_DOMAIN_SUPPLIED,
            NtlmFlags.NTLMSSP_NEGOTIATE_OEM_WORKSTATION_SUPPLIED);

    private final CntlmConfig.AuthType authMode;

    public NtlmEngine() {
        this(null);
    }

    public NtlmEngine(CntlmConfig.AuthType authMode) {
        this.authMode = authMode == null ? CntlmConfig.AuthType.NTLMV2 : authMode;
    }

    /** Passo 1/3 — monta a mensagem NEGOTIATE que o cliente envia ao servidor/proxy. */
    public byte[] buildNegotiate(String domain, String workstation) {
        EnumSet<NtlmFlags> flags = EnumSet.copyOf(NEGOTIATE_FLAGS);
        if (domain == null) {
            flags.remove(NtlmFlags.NTLMSSP_NEGOTIATE_OEM_DOMAIN_SUPPLIED);
        }
        if (workstation == null) {
            flags.remove(NtlmFlags.NTLMSSP_NEGOTIATE_OEM_WORKSTATION_SUPPLIED);
        }

        byte[] bytes = new NtlmNegotiateMessage(flags, domain, workstation).toBytes();
        LOGGER.debug("NTLM 1/3 NEGOTIATE: authMode={} domain={} workstation={} flags={} bytes={}",
                authMode, domain, workstation, flags, HexFormat.of().formatHex(bytes));
        return bytes;
    }

    /** Passo 2/3 — faz o parsing da mensagem CHALLENGE recebida do servidor/proxy. */
    public NtlmChallengeMessage parseChallenge(byte[] challengeBytes) throws NtlmMessageException {
        NtlmChallengeMessage challenge = NtlmChallengeMessage.fromBytes(challengeBytes);
        LOGGER.debug(
                "NTLM 2/3 CHALLENGE: serverChallenge={} targetName={} flags={} targetInfo={} bytes={}",
                HexFormat.of().formatHex(challenge.serverChallenge()), challenge.targetName(), challenge.flags(),
                challenge.targetInfo(), HexFormat.of().formatHex(challengeBytes));
        return challenge;
    }

    /**
     * Passo 3/3 — monta a mensagem AUTHENTICATE, calculando as respostas de desafio
     * conforme o modo configurado no construtor.
     *
     * @param password    senha em texto claro; {@code null} se autenticando via
     *                    {@code ntlmv2Hash} (só válido em modo {@code NTLMV2})
     * @param ntlmv2Hash  o {@code PassNTLMv2} do {@code cntlm.ini} — já é o NTLMv2 Hash, não
     *                    a senha; {@code null} se autenticando via {@code password}. Exige
     *                    modo {@code NTLMV2}: os modos {@code NTLM}/{@code LM} usam hashes
     *                    derivados de forma diferente (LMOWFv1/NTOWFv1) e exigem a senha.
     */
    public byte[] buildAuthenticate(NtlmChallengeMessage challenge, String username, String domain, char[] password,
            byte[] ntlmv2Hash) {
        if ((password == null) == (ntlmv2Hash == null)) {
            throw new IllegalArgumentException(
                    "Informe exatamente um de password ou ntlmv2Hash (o outro deve ser null)");
        }

        byte[] serverChallenge = challenge.serverChallenge();
        byte[] lmResponse;
        byte[] ntResponse;

        switch (authMode) {
            case NTLMV2 -> {
                byte[] hash = ntlmv2Hash != null ? ntlmv2Hash : NtlmCrypto.ntlmv2Hash(password, username, domain);
                byte[] targetInfo = MsvAvPair.encodeList(challenge.targetInfo());
                byte[] clientChallenge = NtlmCrypto.randomClientChallenge();
                ntResponse = NtlmCrypto.ntlmv2Response(hash, serverChallenge, clientChallenge,
                        NtlmCrypto.currentFileTime(), targetInfo);
                lmResponse = NtlmCrypto.lmv2Response(hash, serverChallenge, clientChallenge);
            }
            case NTLM -> {
                requirePassword(password, CntlmConfig.AuthType.NTLM);
                ntResponse = NtlmCrypto.ntlmv1Response(NtlmCrypto.ntHash(password), serverChallenge);
                lmResponse = NtlmCrypto.lmv1Response(NtlmCrypto.lmHash(password), serverChallenge);
            }
            case LM -> {
                requirePassword(password, CntlmConfig.AuthType.LM);
                ntResponse = new byte[0];
                lmResponse = NtlmCrypto.lmv1Response(NtlmCrypto.lmHash(password), serverChallenge);
            }
            default -> throw new UnsupportedOperationException(
                    "Auth mode " + authMode + " não é suportado por NtlmEngine (ver NtlmCrypto)");
        }

        byte[] bytes = new NtlmAuthenticateMessage(lmResponse, ntResponse, domain, username, null, null,
                challenge.flags()).toBytes();

        LOGGER.debug("NTLM 3/3 AUTHENTICATE: authMode={} user={} domain={} lmResponse={} ntResponse={} bytes={}",
                authMode, username, domain, HexFormat.of().formatHex(lmResponse),
                HexFormat.of().formatHex(ntResponse), HexFormat.of().formatHex(bytes));
        return bytes;
    }

    private static void requirePassword(char[] password, CntlmConfig.AuthType mode) {
        if (password == null) {
            throw new IllegalStateException(
                    "Auth mode " + mode + " exige a senha em texto claro (não dá para autenticar só com o "
                            + "NTLMv2 Hash do .ini nesse modo)");
        }
    }

    public String toBase64(byte[] msg) {
        return Base64.getEncoder().encodeToString(msg);
    }

    public byte[] fromBase64(String b64) {
        return Base64.getDecoder().decode(b64);
    }
}
