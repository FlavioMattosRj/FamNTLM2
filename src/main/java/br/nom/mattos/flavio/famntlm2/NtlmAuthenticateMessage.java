package br.nom.mattos.flavio.famntlm2;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.Set;

/**
 * Mensagem NTLM AUTHENTICATE (tipo 3, MS-NLMP seção 2.2.1.3): última
 * mensagem do handshake, enviada pelo cliente com as respostas de desafio
 * calculadas a partir do {@code ServerChallenge} da mensagem CHALLENGE (LM e
 * NT/NTLMv2), a identidade do usuário (domínio, nome de usuário e
 * workstation) e, opcionalmente, a chave de sessão cifrada ({@code
 * EncryptedRandomSessionKey}, presente apenas quando
 * {@link NtlmFlags#NTLMSSP_NEGOTIATE_KEY_EXCH} foi negociada).
 *
 * <p>{@code Domain}/{@code Username}/{@code Workstation} são codificados em
 * Unicode (UTF-16LE) ou OEM (US-ASCII) conforme a flag
 * {@link NtlmFlags#NTLMSSP_NEGOTIATE_UNICODE} do conjunto de flags — o
 * mesmo negociado na mensagem CHALLENGE, repetido aqui porque o campo
 * {@code NegotiateFlags} faz parte do header fixo desta mensagem. Só
 * implementa serialização ({@link #toBytes()}); os campos opcionais {@code
 * Version} e {@code MIC} ainda não são escritos por esta classe.</p>
 */
public final class NtlmAuthenticateMessage extends NtlmMessageBase {

    private static final int LM_RESPONSE_FIELDS_OFFSET = 12;
    private static final int NT_RESPONSE_FIELDS_OFFSET = 20;
    private static final int DOMAIN_FIELDS_OFFSET = 28;
    private static final int USERNAME_FIELDS_OFFSET = 36;
    private static final int WORKSTATION_FIELDS_OFFSET = 44;
    private static final int SESSION_KEY_FIELDS_OFFSET = 52;
    private static final int NEGOTIATE_FLAGS_OFFSET = 60;
    private static final int FIXED_HEADER_LENGTH = 64;

    private final byte[] lmChallengeResponse;
    private final byte[] ntChallengeResponse;
    private final String domain;
    private final String username;
    private final String workstation;
    private final byte[] encryptedRandomSessionKey;
    private final EnumSet<NtlmFlags> flags;

    public NtlmAuthenticateMessage(byte[] lmChallengeResponse, byte[] ntChallengeResponse, String domain,
            String username, String workstation, byte[] encryptedRandomSessionKey, Set<NtlmFlags> flags) {
        this.lmChallengeResponse = lmChallengeResponse == null ? new byte[0] : lmChallengeResponse.clone();
        this.ntChallengeResponse = ntChallengeResponse == null ? new byte[0] : ntChallengeResponse.clone();
        this.domain = domain;
        this.username = username;
        this.workstation = workstation;
        this.encryptedRandomSessionKey = encryptedRandomSessionKey == null ? null
                : encryptedRandomSessionKey.clone();
        this.flags = EnumSet.noneOf(NtlmFlags.class);
        this.flags.addAll(flags);
    }

    public byte[] lmChallengeResponse() {
        return lmChallengeResponse.clone();
    }

    public byte[] ntChallengeResponse() {
        return ntChallengeResponse.clone();
    }

    public String domain() {
        return domain;
    }

    public String username() {
        return username;
    }

    public String workstation() {
        return workstation;
    }

    public byte[] encryptedRandomSessionKey() {
        return encryptedRandomSessionKey == null ? null : encryptedRandomSessionKey.clone();
    }

    public Set<NtlmFlags> flags() {
        return EnumSet.copyOf(flags);
    }

    @Override
    public int messageType() {
        return MESSAGE_TYPE_AUTHENTICATE;
    }

    public byte[] toBytes() {
        boolean unicode = flags.contains(NtlmFlags.NTLMSSP_NEGOTIATE_UNICODE);
        Charset charset = unicode ? StandardCharsets.UTF_16LE : StandardCharsets.US_ASCII;

        byte[] domainBytes = encode(domain, charset);
        byte[] usernameBytes = encode(username, charset);
        byte[] workstationBytes = encode(workstation, charset);
        byte[] sessionKeyBytes = encryptedRandomSessionKey == null ? new byte[0] : encryptedRandomSessionKey;

        int payloadLength = lmChallengeResponse.length + ntChallengeResponse.length + domainBytes.length
                + usernameBytes.length + workstationBytes.length + sessionKeyBytes.length;
        byte[] buffer = new byte[FIXED_HEADER_LENGTH + payloadLength];

        writeHeader(buffer, MESSAGE_TYPE_AUTHENTICATE);
        writeUInt32LE(buffer, NEGOTIATE_FLAGS_OFFSET, NtlmFlags.encode(flags));

        int offset = writeVariableField(buffer, LM_RESPONSE_FIELDS_OFFSET, lmChallengeResponse, FIXED_HEADER_LENGTH);
        offset = writeVariableField(buffer, NT_RESPONSE_FIELDS_OFFSET, ntChallengeResponse, offset);
        offset = writeVariableField(buffer, DOMAIN_FIELDS_OFFSET, domainBytes, offset);
        offset = writeVariableField(buffer, USERNAME_FIELDS_OFFSET, usernameBytes, offset);
        offset = writeVariableField(buffer, WORKSTATION_FIELDS_OFFSET, workstationBytes, offset);
        writeVariableField(buffer, SESSION_KEY_FIELDS_OFFSET, sessionKeyBytes, offset);

        return buffer;
    }

    private static byte[] encode(String value, Charset charset) {
        return value == null ? new byte[0] : value.getBytes(charset);
    }

    @Override
    public void dump() {
        System.out.println("NTLM AUTHENTICATE_MESSAGE (tipo 3)");
        System.out.println("  Flags:");
        for (NtlmFlags flag : flags) {
            System.out.println("    - " + flag);
        }
        System.out.println("  Domain:                    " + (domain == null ? "(ausente)" : domain));
        System.out.println("  Username:                  " + (username == null ? "(ausente)" : username));
        System.out.println("  Workstation:               " + (workstation == null ? "(ausente)" : workstation));
        System.out.println("  LmChallengeResponse:       " + HexFormat.of().formatHex(lmChallengeResponse));
        System.out.println("  NtChallengeResponse:       " + HexFormat.of().formatHex(ntChallengeResponse));
        System.out.println("  EncryptedRandomSessionKey: " + (encryptedRandomSessionKey == null ? "(ausente)"
                : HexFormat.of().formatHex(encryptedRandomSessionKey)));
        System.out.println("  Bytes:");
        System.out.print(hexDump(toBytes()));
    }
}
