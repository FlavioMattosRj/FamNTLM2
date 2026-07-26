package br.nom.mattos.flavio.famntlm2;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

/**
 * Mensagem NTLM CHALLENGE (tipo 2, MS-NLMP seção 2.2.1.2): resposta do
 * servidor/proxy à mensagem NEGOTIATE, contendo o desafio aleatório de 8
 * bytes que o cliente deve usar para calcular as respostas NTLM/NTLMv2, as
 * flags negociadas pelo servidor e, opcionalmente, o nome do alvo ({@code
 * TargetName}) e a lista de pares {@code AV_PAIR} com informações do
 * domínio/servidor ({@code TargetInfo}).
 *
 * <p>Só implementa parsing ({@link #fromBytes(byte[])}) — esta é sempre a
 * mensagem recebida do servidor, nunca construída localmente. O campo
 * opcional {@code Version} (presente quando
 * {@link NtlmFlags#NTLMSSP_NEGOTIATE_VERSION} está setada) ainda não é lido
 * por esta classe.</p>
 */
public final class NtlmChallengeMessage extends NtlmMessageBase {

    public static final int SERVER_CHALLENGE_LENGTH = 8;

    private static final int TARGET_NAME_FIELDS_OFFSET = 12;
    private static final int NEGOTIATE_FLAGS_OFFSET = 20;
    private static final int SERVER_CHALLENGE_OFFSET = 24;
    private static final int TARGET_INFO_FIELDS_OFFSET = 40;
    private static final int FIXED_HEADER_LENGTH = 48;

    private final Set<NtlmFlags> flags;
    private final byte[] serverChallenge;
    private final String targetName;
    private final List<MsvAvPair> targetInfo;
    private final byte[] rawBytes;

    private NtlmChallengeMessage(Set<NtlmFlags> flags, byte[] serverChallenge, String targetName,
            List<MsvAvPair> targetInfo, byte[] rawBytes) {
        this.flags = flags;
        this.serverChallenge = serverChallenge.clone();
        this.targetName = targetName;
        this.targetInfo = List.copyOf(targetInfo);
        this.rawBytes = rawBytes.clone();
    }

    public Set<NtlmFlags> flags() {
        return flags;
    }

    public byte[] serverChallenge() {
        return serverChallenge.clone();
    }

    public String targetName() {
        return targetName;
    }

    public List<MsvAvPair> targetInfo() {
        return targetInfo;
    }

    @Override
    public int messageType() {
        return MESSAGE_TYPE_CHALLENGE;
    }

    public static NtlmChallengeMessage fromBytes(byte[] data) throws NtlmMessageException {
        validateHeader(data, MESSAGE_TYPE_CHALLENGE);
        if (data.length < FIXED_HEADER_LENGTH) {
            throw new NtlmMessageException(
                    "Mensagem CHALLENGE curta demais (" + data.length + " bytes, esperado >= "
                            + FIXED_HEADER_LENGTH + ")");
        }

        Set<NtlmFlags> flags = NtlmFlags.decode(readUInt32LE(data, NEGOTIATE_FLAGS_OFFSET));
        boolean unicode = flags.contains(NtlmFlags.NTLMSSP_NEGOTIATE_UNICODE);

        byte[] serverChallenge = Arrays.copyOfRange(data, SERVER_CHALLENGE_OFFSET,
                SERVER_CHALLENGE_OFFSET + SERVER_CHALLENGE_LENGTH);

        SecurityBuffer targetNameField = SecurityBuffer.read(data, TARGET_NAME_FIELDS_OFFSET);
        String targetName = targetNameField.len() == 0 ? null : decodeString(targetNameField.extract(data), unicode);

        SecurityBuffer targetInfoField = SecurityBuffer.read(data, TARGET_INFO_FIELDS_OFFSET);
        List<MsvAvPair> targetInfo = targetInfoField.len() == 0 ? List.of()
                : parseTargetInfo(targetInfoField.extract(data));

        return new NtlmChallengeMessage(flags, serverChallenge, targetName, targetInfo, data);
    }

    private static List<MsvAvPair> parseTargetInfo(byte[] data) throws NtlmMessageException {
        List<MsvAvPair> pairs = new ArrayList<>();
        int pos = 0;
        while (pos + 4 <= data.length) {
            int avId = readUInt16LE(data, pos);
            int avLen = readUInt16LE(data, pos + 2);
            pos += 4;
            if (avId == MsvAvId.MsvAvEOL.id() && avLen == 0) {
                return List.copyOf(pairs);
            }
            if (pos + avLen > data.length) {
                throw new NtlmMessageException(
                        "AV_PAIR truncado no TargetInfo (avId=" + avId + ", avLen=" + avLen + ")");
            }
            pairs.add(new MsvAvPair(avId, Arrays.copyOfRange(data, pos, pos + avLen)));
            pos += avLen;
        }
        return List.copyOf(pairs);
    }

    private static String decodeString(byte[] bytes, boolean unicode) {
        return new String(bytes, unicode ? StandardCharsets.UTF_16LE : StandardCharsets.US_ASCII);
    }

    @Override
    public void dump() {
        System.out.println("NTLM CHALLENGE_MESSAGE (tipo 2)");
        System.out.println("  Flags:");
        for (NtlmFlags flag : flags) {
            System.out.println("    - " + flag);
        }
        System.out.println("  ServerChallenge: " + HexFormat.of().formatHex(serverChallenge));
        System.out.println("  TargetName:      " + (targetName == null ? "(ausente)" : targetName));
        System.out.println("  TargetInfo:");
        if (targetInfo.isEmpty()) {
            System.out.println("    (ausente)");
        } else {
            for (MsvAvPair pair : targetInfo) {
                System.out.println("    - " + pair);
            }
        }
        System.out.println("  Bytes:");
        System.out.print(hexDump(rawBytes));
    }
}
