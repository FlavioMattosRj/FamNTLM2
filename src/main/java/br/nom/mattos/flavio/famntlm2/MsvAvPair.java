package br.nom.mattos.flavio.famntlm2;

import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

/**
 * Um par {@code AV_PAIR} (MS-NLMP, seção 2.2.2.1): um {@code AvId} de 2 bytes
 * identificando o tipo do valor, seguido do valor em si (cujo tamanho, {@code
 * AvLen}, também ocupa 2 bytes na representação binária). Usado na lista
 * {@code TargetInfo} da mensagem CHALLENGE; o terminador da lista é o par
 * {@code MsvAvEOL} com valor vazio.
 */
public record MsvAvPair(int avId, byte[] value) {

    public MsvAvPair {
        value = value.clone();
    }

    @Override
    public byte[] value() {
        return value.clone();
    }

    /** @return o tipo conhecido deste par, ou vazio se {@code avId} não for reconhecido. */
    public Optional<MsvAvId> knownType() {
        return MsvAvId.fromId(avId);
    }

    public static MsvAvPair eol() {
        return new MsvAvPair(MsvAvId.MsvAvEOL.id(), new byte[0]);
    }

    /**
     * Serializa uma lista de pares (sem o terminador {@code MsvAvEOL}, que é adicionado aqui)
     * de volta para os bytes crus do campo {@code TargetInfo}/{@code AvPairs} — o formato
     * esperado por {@link NtlmCrypto#ntlmv2Response}.
     */
    public static byte[] encodeList(List<MsvAvPair> pairs) {
        int length = 4; // terminador MsvAvEOL (AvId=0, AvLen=0)
        for (MsvAvPair pair : pairs) {
            length += 4 + pair.value.length;
        }

        byte[] bytes = new byte[length];
        int pos = 0;
        for (MsvAvPair pair : pairs) {
            bytes[pos] = (byte) (pair.avId & 0xFF);
            bytes[pos + 1] = (byte) ((pair.avId >>> 8) & 0xFF);
            bytes[pos + 2] = (byte) (pair.value.length & 0xFF);
            bytes[pos + 3] = (byte) ((pair.value.length >>> 8) & 0xFF);
            System.arraycopy(pair.value, 0, bytes, pos + 4, pair.value.length);
            pos += 4 + pair.value.length;
        }
        // últimos 4 bytes (MsvAvEOL) permanecem zero
        return bytes;
    }

    @Override
    public String toString() {
        String name = knownType().map(Enum::name).orElse("0x" + Integer.toHexString(avId));
        return "AV_PAIR[" + name + ", len=" + value.length + ", value=" + HexFormat.of().formatHex(value) + "]";
    }
}
