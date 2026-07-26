package br.nom.mattos.flavio.famntlm2;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * Base comum às três mensagens do protocolo NTLM (NEGOTIATE, CHALLENGE e
 * AUTHENTICATE), conforme a especificação MS-NLMP. Cuida do que é idêntico
 * nas três: a assinatura {@code "NTLMSSP\0"} (8 bytes) seguida do campo
 * {@code MessageType} (4 bytes, little-endian) que identifica qual das três
 * mensagens está sendo lida — além de utilitários de leitura/escrita
 * little-endian e do layout {@code SecurityBuffer} (Len/MaxLen/Offset) usado
 * por todo campo de tamanho variável (strings, respostas de desafio,
 * TargetInfo etc.).
 *
 * <p>Esta classe cuida apenas da estrutura das mensagens (parsing e
 * serialização); não implementa nenhuma parte criptográfica do protocolo
 * NTLM (cálculo de hashes, respostas de desafio, chaves de sessão etc.).</p>
 */
public abstract class NtlmMessageBase {

    protected static final byte[] SIGNATURE = "NTLMSSP\0".getBytes(StandardCharsets.US_ASCII);
    protected static final int HEADER_LENGTH = 12;

    public static final int MESSAGE_TYPE_NEGOTIATE = 1;
    public static final int MESSAGE_TYPE_CHALLENGE = 2;
    public static final int MESSAGE_TYPE_AUTHENTICATE = 3;

    /** @return o tipo desta mensagem (1, 2 ou 3), conforme o campo {@code MessageType} da spec. */
    public abstract int messageType();

    /** Imprime em {@link System#out} a estrutura da mensagem de forma legível, seguida do dump hexadecimal. */
    public abstract void dump();

    /**
     * Valida a assinatura {@code "NTLMSSP\0"} e o {@code MessageType} de um bloco de bytes
     * recebido.
     *
     * @throws NtlmMessageException se a assinatura não bater, o {@code MessageType} não for o
     *                               esperado, ou o bloco for curto demais para conter sequer o
     *                               header fixo (12 bytes)
     */
    protected static void validateHeader(byte[] data, int expectedMessageType) throws NtlmMessageException {
        if (data.length < HEADER_LENGTH) {
            throw new NtlmMessageException(
                    "Mensagem NTLM curta demais para conter o header (" + data.length + " bytes, esperado >= "
                            + HEADER_LENGTH + ")");
        }
        for (int i = 0; i < SIGNATURE.length; i++) {
            if (data[i] != SIGNATURE[i]) {
                throw new NtlmMessageException("Assinatura NTLM inválida: esperado \"NTLMSSP\\0\", recebido "
                        + HexFormat.of().formatHex(data, 0, SIGNATURE.length));
            }
        }
        int messageType = readUInt32LE(data, 8);
        if (messageType != expectedMessageType) {
            throw new NtlmMessageException(
                    "MessageType NTLM inesperado: esperado " + expectedMessageType + ", recebido " + messageType);
        }
    }

    /** Escreve a assinatura e o {@code MessageType} nos 12 primeiros bytes de {@code buffer}. */
    protected static void writeHeader(byte[] buffer, int messageType) {
        System.arraycopy(SIGNATURE, 0, buffer, 0, SIGNATURE.length);
        writeUInt32LE(buffer, 8, messageType);
    }

    /**
     * Escreve um campo de tamanho variável: grava o {@code SecurityBuffer} (Len/MaxLen/Offset)
     * em {@code fieldsOffset} apontando para {@code payloadOffset}, e copia {@code value} para lá.
     *
     * @return o offset logo após o valor escrito, para encadear o próximo campo do payload
     */
    protected static int writeVariableField(byte[] buffer, int fieldsOffset, byte[] value, int payloadOffset) {
        new SecurityBuffer(value.length, value.length, payloadOffset).write(buffer, fieldsOffset);
        System.arraycopy(value, 0, buffer, payloadOffset, value.length);
        return payloadOffset + value.length;
    }

    protected static int readUInt16LE(byte[] data, int offset) {
        return (data[offset] & 0xFF) | ((data[offset + 1] & 0xFF) << 8);
    }

    protected static void writeUInt16LE(byte[] buffer, int offset, int value) {
        buffer[offset] = (byte) (value & 0xFF);
        buffer[offset + 1] = (byte) ((value >>> 8) & 0xFF);
    }

    protected static int readUInt32LE(byte[] data, int offset) {
        return (data[offset] & 0xFF)
                | ((data[offset + 1] & 0xFF) << 8)
                | ((data[offset + 2] & 0xFF) << 16)
                | ((data[offset + 3] & 0xFF) << 24);
    }

    protected static void writeUInt32LE(byte[] buffer, int offset, int value) {
        buffer[offset] = (byte) (value & 0xFF);
        buffer[offset + 1] = (byte) ((value >>> 8) & 0xFF);
        buffer[offset + 2] = (byte) ((value >>> 16) & 0xFF);
        buffer[offset + 3] = (byte) ((value >>> 24) & 0xFF);
    }

    /** Dump hexadecimal padrão (16 bytes por linha, offset + hex), usado por {@code dump()} nas subclasses. */
    protected static String hexDump(byte[] data) {
        StringBuilder sb = new StringBuilder();
        HexFormat hex = HexFormat.of();
        for (int offset = 0; offset < data.length; offset += 16) {
            int end = Math.min(offset + 16, data.length);
            sb.append(String.format("%04x  ", offset));
            sb.append(hex.formatHex(data, offset, end));
            sb.append(System.lineSeparator());
        }
        return sb.toString();
    }

    /**
     * Campo {@code SecurityBuffer} (Len/MaxLen/Offset, 8 bytes), usado por todo campo de
     * tamanho variável (strings, respostas de desafio, TargetInfo etc.) para apontar a posição
     * e o tamanho do valor real dentro do payload da mensagem.
     */
    protected record SecurityBuffer(int len, int maxLen, int offset) {

        static SecurityBuffer read(byte[] data, int fieldsOffset) {
            int len = readUInt16LE(data, fieldsOffset);
            int maxLen = readUInt16LE(data, fieldsOffset + 2);
            int offset = readUInt32LE(data, fieldsOffset + 4);
            return new SecurityBuffer(len, maxLen, offset);
        }

        void write(byte[] buffer, int fieldsOffset) {
            writeUInt16LE(buffer, fieldsOffset, len);
            writeUInt16LE(buffer, fieldsOffset + 2, maxLen);
            writeUInt32LE(buffer, fieldsOffset + 4, offset);
        }

        byte[] extract(byte[] data) {
            return Arrays.copyOfRange(data, offset, offset + len);
        }
    }
}
