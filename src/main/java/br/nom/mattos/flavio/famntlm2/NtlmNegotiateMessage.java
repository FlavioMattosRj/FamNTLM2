package br.nom.mattos.flavio.famntlm2;

import java.nio.charset.StandardCharsets;
import java.util.EnumSet;
import java.util.Set;

/**
 * Mensagem NTLM NEGOTIATE (tipo 1, MS-NLMP seção 2.2.1.1): a primeira
 * mensagem do handshake NTLM, enviada pelo cliente anunciando as flags que
 * suporta e, opcionalmente, o domínio e o workstation do cliente (só usados
 * quando as flags {@link NtlmFlags#NTLMSSP_NEGOTIATE_OEM_DOMAIN_SUPPLIED} /
 * {@link NtlmFlags#NTLMSSP_NEGOTIATE_OEM_WORKSTATION_SUPPLIED} estão
 * setadas).
 *
 * <p>Domain e Workstation são codificados em OEM (aqui, US-ASCII) — a spec
 * não usa Unicode nesta mensagem, independentemente da flag
 * {@link NtlmFlags#NTLMSSP_NEGOTIATE_UNICODE}, que só afeta as mensagens
 * seguintes. O campo opcional {@code Version} (8 bytes, presente quando
 * {@link NtlmFlags#NTLMSSP_NEGOTIATE_VERSION} está setada) ainda não é
 * lido/escrito por esta classe.</p>
 */
public final class NtlmNegotiateMessage extends NtlmMessageBase {

    private static final int DOMAIN_FIELDS_OFFSET = 16;
    private static final int WORKSTATION_FIELDS_OFFSET = 24;
    private static final int FIXED_HEADER_LENGTH = 32;

    private final EnumSet<NtlmFlags> flags;
    private final String domain;
    private final String workstation;

    public NtlmNegotiateMessage(Set<NtlmFlags> flags, String domain, String workstation) {
        this.flags = EnumSet.noneOf(NtlmFlags.class);
        this.flags.addAll(flags);
        this.domain = domain;
        this.workstation = workstation;
    }

    public Set<NtlmFlags> flags() {
        return EnumSet.copyOf(flags);
    }

    public String domain() {
        return domain;
    }

    public String workstation() {
        return workstation;
    }

    @Override
    public int messageType() {
        return MESSAGE_TYPE_NEGOTIATE;
    }

    public byte[] toBytes() {
        byte[] domainBytes = domain == null ? new byte[0] : domain.getBytes(StandardCharsets.US_ASCII);
        byte[] workstationBytes = workstation == null ? new byte[0] : workstation.getBytes(StandardCharsets.US_ASCII);

        byte[] buffer = new byte[FIXED_HEADER_LENGTH + domainBytes.length + workstationBytes.length];
        writeHeader(buffer, MESSAGE_TYPE_NEGOTIATE);
        writeUInt32LE(buffer, 12, NtlmFlags.encode(flags));

        int offset = writeVariableField(buffer, DOMAIN_FIELDS_OFFSET, domainBytes, FIXED_HEADER_LENGTH);
        writeVariableField(buffer, WORKSTATION_FIELDS_OFFSET, workstationBytes, offset);

        return buffer;
    }

    public static NtlmNegotiateMessage fromBytes(byte[] data) throws NtlmMessageException {
        validateHeader(data, MESSAGE_TYPE_NEGOTIATE);
        if (data.length < FIXED_HEADER_LENGTH) {
            throw new NtlmMessageException(
                    "Mensagem NEGOTIATE curta demais (" + data.length + " bytes, esperado >= "
                            + FIXED_HEADER_LENGTH + ")");
        }

        Set<NtlmFlags> flags = NtlmFlags.decode(readUInt32LE(data, 12));

        SecurityBuffer domainField = SecurityBuffer.read(data, DOMAIN_FIELDS_OFFSET);
        String domain = domainField.len() == 0 ? null : new String(domainField.extract(data), StandardCharsets.US_ASCII);

        SecurityBuffer workstationField = SecurityBuffer.read(data, WORKSTATION_FIELDS_OFFSET);
        String workstation = workstationField.len() == 0 ? null
                : new String(workstationField.extract(data), StandardCharsets.US_ASCII);

        return new NtlmNegotiateMessage(flags, domain, workstation);
    }

    @Override
    public void dump() {
        System.out.println("NTLM NEGOTIATE_MESSAGE (tipo 1)");
        System.out.println("  Flags:");
        for (NtlmFlags flag : flags) {
            System.out.println("    - " + flag);
        }
        System.out.println("  Domain:      " + (domain == null ? "(ausente)" : domain));
        System.out.println("  Workstation: " + (workstation == null ? "(ausente)" : workstation));
        System.out.println("  Bytes:");
        System.out.print(hexDump(toBytes()));
    }
}
