package br.nom.mattos.flavio.famntlm2;

import java.util.EnumSet;
import java.util.Set;

/**
 * Flags do protocolo NTLM (campo {@code NegotiateFlags}, 32 bits), conforme a
 * seção 2.2.2.5 da especificação MS-NLMP. Cada valor representa um bit desse
 * campo, trocado (com significado ligeiramente diferente em cada direção) nas
 * três mensagens do handshake: NEGOTIATE, CHALLENGE e AUTHENTICATE. Bits
 * marcados como reservados pela spec (sem capacidade associada) foram
 * omitidos.
 */
public enum NtlmFlags {

    NTLMSSP_NEGOTIATE_UNICODE(0x00000001),
    NTLM_NEGOTIATE_OEM(0x00000002),
    NTLMSSP_REQUEST_TARGET(0x00000004),
    NTLMSSP_NEGOTIATE_SIGN(0x00000010),
    NTLMSSP_NEGOTIATE_SEAL(0x00000020),
    NTLMSSP_NEGOTIATE_DATAGRAM(0x00000040),
    NTLMSSP_NEGOTIATE_LM_KEY(0x00000080),
    NTLMSSP_NEGOTIATE_NTLM(0x00000200),
    NTLMSSP_NEGOTIATE_ANONYMOUS(0x00000800),
    NTLMSSP_NEGOTIATE_OEM_DOMAIN_SUPPLIED(0x00001000),
    NTLMSSP_NEGOTIATE_OEM_WORKSTATION_SUPPLIED(0x00002000),
    NTLMSSP_NEGOTIATE_ALWAYS_SIGN(0x00008000),
    NTLMSSP_TARGET_TYPE_DOMAIN(0x00010000),
    NTLMSSP_TARGET_TYPE_SERVER(0x00020000),
    NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY(0x00080000),
    NTLMSSP_NEGOTIATE_IDENTIFY(0x00100000),
    NTLMSSP_REQUEST_NON_NT_SESSION_KEY(0x00400000),
    NTLMSSP_NEGOTIATE_TARGET_INFO(0x00800000),
    NTLMSSP_NEGOTIATE_VERSION(0x02000000),
    NTLMSSP_NEGOTIATE_128(0x20000000),
    NTLMSSP_NEGOTIATE_KEY_EXCH(0x40000000),
    NTLMSSP_NEGOTIATE_56(0x80000000);

    private final int mask;

    NtlmFlags(int mask) {
        this.mask = mask;
    }

    /** @return a máscara de bit (32 bits) desta flag dentro do campo {@code NegotiateFlags}. */
    public int mask() {
        return mask;
    }

    /** Decodifica um campo {@code NegotiateFlags} de 32 bits no conjunto de flags correspondente. */
    public static Set<NtlmFlags> decode(int negotiateFlags) {
        EnumSet<NtlmFlags> flags = EnumSet.noneOf(NtlmFlags.class);
        for (NtlmFlags flag : values()) {
            if ((negotiateFlags & flag.mask) != 0) {
                flags.add(flag);
            }
        }
        return flags;
    }

    /** Codifica um conjunto de flags no valor de 32 bits do campo {@code NegotiateFlags}. */
    public static int encode(Set<NtlmFlags> flags) {
        int value = 0;
        for (NtlmFlags flag : flags) {
            value |= flag.mask;
        }
        return value;
    }
}
