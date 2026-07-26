package br.nom.mattos.flavio.famntlm2;

import java.util.Optional;

/**
 * Identificador do tipo de valor de um {@code AV_PAIR} (MS-NLMP, seção
 * 2.2.2.1), usado na lista {@code TargetInfo} da mensagem CHALLENGE.
 */
public enum MsvAvId {

    MsvAvEOL(0x0000),
    MsvAvNbComputerName(0x0001),
    MsvAvNbDomainName(0x0002),
    MsvAvDnsComputerName(0x0003),
    MsvAvDnsDomainName(0x0004),
    MsvAvDnsTreeName(0x0005),
    MsvAvFlags(0x0006),
    MsvAvTimestamp(0x0007),
    MsvAvSingleHost(0x0008),
    MsvAvTargetName(0x0009),
    MsvAvChannelBindings(0x000A);

    private final int id;

    MsvAvId(int id) {
        this.id = id;
    }

    /** @return o {@code AvId} (2 bytes) correspondente a este tipo. */
    public int id() {
        return id;
    }

    /** @return o tipo correspondente a {@code id}, ou vazio se não for reconhecido (ex.: extensão futura da spec). */
    public static Optional<MsvAvId> fromId(int id) {
        for (MsvAvId value : values()) {
            if (value.id == id) {
                return Optional.of(value);
            }
        }
        return Optional.empty();
    }
}
