package br.nom.mattos.flavio.famntlm2;

import java.io.IOException;

/**
 * Erro ao fazer parsing de uma mensagem NTLM (MS-NLMP): assinatura ausente/
 * inválida, {@code MessageType} inesperado, ou layout truncado/inconsistente.
 */
public class NtlmMessageException extends IOException {

    public NtlmMessageException(String message) {
        super(message);
    }
}
