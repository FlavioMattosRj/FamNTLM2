package br.nom.mattos.flavio.famntlm2;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

class NtlmCryptoTest {

    /**
     * Vetor de teste do NTOWFv2/LMOWFv2 (MS-NLMP §3.3.2): para
     * Passwd="Password", User="User", UserDom="Domain", o hash NTLMv2
     * resultante é {@code 0c868a403bfd7a93a3001ef22ef02e3f}. LMOWFv2 é
     * definido pela spec como idêntico a NTOWFv2.
     */
    @Test
    void ntowfv2BateComVetorDaSpec() {
        byte[] ntHash = NtlmCrypto.ntHash("Password".toCharArray());
        byte[] ntlmv2Hash = NtlmCrypto.ntlmv2Hash(ntHash, "User", "Domain");

        assertEquals("0c868a403bfd7a93a3001ef22ef02e3f", HexFormat.of().formatHex(ntlmv2Hash));
        assertArrayEquals(ntlmv2Hash, NtlmCrypto.ntlmv2Hash("Password".toCharArray(), "User", "Domain"));
    }

    /** NTOWFv1 (MS-NLMP §3.3.1): NT Hash de "Password" é {@code a4f49c406510bdcab6824ee7c30fd852}. */
    @Test
    void ntHashBateComVetorNtowfv1DaSpec() {
        assertEquals("a4f49c406510bdcab6824ee7c30fd852",
                HexFormat.of().formatHex(NtlmCrypto.ntHash("Password".toCharArray())));
    }

    /** NT Hash da senha vazia — constante amplamente publicada (ex.: saída padrão de todo dump LM/NTLM). */
    @Test
    void ntHashDaSenhaVaziaEhConstanteConhecida() {
        assertEquals("31d6cfe0d16ae931b73c59d7e0c089c0",
                HexFormat.of().formatHex(NtlmCrypto.ntHash(new char[0])));
    }

    /** LM Hash da senha vazia — constante amplamente publicada (ex.: saída padrão de todo dump LM/NTLM). */
    @Test
    void lmHashDaSenhaVaziaEhConstanteConhecida() {
        assertEquals("aad3b435b51404eeaad3b435b51404ee",
                HexFormat.of().formatHex(NtlmCrypto.lmHash(new char[0])));
    }

    @Test
    void ntlmv1ELmv1ResponseTemVinteEQuatroBytesESaoDeterministicas() {
        byte[] ntHash = NtlmCrypto.ntHash("Password".toCharArray());
        byte[] lmHash = NtlmCrypto.lmHash("Password".toCharArray());
        byte[] serverChallenge = HexFormat.of().parseHex("0102030405060708");

        byte[] ntResponse = NtlmCrypto.ntlmv1Response(ntHash, serverChallenge);
        byte[] lmResponse = NtlmCrypto.lmv1Response(lmHash, serverChallenge);

        assertEquals(24, ntResponse.length);
        assertEquals(24, lmResponse.length);
        assertArrayEquals(ntResponse, NtlmCrypto.ntlmv1Response(ntHash, serverChallenge));
        assertArrayEquals(lmResponse, NtlmCrypto.lmv1Response(lmHash, serverChallenge));
        assertNotEquals(HexFormat.of().formatHex(ntResponse), HexFormat.of().formatHex(lmResponse));
    }

    @Test
    void ntowfv2NaoAplicaUppercaseAoDominio() {
        byte[] ntHash = NtlmCrypto.ntHash("Password".toCharArray());

        byte[] comDominioMinusculo = NtlmCrypto.ntlmv2Hash(ntHash, "User", "domain");
        byte[] comDominioMaiusculo = NtlmCrypto.ntlmv2Hash(ntHash, "User", "DOMAIN");

        // Só o usuário é uppercased pela spec (MS-NLMP 3.3.2); domínios com caixa diferente
        // devem produzir hashes diferentes.
        assertNotEquals(HexFormat.of().formatHex(comDominioMinusculo), HexFormat.of().formatHex(comDominioMaiusculo));
    }

    /**
     * {@code NTProofStr} (e portanto a response inteira) precisa mudar se qualquer um dos
     * insumos mudar — hash, ServerChallenge, ClientChallenge, timestamp ou TargetInfo — e
     * repetir os mesmos insumos precisa reproduzir exatamente os mesmos bytes (nada de
     * aleatoriedade implícita além do ClientChallenge/timestamp explicitamente pedidos).
     */
    @Test
    void ntlmv2ResponseEDeterministicaESensivelACadaInsumo() {
        byte[] ntlmv2Hash = NtlmCrypto.ntlmv2Hash("Password".toCharArray(), "User", "Domain");
        byte[] outroNtlmv2Hash = NtlmCrypto.ntlmv2Hash("OutraSenha".toCharArray(), "User", "Domain");
        byte[] serverChallenge = HexFormat.of().parseHex("0102030405060708");
        byte[] outroServerChallenge = HexFormat.of().parseHex("0807060504030201");
        byte[] clientChallenge = HexFormat.of().parseHex("aaaaaaaaaaaaaaaa");
        byte[] outroClientChallenge = HexFormat.of().parseHex("bbbbbbbbbbbbbbbb");
        byte[] targetInfo = HexFormat.of().parseHex("0000");
        long timestamp = 132000000000000000L;

        byte[] base = NtlmCrypto.ntlmv2Response(ntlmv2Hash, serverChallenge, clientChallenge, timestamp, targetInfo);
        byte[] repeticao = NtlmCrypto.ntlmv2Response(ntlmv2Hash, serverChallenge, clientChallenge, timestamp,
                targetInfo);
        assertArrayEquals(base, repeticao);

        assertNotEquals(HexFormat.of().formatHex(base), HexFormat.of().formatHex(
                NtlmCrypto.ntlmv2Response(outroNtlmv2Hash, serverChallenge, clientChallenge, timestamp, targetInfo)));
        assertNotEquals(HexFormat.of().formatHex(base), HexFormat.of().formatHex(
                NtlmCrypto.ntlmv2Response(ntlmv2Hash, outroServerChallenge, clientChallenge, timestamp, targetInfo)));
        assertNotEquals(HexFormat.of().formatHex(base), HexFormat.of().formatHex(
                NtlmCrypto.ntlmv2Response(ntlmv2Hash, serverChallenge, outroClientChallenge, timestamp, targetInfo)));
        assertNotEquals(HexFormat.of().formatHex(base), HexFormat.of().formatHex(
                NtlmCrypto.ntlmv2Response(ntlmv2Hash, serverChallenge, clientChallenge, timestamp + 1, targetInfo)));
    }

    @Test
    void ntlmv2ResponseComClientChallengeETimestampAutomaticosTemFormatoValido() {
        byte[] ntlmv2Hash = NtlmCrypto.ntlmv2Hash("Password".toCharArray(), "User", "Domain");
        byte[] serverChallenge = HexFormat.of().parseHex("0102030405060708");
        byte[] targetInfo = HexFormat.of().parseHex("0000"); // MsvAvEOL mínimo (AvId=0, AvLen=0)

        byte[] response = NtlmCrypto.ntlmv2Response(ntlmv2Hash, serverChallenge, targetInfo);

        assertEquals(16 + 28 + targetInfo.length, response.length);
        // blob começa em response[16..]; RespType=0x01, HiRespType=0x01, Reserved1/2 zerados
        assertArrayEquals(HexFormat.of().parseHex("0101000000000000"), Arrays.copyOfRange(response, 16, 24));
    }

    @Test
    void lmv2ResponseTemVinteEQuatroBytesETerminaComClientChallenge() {
        byte[] ntlmv2Hash = NtlmCrypto.ntlmv2Hash("Password".toCharArray(), "User", "Domain");
        byte[] serverChallenge = HexFormat.of().parseHex("0102030405060708");
        byte[] clientChallenge = HexFormat.of().parseHex("aaaaaaaaaaaaaaaa");

        byte[] response = NtlmCrypto.lmv2Response(ntlmv2Hash, serverChallenge, clientChallenge);

        assertEquals(24, response.length);
        assertArrayEquals(clientChallenge, Arrays.copyOfRange(response, 16, 24));
    }

    /**
     * "Verificação de hash": o {@code PassNTLMv2} do {@code cntlm.ini} já É o NTLMv2 Hash —
     * dá para calcular a response direto a partir dele (via
     * {@link NtlmCrypto#ntlmv2HashFromHex(String)}), sem nunca ter a senha original em mãos.
     */
    @Test
    void calculaResponseAPartirDoHashDoIniSemPrecisarDaSenha() {
        byte[] ntlmv2HashViaSenha = NtlmCrypto.ntlmv2Hash("Password".toCharArray(), "User", "Domain");
        String passNtlmv2DoIni = HexFormat.of().formatHex(ntlmv2HashViaSenha);

        byte[] ntlmv2HashViaIni = NtlmCrypto.ntlmv2HashFromHex(passNtlmv2DoIni);
        assertArrayEquals(ntlmv2HashViaSenha, ntlmv2HashViaIni);

        byte[] serverChallenge = HexFormat.of().parseHex("0102030405060708");
        byte[] clientChallenge = HexFormat.of().parseHex("aaaaaaaaaaaaaaaa");
        byte[] targetInfo = HexFormat.of().parseHex("0000");

        byte[] responseViaSenha = NtlmCrypto.ntlmv2Response(ntlmv2HashViaSenha, serverChallenge, clientChallenge,
                0L, targetInfo);
        byte[] responseViaIni = NtlmCrypto.ntlmv2Response(ntlmv2HashViaIni, serverChallenge, clientChallenge, 0L,
                targetInfo);

        assertArrayEquals(responseViaSenha, responseViaIni);
    }
}
