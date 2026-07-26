package br.nom.mattos.flavio.famntlm2;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NtlmEngineTest {

    @Test
    void buildNegotiateProduzMensagemTipo1ValidaComDominioEWorkstation() {
        byte[] negotiate = new NtlmEngine().buildNegotiate("CORP", "MEUPC");

        NtlmNegotiateMessage parsed = assertDoesNotThrow(() -> NtlmNegotiateMessage.fromBytes(negotiate));
        assertEquals(1, parsed.messageType());
        assertEquals("CORP", parsed.domain());
        assertEquals("MEUPC", parsed.workstation());
    }

    @Test
    void handshakeCompletoModoNtlmv2ComSenha() throws NtlmMessageException {
        NtlmEngine engine = new NtlmEngine(CntlmConfig.AuthType.NTLMV2);

        byte[] negotiate = engine.buildNegotiate("CORP", "MEUPC");
        assertEquals(1, NtlmNegotiateMessage.fromBytes(negotiate).messageType());

        NtlmChallengeMessage challenge = engine.parseChallenge(buildSyntheticChallenge());
        assertEquals("SERVER", challenge.targetName());

        byte[] authenticate = engine.buildAuthenticate(challenge, "jdoe", "CORP", "Password".toCharArray(), null);

        ParsedAuthenticate parsed = reparseAuthenticate(authenticate);
        assertEquals("jdoe", parsed.username());
        assertEquals("CORP", parsed.domain());
        assertEquals(24, parsed.lmResponse().length);
        // NTProofStr (16) + blob (28 bytes de header fixo + TargetInfo ecoado do desafio sintético)
        assertTrue(parsed.ntResponse().length > 16 + 28);
    }

    @Test
    void handshakeCompletoModoNtlmv2ComHashDoIniSemSenha() throws NtlmMessageException {
        NtlmEngine engine = new NtlmEngine(CntlmConfig.AuthType.NTLMV2);
        byte[] ntlmv2Hash = NtlmCrypto.ntlmv2Hash("Password".toCharArray(), "jdoe", "CORP");

        NtlmChallengeMessage challenge = engine.parseChallenge(buildSyntheticChallenge());
        byte[] authenticate = engine.buildAuthenticate(challenge, "jdoe", "CORP", null, ntlmv2Hash);

        assertEquals("jdoe", reparseAuthenticate(authenticate).username());
    }

    @Test
    void handshakeCompletoModoNtlmClassico() throws NtlmMessageException {
        NtlmEngine engine = new NtlmEngine(CntlmConfig.AuthType.NTLM);

        NtlmChallengeMessage challenge = engine.parseChallenge(buildSyntheticChallenge());
        byte[] authenticate = engine.buildAuthenticate(challenge, "jdoe", "CORP", "Password".toCharArray(), null);

        ParsedAuthenticate parsed = reparseAuthenticate(authenticate);
        assertEquals(24, parsed.lmResponse().length);
        assertEquals(24, parsed.ntResponse().length);
    }

    @Test
    void handshakeCompletoModoLm() throws NtlmMessageException {
        NtlmEngine engine = new NtlmEngine(CntlmConfig.AuthType.LM);

        NtlmChallengeMessage challenge = engine.parseChallenge(buildSyntheticChallenge());
        byte[] authenticate = engine.buildAuthenticate(challenge, "jdoe", "CORP", "Password".toCharArray(), null);

        ParsedAuthenticate parsed = reparseAuthenticate(authenticate);
        assertEquals(24, parsed.lmResponse().length);
        assertEquals(0, parsed.ntResponse().length);
    }

    @Test
    void buildAuthenticateExigeExatamenteUmDePasswordOuHash() throws NtlmMessageException {
        NtlmEngine engine = new NtlmEngine(CntlmConfig.AuthType.NTLMV2);
        NtlmChallengeMessage challenge = engine.parseChallenge(buildSyntheticChallenge());

        assertThrows(IllegalArgumentException.class,
                () -> engine.buildAuthenticate(challenge, "jdoe", "CORP", null, null));
        assertThrows(IllegalArgumentException.class, () -> engine.buildAuthenticate(challenge, "jdoe", "CORP",
                "Password".toCharArray(), new byte[16]));
    }

    @Test
    void modoNtlmSemSenhaFalha() throws NtlmMessageException {
        NtlmEngine engine = new NtlmEngine(CntlmConfig.AuthType.NTLM);
        NtlmChallengeMessage challenge = engine.parseChallenge(buildSyntheticChallenge());
        byte[] hash = new byte[16];

        assertThrows(IllegalStateException.class,
                () -> engine.buildAuthenticate(challenge, "jdoe", "CORP", null, hash));
    }

    @Test
    void base64RoundTrip() {
        NtlmEngine engine = new NtlmEngine();
        byte[] original = engine.buildNegotiate("CORP", "MEUPC");

        String encoded = engine.toBase64(original);
        byte[] decoded = engine.fromBase64(encoded);

        assertArrayEquals(original, decoded);
    }

    private record ParsedAuthenticate(byte[] lmResponse, byte[] ntResponse, String domain, String username) {
    }

    /**
     * {@link NtlmAuthenticateMessage} não expõe {@code fromBytes()} (fora do escopo desta
     * etapa) — decodifica os campos manualmente para conferir o que
     * {@code NtlmEngine#buildAuthenticate} efetivamente serializou.
     */
    private static ParsedAuthenticate reparseAuthenticate(byte[] bytes) {
        assertEquals(3, readUInt32LE(bytes, 8));
        byte[] lmResponse = readVariableField(bytes, 12);
        byte[] ntResponse = readVariableField(bytes, 20);
        String domain = new String(readVariableField(bytes, 28), StandardCharsets.UTF_16LE);
        String username = new String(readVariableField(bytes, 36), StandardCharsets.UTF_16LE);
        return new ParsedAuthenticate(lmResponse, ntResponse, domain, username);
    }

    private static byte[] readVariableField(byte[] data, int fieldsOffset) {
        int len = readUInt16LE(data, fieldsOffset);
        int offset = readUInt32LE(data, fieldsOffset + 4);
        return java.util.Arrays.copyOfRange(data, offset, offset + len);
    }

    private static int readUInt16LE(byte[] data, int offset) {
        return (data[offset] & 0xFF) | ((data[offset + 1] & 0xFF) << 8);
    }

    private static int readUInt32LE(byte[] data, int offset) {
        return (data[offset] & 0xFF) | ((data[offset + 1] & 0xFF) << 8) | ((data[offset + 2] & 0xFF) << 16)
                | ((data[offset + 3] & 0xFF) << 24);
    }

    /** Monta bytes de uma CHALLENGE_MESSAGE sintética válida, com TargetName="SERVER" e um TargetInfo mínimo. */
    private static byte[] buildSyntheticChallenge() {
        byte[] signature = "NTLMSSP\0".getBytes(StandardCharsets.US_ASCII);
        byte[] targetName = "SERVER".getBytes(StandardCharsets.UTF_16LE);
        // AV_PAIR único (MsvAvNbComputerName="SERVER") + terminador MsvAvEOL
        byte[] avValue = "SERVER".getBytes(StandardCharsets.UTF_16LE);
        byte[] targetInfo = new byte[4 + avValue.length + 4];
        writeUInt16LE(targetInfo, 0, MsvAvId.MsvAvNbComputerName.id());
        writeUInt16LE(targetInfo, 2, avValue.length);
        System.arraycopy(avValue, 0, targetInfo, 4, avValue.length);

        int fixedHeaderLength = 48;
        byte[] buffer = new byte[fixedHeaderLength + targetName.length + targetInfo.length];
        System.arraycopy(signature, 0, buffer, 0, signature.length);
        writeUInt32LE(buffer, 8, 2); // MessageType

        int targetNameOffset = fixedHeaderLength;
        writeUInt16LE(buffer, 12, targetName.length);
        writeUInt16LE(buffer, 14, targetName.length);
        writeUInt32LE(buffer, 16, targetNameOffset);
        System.arraycopy(targetName, 0, buffer, targetNameOffset, targetName.length);

        int negotiateFlags = NtlmFlags.encode(Set.of(NtlmFlags.NTLMSSP_NEGOTIATE_UNICODE,
                NtlmFlags.NTLMSSP_NEGOTIATE_NTLM, NtlmFlags.NTLMSSP_NEGOTIATE_TARGET_INFO,
                NtlmFlags.NTLMSSP_TARGET_TYPE_SERVER));
        writeUInt32LE(buffer, 20, negotiateFlags);

        byte[] serverChallenge = HexFormat.of().parseHex("0102030405060708");
        System.arraycopy(serverChallenge, 0, buffer, 24, 8);
        // Reserved (32-39) permanece zero

        int targetInfoOffset = targetNameOffset + targetName.length;
        writeUInt16LE(buffer, 40, targetInfo.length);
        writeUInt16LE(buffer, 42, targetInfo.length);
        writeUInt32LE(buffer, 44, targetInfoOffset);
        System.arraycopy(targetInfo, 0, buffer, targetInfoOffset, targetInfo.length);

        return buffer;
    }

    private static void writeUInt16LE(byte[] buffer, int offset, int value) {
        buffer[offset] = (byte) (value & 0xFF);
        buffer[offset + 1] = (byte) ((value >>> 8) & 0xFF);
    }

    private static void writeUInt32LE(byte[] buffer, int offset, int value) {
        buffer[offset] = (byte) (value & 0xFF);
        buffer[offset + 1] = (byte) ((value >>> 8) & 0xFF);
        buffer[offset + 2] = (byte) ((value >>> 16) & 0xFF);
        buffer[offset + 3] = (byte) ((value >>> 24) & 0xFF);
    }
}
