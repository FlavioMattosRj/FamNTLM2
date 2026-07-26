package br.nom.mattos.flavio.famntlm2;

import org.bouncycastle.crypto.digests.MD4Digest;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;

/**
 * Cálculos criptográficos da autenticação NTLM (MS-NLMP seção 3.3: NTOWFv1/
 * LMOWFv1/NTOWFv2/LMOWFv2 e {@code ComputeResponse}, para os modos LM, NTLM
 * (v1 clássico) e NTLMv2). Usa apenas {@code javax.crypto}/{@code
 * java.security} — a única exceção é o MD4 (usado no NT Hash), que não existe
 * no JDK padrão; para ele, usa a API leve do Bouncy Castle
 * ({@link MD4Digest}, sem registrar {@code BouncyCastleProvider} como provider
 * JCE global).
 *
 * <p><b>Divergência da spec em relação ao enunciado original:</b> o NTOWFv2
 * (MS-NLMP 3.3.2) aplica {@code Uppercase} apenas ao usuário — o domínio
 * ({@code UserDom}) entra sem alteração de caixa:
 * {@code HMAC_MD5(NTHash, UNICODE(Uppercase(User) + UserDom))}. Implementado
 * aqui fiel à spec (não faz uppercase do domínio), confirmado em
 * <a href="https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/5e550938-91d4-459f-b67d-75d70009e3f3">MS-NLMP §3.3.2</a>.</p>
 *
 * <p><b>Limitação conhecida:</b> só implementa o NTLM v1 "clássico" (sem
 * {@code NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY}, ou seja, sem a variante
 * NTLM2 Session Response/NTLM2SR), confirmado em
 * <a href="https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/464551a8-9fc4-428e-b3d3-bc5bfb2e73a5">MS-NLMP §3.3.1</a>.</p>
 */
public final class NtlmCrypto {

    private static final int CHALLENGE_LENGTH = 8;
    /** RespType(1) + HiRespType(1) + Reserved1(2) + Reserved2(4) + TimeStamp(8) + ChallengeFromClient(8) + Reserved3(4). */
    private static final int BLOB_HEADER_LENGTH = 28;
    private static final long FILETIME_EPOCH_OFFSET_100NS = 116_444_736_000_000_000L;
    private static final byte[] LM_MAGIC = "KGS!@#$%".getBytes(StandardCharsets.US_ASCII);

    private static final SecureRandom RANDOM = new SecureRandom();

    private NtlmCrypto() {
    }

    /** NT Hash (MS-NLMP 3.3.1, NTOWFv1): {@code MD4(UNICODE(Passwd))}. */
    public static byte[] ntHash(char[] password) {
        byte[] passwordBytes = toUtf16Le(password);
        try {
            MD4Digest md4 = new MD4Digest();
            md4.update(passwordBytes, 0, passwordBytes.length);
            byte[] hash = new byte[md4.getDigestSize()];
            md4.doFinal(hash, 0);
            return hash;
        } finally {
            Arrays.fill(passwordBytes, (byte) 0);
        }
    }

    /**
     * LM Hash / LMOWFv1 (MS-NLMP 3.3.1): senha (uppercased, truncada/preenchida com zeros
     * até 14 bytes OEM) dividida em duas metades de 7 bytes, cada uma usada como chave DES
     * para cifrar a string fixa {@code "KGS!@#$%"}; o hash é a concatenação dos dois blocos.
     * Senhas com mais de 14 caracteres são truncadas (a spec considera o LM Hash indefinido
     * nesse caso — aqui, truncamos por simplicidade em vez de recusar).
     */
    public static byte[] lmHash(char[] password) {
        char[] upper = new char[password.length];
        for (int i = 0; i < password.length; i++) {
            upper[i] = Character.toUpperCase(password[i]);
        }
        byte[] oemBytes = new byte[14];
        try {
            byte[] passwordBytes = new String(upper).getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(passwordBytes, 0, oemBytes, 0, Math.min(passwordBytes.length, oemBytes.length));
            Arrays.fill(passwordBytes, (byte) 0);

            byte[] first = desEncryptBlock(Arrays.copyOfRange(oemBytes, 0, 7), LM_MAGIC);
            byte[] second = desEncryptBlock(Arrays.copyOfRange(oemBytes, 7, 14), LM_MAGIC);
            return concat(first, second);
        } finally {
            Arrays.fill(upper, '\0');
            Arrays.fill(oemBytes, (byte) 0);
        }
    }

    /**
     * Resposta NTLM v1 clássica (MS-NLMP 3.3.1, {@code ComputeResponse} sem
     * {@code NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY}): {@code DESL(ResponseKeyNT, ServerChallenge)}.
     */
    public static byte[] ntlmv1Response(byte[] ntHash, byte[] serverChallenge) {
        requireLength("serverChallenge", serverChallenge, CHALLENGE_LENGTH);
        return desl(ntHash, serverChallenge);
    }

    /**
     * Resposta LM v1 (MS-NLMP 3.3.1, {@code ComputeResponse} sem
     * {@code NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY}): {@code DESL(ResponseKeyLM, ServerChallenge)}.
     */
    public static byte[] lmv1Response(byte[] lmHash, byte[] serverChallenge) {
        requireLength("serverChallenge", serverChallenge, CHALLENGE_LENGTH);
        return desl(lmHash, serverChallenge);
    }

    /**
     * NTLMv2 Hash / NTOWFv2 (MS-NLMP 3.3.2):
     * {@code HMAC_MD5(NTHash, UNICODE(Uppercase(User) + UserDom))}.
     * {@code LMOWFv2} é definido pela spec como idêntico a {@code NTOWFv2}.
     *
     * @param domain o {@code UserDom} — usado como recebido, <b>sem</b> uppercase (só o usuário é uppercased)
     */
    public static byte[] ntlmv2Hash(byte[] ntHash, String username, String domain) {
        String identity = username.toUpperCase(Locale.ROOT) + (domain == null ? "" : domain);
        return hmacMd5(ntHash, identity.getBytes(StandardCharsets.UTF_16LE));
    }

    /** Atalho para {@link #ntlmv2Hash(byte[], String, String)} partindo direto da senha em texto claro. */
    public static byte[] ntlmv2Hash(char[] password, String username, String domain) {
        byte[] nt = ntHash(password);
        try {
            return ntlmv2Hash(nt, username, domain);
        } finally {
            Arrays.fill(nt, (byte) 0);
        }
    }

    /** Decodifica um {@code PassNTLMv2} hexadecimal (ex.: do {@code cntlm.ini}) — já É o NTLMv2 Hash. */
    public static byte[] ntlmv2HashFromHex(String hex) {
        return HexFormat.of().parseHex(hex);
    }

    /**
     * Resposta NTLMv2 (MS-NLMP 3.3.2, {@code ComputeResponse}): gera um {@code ClientChallenge}
     * aleatório e o timestamp atual; delega para
     * {@link #ntlmv2Response(byte[], byte[], byte[], long, byte[])}.
     *
     * @param targetInfo os pares {@code AV_PAIR} do {@code TargetInfo} da mensagem CHALLENGE,
     *                    exatamente como recebidos do servidor (já terminados com {@code MsvAvEOL})
     */
    public static byte[] ntlmv2Response(byte[] ntlmv2Hash, byte[] serverChallenge, byte[] targetInfo) {
        return ntlmv2Response(ntlmv2Hash, serverChallenge, randomClientChallenge(), currentFileTime(), targetInfo);
    }

    /**
     * Resposta NTLMv2 (MS-NLMP 3.3.2, {@code ComputeResponse}) com {@code ClientChallenge} e
     * timestamp explícitos — usado para reproduzir vetores de teste com valores fixos.
     *
     * <pre>
     * blob = RespType(0x01) + HiRespType(0x01) + Reserved1(0) + Reserved2(0) + Time + ClientChallenge + Reserved3(0) + TargetInfo
     * NTProofStr = HMAC_MD5(NTLMv2Hash, ServerChallenge + blob)
     * Response = NTProofStr + blob
     * </pre>
     */
    public static byte[] ntlmv2Response(byte[] ntlmv2Hash, byte[] serverChallenge, byte[] clientChallenge,
            long timestamp, byte[] targetInfo) {
        requireLength("serverChallenge", serverChallenge, CHALLENGE_LENGTH);
        requireLength("clientChallenge", clientChallenge, CHALLENGE_LENGTH);

        byte[] blob = buildBlob(timestamp, clientChallenge, targetInfo);

        byte[] proofInput = concat(serverChallenge, blob);
        byte[] ntProofStr = hmacMd5(ntlmv2Hash, proofInput);

        return concat(ntProofStr, blob);
    }

    /**
     * Resposta LMv2 (MS-NLMP 3.3.2, {@code ComputeResponse}):
     * {@code HMAC_MD5(NTLMv2Hash, ServerChallenge + ClientChallenge) + ClientChallenge}.
     */
    public static byte[] lmv2Response(byte[] ntlmv2Hash, byte[] serverChallenge, byte[] clientChallenge) {
        requireLength("serverChallenge", serverChallenge, CHALLENGE_LENGTH);
        requireLength("clientChallenge", clientChallenge, CHALLENGE_LENGTH);

        byte[] hmac = hmacMd5(ntlmv2Hash, concat(serverChallenge, clientChallenge));
        return concat(hmac, clientChallenge);
    }

    /** Atalho para {@link #lmv2Response(byte[], byte[], byte[])} com um {@code ClientChallenge} aleatório. */
    public static byte[] lmv2Response(byte[] ntlmv2Hash, byte[] serverChallenge) {
        return lmv2Response(ntlmv2Hash, serverChallenge, randomClientChallenge());
    }

    /** Gera um {@code ClientChallenge} aleatório de 8 bytes (MS-NLMP 3.3.2). */
    public static byte[] randomClientChallenge() {
        byte[] challenge = new byte[CHALLENGE_LENGTH];
        RANDOM.nextBytes(challenge);
        return challenge;
    }

    /** Timestamp atual no formato FILETIME (intervalos de 100ns desde 1601-01-01 UTC) usado no blob NTLMv2. */
    public static long currentFileTime() {
        return toFileTime(Instant.now());
    }

    static long toFileTime(Instant instant) {
        return instant.getEpochSecond() * 10_000_000L + instant.getNano() / 100L + FILETIME_EPOCH_OFFSET_100NS;
    }

    /** Inverso de {@link #toFileTime}: decodifica um FILETIME (ex.: de um {@code MsvAvTimestamp}) para {@link Instant}. */
    public static Instant fileTimeToInstant(long fileTime) {
        long since1601In100ns = fileTime - FILETIME_EPOCH_OFFSET_100NS;
        long epochSeconds = Math.floorDiv(since1601In100ns, 10_000_000L);
        long nanoAdjustment = Math.floorMod(since1601In100ns, 10_000_000L) * 100L;
        return Instant.ofEpochSecond(epochSeconds, nanoAdjustment);
    }

    private static byte[] buildBlob(long timestamp, byte[] clientChallenge, byte[] targetInfo) {
        byte[] blob = new byte[BLOB_HEADER_LENGTH + targetInfo.length];
        blob[0] = 0x01; // RespType
        blob[1] = 0x01; // HiRespType
        // bytes 2-7 (Reserved1 + Reserved2) permanecem zero
        writeInt64LE(blob, 8, timestamp);
        System.arraycopy(clientChallenge, 0, blob, 16, clientChallenge.length);
        // bytes 24-27 (Reserved3) permanecem zero
        System.arraycopy(targetInfo, 0, blob, 28, targetInfo.length);
        return blob;
    }

    private static void writeInt64LE(byte[] buffer, int offset, long value) {
        for (int i = 0; i < 8; i++) {
            buffer[offset + i] = (byte) (value >>> (8 * i));
        }
    }

    private static byte[] concat(byte[] first, byte[] second) {
        byte[] result = new byte[first.length + second.length];
        System.arraycopy(first, 0, result, 0, first.length);
        System.arraycopy(second, 0, result, first.length, second.length);
        return result;
    }

    /**
     * {@code DESL(K, D)} (MS-NLMP 3.3.1): divide um hash de 16 bytes (preenchido com zeros
     * até 21 bytes) em três chaves DES de 7 bytes, e concatena a cifra de {@code D} (8 bytes)
     * com cada uma — resultado de 24 bytes.
     */
    private static byte[] desl(byte[] hash16, byte[] data8) {
        byte[] key21 = Arrays.copyOf(hash16, 21);
        byte[] part1 = desEncryptBlock(Arrays.copyOfRange(key21, 0, 7), data8);
        byte[] part2 = desEncryptBlock(Arrays.copyOfRange(key21, 7, 14), data8);
        byte[] part3 = desEncryptBlock(Arrays.copyOfRange(key21, 14, 21), data8);
        return concat(concat(part1, part2), part3);
    }

    private static byte[] desEncryptBlock(byte[] key7, byte[] data8) {
        try {
            Cipher cipher = Cipher.getInstance("DES/ECB/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(expandDesKey(key7), "DES"));
            return cipher.doFinal(data8);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("DES indisponível no provider JCE padrão", e);
        }
    }

    /** Expande uma chave DES de 56 bits (7 bytes) para 64 bits (8 bytes), inserindo um bit de paridade ímpar por byte. */
    private static byte[] expandDesKey(byte[] key7) {
        byte[] key8 = new byte[8];
        key8[0] = key7[0];
        key8[1] = (byte) ((key7[0] << 7) | ((key7[1] & 0xFF) >>> 1));
        key8[2] = (byte) ((key7[1] << 6) | ((key7[2] & 0xFF) >>> 2));
        key8[3] = (byte) ((key7[2] << 5) | ((key7[3] & 0xFF) >>> 3));
        key8[4] = (byte) ((key7[3] << 4) | ((key7[4] & 0xFF) >>> 4));
        key8[5] = (byte) ((key7[4] << 3) | ((key7[5] & 0xFF) >>> 5));
        key8[6] = (byte) ((key7[5] << 2) | ((key7[6] & 0xFF) >>> 6));
        key8[7] = (byte) (key7[6] << 1);
        for (int i = 0; i < key8.length; i++) {
            key8[i] = setOddParity(key8[i]);
        }
        return key8;
    }

    private static byte setOddParity(byte b) {
        int onesInTopSevenBits = Integer.bitCount(b & 0xFE);
        int parityBit = (onesInTopSevenBits % 2 == 0) ? 1 : 0;
        return (byte) ((b & 0xFE) | parityBit);
    }

    private static byte[] hmacMd5(byte[] key, byte[] message) {
        try {
            Mac mac = Mac.getInstance("HmacMD5");
            mac.init(new SecretKeySpec(key, "HmacMD5"));
            return mac.doFinal(message);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacMD5 indisponível no provider JCE padrão", e);
        }
    }

    private static byte[] toUtf16Le(char[] chars) {
        byte[] bytes = new byte[chars.length * 2];
        for (int i = 0; i < chars.length; i++) {
            bytes[i * 2] = (byte) (chars[i] & 0xFF);
            bytes[i * 2 + 1] = (byte) ((chars[i] >> 8) & 0xFF);
        }
        return bytes;
    }

    private static void requireLength(String name, byte[] value, int expectedLength) {
        if (value.length != expectedLength) {
            throw new IllegalArgumentException(name + " deve ter " + expectedLength + " bytes, tinha " + value.length);
        }
    }
}
