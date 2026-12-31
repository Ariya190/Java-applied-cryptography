import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

public class RSAEngine {

    public static class PublicKey {
        public final BigInteger n;
        public final BigInteger e;

        public PublicKey(BigInteger n, BigInteger e) {
            this.n = n;
            this.e = e;
        }
    }

    public static class PrivateKey {
        public final BigInteger n;
        public final BigInteger d;

        public PrivateKey(BigInteger n, BigInteger d) {
            this.n = n;
            this.d = d;
        }
    }

    public static class KeyPair {
        public final PublicKey publicKey;
        public final PrivateKey privateKey;

        public KeyPair(PublicKey publicKey, PrivateKey privateKey) {
            this.publicKey = publicKey;
            this.privateKey = privateKey;
        }
    }

    private static final BigInteger DEFAULT_E = BigInteger.valueOf(65537);
    public static KeyPair generateKeyPair(int keySizeBits, SecureRandom random) {
        if (keySizeBits < 512) {
            throw new IllegalArgumentException("Key size must be at least 512 bits");
        }

        int primeBits = keySizeBits / 2;
        BigInteger p, q, n, phi;

        do {
            p = ModularMath.generateLargePrime(primeBits, random);
            do {
                q = ModularMath.generateLargePrime(primeBits, random);
            } while (p.equals(q));

            n = p.multiply(q);
            phi = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));
        } while (!phi.gcd(DEFAULT_E).equals(BigInteger.ONE) || n.bitLength() != keySizeBits);

        BigInteger d = ModularMath.modInverse(DEFAULT_E, phi);
        return new KeyPair(new PublicKey(n, DEFAULT_E), new PrivateKey(n, d));
    }
    public static BigInteger encrypt(String plaintext, PublicKey publicKey, SecureRandom random) {
        byte[] messageBytes = plaintext.getBytes(StandardCharsets.UTF_8);
        int keyBytes = (publicKey.n.bitLength() + 7) / 8;
        int maxMessageLen = keyBytes - 11;
        if (messageBytes.length > maxMessageLen) {
            throw new IllegalArgumentException("Message too long for RSA key size (max " + maxMessageLen + " bytes)");
        }

        byte[] paddedBlock = new byte[keyBytes];
        paddedBlock[0] = 0x00;
        paddedBlock[1] = 0x02;

        int paddingLen = keyBytes - messageBytes.length - 3;
        byte[] singleByte = new byte[1];
        for (int i = 0; i < paddingLen; i++) {
            do {
                random.nextBytes(singleByte);
            } while (singleByte[0] == 0x00);
            paddedBlock[2 + i] = singleByte[0];
        }

        paddedBlock[2 + paddingLen] = 0x00;
        System.arraycopy(messageBytes, 0, paddedBlock, 3 + paddingLen, messageBytes.length);

        BigInteger m = new BigInteger(1, paddedBlock);
        return ModularMath.modPow(m, publicKey.e, publicKey.n);
    }
    public static String decrypt(BigInteger ciphertext, PrivateKey privateKey) {
        BigInteger m = ModularMath.modPow(ciphertext, privateKey.d, privateKey.n);
        int keyBytes = (privateKey.n.bitLength() + 7) / 8;

        byte[] raw = m.toByteArray();
        byte[] paddedBlock = new byte[keyBytes];
        if (raw.length == keyBytes + 1 && raw[0] == 0x00) {
            System.arraycopy(raw, 1, paddedBlock, 0, keyBytes);
        } else if (raw.length <= keyBytes) {
            System.arraycopy(raw, 0, paddedBlock, keyBytes - raw.length, raw.length);
        } else {
            throw new SecurityException("Invalid ciphertext block size");
        }

        if (paddedBlock[0] != 0x00 || paddedBlock[1] != 0x02) {
            throw new SecurityException("Decryption failed: invalid PKCS#1 v1.5 padding header");
        }

        int separatorIndex = -1;
        for (int i = 2; i < paddedBlock.length; i++) {
            if (paddedBlock[i] == 0x00) {
                separatorIndex = i;
                break;
            }
        }

        if (separatorIndex < 10) {
            throw new SecurityException("Decryption failed: malformed padding separator");
        }

        byte[] messageBytes = Arrays.copyOfRange(paddedBlock, separatorIndex + 1, paddedBlock.length);
        return new String(messageBytes, StandardCharsets.UTF_8);
    }
}