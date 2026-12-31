import java.math.BigInteger;
import java.util.Arrays;

public class DigitalSignature {
    public static BigInteger sign(byte[] message, RSAEngine.PrivateKey privateKey) {
        byte[] digest = SHA256.hash(message);
        int keyBytes = (privateKey.n.bitLength() + 7) / 8;
        if (keyBytes < digest.length + 11) {
            throw new IllegalArgumentException("RSA key size is too small for SHA-256 signature");
        }

        byte[] em = new byte[keyBytes];
        em[0] = 0x00;
        em[1] = 0x01;

        int psLen = keyBytes - digest.length - 3;
        Arrays.fill(em, 2, 2 + psLen, (byte) 0xFF);
        em[2 + psLen] = 0x00;
        System.arraycopy(digest, 0, em, 3 + psLen, digest.length);

        BigInteger m = new BigInteger(1, em);
        return ModularMath.modPow(m, privateKey.d, privateKey.n);
    }
    public static boolean verify(byte[] message, BigInteger signature, RSAEngine.PublicKey publicKey) {
        if (signature.compareTo(BigInteger.ZERO) <= 0 || signature.compareTo(publicKey.n) >= 0) {
            return false;
        }

        BigInteger m = ModularMath.modPow(signature, publicKey.e, publicKey.n);
        int keyBytes = (publicKey.n.bitLength() + 7) / 8;

        byte[] raw = m.toByteArray();
        byte[] em = new byte[keyBytes];

        if (raw.length == keyBytes + 1 && raw[0] == 0x00) {
            System.arraycopy(raw, 1, em, 0, keyBytes);
        } else if (raw.length <= keyBytes) {
            System.arraycopy(raw, 0, em, keyBytes - raw.length, raw.length);
        } else {
            return false;
        }

        byte[] expectedDigest = SHA256.hash(message);
        int expectedPsLen = keyBytes - expectedDigest.length - 3;
        if (expectedPsLen < 8) {
            return false;
        }
        if (em[0] != 0x00 || em[1] != 0x01) {
            return false;
        }
        for (int i = 2; i < 2 + expectedPsLen; i++) {
            if (em[i] != (byte) 0xFF) {
                return false;
            }
        }
        if (em[2 + expectedPsLen] != 0x00) {
            return false;
        }
        int diff = 0;
        for (int i = 0; i < expectedDigest.length; i++) {
            diff |= (em[3 + expectedPsLen + i] ^ expectedDigest[i]);
        }
        return diff == 0;
    }
}