import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class HMAC {

    private static final int BLOCK_SIZE = 64;
    private static final byte IPAD = 0x36;
    private static final byte OPAD = 0x5c;
    public static byte[] compute(byte[] key, byte[] message) {
        byte[] normalizedKey = new byte[BLOCK_SIZE];
        if (key.length > BLOCK_SIZE) {
            byte[] hashedKey = SHA256.hash(key);
            System.arraycopy(hashedKey, 0, normalizedKey, 0, hashedKey.length);
        } else {
            System.arraycopy(key, 0, normalizedKey, 0, key.length);
        }

        byte[] innerKeyPad = new byte[BLOCK_SIZE];
        byte[] outerKeyPad = new byte[BLOCK_SIZE];

        for (int i = 0; i < BLOCK_SIZE; i++) {
            innerKeyPad[i] = (byte) (normalizedKey[i] ^ IPAD);
            outerKeyPad[i] = (byte) (normalizedKey[i] ^ OPAD);
        }
        byte[] innerInput = concat(innerKeyPad, message);
        byte[] innerHash = SHA256.hash(innerInput);
        byte[] outerInput = concat(outerKeyPad, innerHash);
        return SHA256.hash(outerInput);
    }

    public static String computeHex(String key, String message) {
        return SHA256.toHex(compute(
                key.getBytes(StandardCharsets.UTF_8),
                message.getBytes(StandardCharsets.UTF_8)
        ));
    }
    public static boolean verify(byte[] key, byte[] message, byte[] expectedTag) {
        byte[] actualTag = compute(key, message);
        if (actualTag.length != expectedTag.length) {
            return false;
        }
        int diff = 0;
        for (int i = 0; i < actualTag.length; i++) {
            diff |= (actualTag[i] ^ expectedTag[i]);
        }
        return diff == 0;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] result = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }
}