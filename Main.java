import java.nio.charset.StandardCharsets;

public class Main {
    public static void main(String[] args) {
        System.out.println("=== 1. Testing SHA-256 Against Official NIST Test Vectors ===");
        String nistInput = "abc";
        String expectedNistHash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        String actualNistHash = SHA256.hashHex(nistInput);

        System.out.println("Input:    \"" + nistInput + "\"");
        System.out.println("Computed: " + actualNistHash);
        System.out.println("Matches Official NIST Vector? " + expectedNistHash.equals(actualNistHash));
        System.out.println("\n=== 2. Testing Avalanche Effect (1-Bit Input Flip) ===");
        byte[] h1 = SHA256.hash("Packet-Header-Seq-100".getBytes(StandardCharsets.UTF_8));
        byte[] h2 = SHA256.hash("Packet-Header-Seq-101".getBytes(StandardCharsets.UTF_8)); 

        int differingBits = 0;
        for (int i = 0; i < h1.length; i++) {
            differingBits += Integer.bitCount((h1[i] ^ h2[i]) & 0xff);
        }
        System.out.printf("Changed bits out of 256: %d bits (%.2f%% - Ideal is ~50%%)%n",
                differingBits, (differingBits * 100.0) / 256.0);
        System.out.println("\n=== 3. Testing HMAC-SHA256 Authentication & Tamper Detection ===");
        byte[] sharedSecretKey = "Derived-DH-Session-Secret-Key-2026".getBytes(StandardCharsets.UTF_8);
        byte[] originalPayload = "TRANSFER:amount=5000;to=Node-Beijing".getBytes(StandardCharsets.UTF_8);
        byte[] tamperedPayload = "TRANSFER:amount=9999;to=Node-Beijing".getBytes(StandardCharsets.UTF_8);

        byte[] authTag = HMAC.compute(sharedSecretKey, originalPayload);
        System.out.println("HMAC-SHA256 Tag: " + SHA256.toHex(authTag));
        System.out.println("Verify Original Payload: " + HMAC.verify(sharedSecretKey, originalPayload, authTag));
        System.out.println("Verify Tampered Payload: " + HMAC.verify(sharedSecretKey, tamperedPayload, authTag));
    }
}