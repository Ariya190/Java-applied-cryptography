import java.math.BigInteger;
import java.security.SecureRandom;

public class Main {
    public static void main(String[] args) {
        SecureRandom random = new SecureRandom();
        System.out.println("=== 1. Testing RSA-1024 Key Generation & Probabilistic Padding ===");
        long t0 = System.currentTimeMillis();
        RSAEngine.KeyPair rsaKeys = RSAEngine.generateKeyPair(1024, random);
        System.out.println("RSA-1024 KeyPair generated in " + (System.currentTimeMillis() - t0) + " ms");

        String secretMessage = "SessionKey=0x9F8E7D6C5B4A3210; Node=Beijing-Gateway";
        BigInteger cipher1 = RSAEngine.encrypt(secretMessage, rsaKeys.publicKey, random);
        BigInteger cipher2 = RSAEngine.encrypt(secretMessage, rsaKeys.publicKey, random);

        System.out.println("Ciphertext 1 (prefix): " + cipher1.toString(16).substring(0, 32) + "...");
        System.out.println("Ciphertext 2 (prefix): " + cipher2.toString(16).substring(0, 32) + "...");
        System.out.println("Ciphertexts differ (semantic security)? " + !cipher1.equals(cipher2));

        String decrypted = RSAEngine.decrypt(cipher1, rsaKeys.privateKey);
        System.out.println("Decrypted Message: " + decrypted);
        System.out.println("Matches Original? " + secretMessage.equals(decrypted));
        System.out.println("\n=== 2. Testing Diffie-Hellman Key Exchange (Safe Prime Group) ===");
        long t1 = System.currentTimeMillis();
        DiffieHellman.GroupParameters dhGroup = DiffieHellman.generateSafePrimeGroup(512, random);
        System.out.println("512-bit Safe Prime (p = 2q + 1) generated in " + (System.currentTimeMillis() - t1) + " ms");

        DiffieHellman alice = new DiffieHellman(dhGroup, random);
        DiffieHellman bob = new DiffieHellman(dhGroup, random);

        BigInteger aliceShared = alice.computeSharedSecret(bob.getPublicKey());
        BigInteger bobShared = bob.computeSharedSecret(alice.getPublicKey());

        System.out.println("Alice Shared Secret (Hex): " + aliceShared.toString(16).toUpperCase());
        System.out.println("Bob   Shared Secret (Hex): " + bobShared.toString(16).toUpperCase());
        System.out.println("Shared Secrets Match? " + aliceShared.equals(bobShared));
    }
}