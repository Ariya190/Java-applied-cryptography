import java.math.BigInteger;
import java.security.SecureRandom;

public class Main {
    public static void main(String[] args) {
        SecureRandom secureRandom = new SecureRandom();
        System.out.println("=== 1. Testing Modular Arithmetic & Extended GCD ===");
        BigInteger a = BigInteger.valueOf(17);
        BigInteger m = BigInteger.valueOf(3120);
        BigInteger inv = ModularMath.modInverse(a, m);

        System.out.println("Inverse of 17 mod 3120 = " + inv);
        System.out.println("Verification (17 * inv) mod 3120 = " + a.multiply(inv).mod(m));
        System.out.println("\n=== 2. Testing Miller-Rabin Against Carmichael Number (561) ===");
        System.out.println("Is 561 prime? " + ModularMath.isProbablePrime(BigInteger.valueOf(561), 20, secureRandom));
        System.out.println("\n=== 3. Generating 1024-bit Cryptographic Prime ===");
        long startTime = System.currentTimeMillis();
        BigInteger prime1024 = ModularMath.generateLargePrime(1024, secureRandom);
        long elapsed = System.currentTimeMillis() - startTime;

        System.out.println("Generated 1024-bit Prime in " + elapsed + " ms:");
        System.out.println(prime1024.toString(16).toUpperCase());
    }
}