import java.math.BigInteger;
import java.security.SecureRandom;

public class ModularMath {
    private static final BigInteger ZERO = BigInteger.ZERO;
    private static final BigInteger ONE = BigInteger.ONE;
    private static final BigInteger TWO = BigInteger.TWO;
    private static final BigInteger THREE = BigInteger.valueOf(3);
    public static BigInteger modPow(BigInteger base, BigInteger exponent, BigInteger modulus) {
        if (modulus.compareTo(ZERO) <= 0) {
            throw new IllegalArgumentException("Modulus must be positive");            
        }
        if (exponent.compareTo(ZERO) < 0) {
            base = base.modInverse(modulus);
            exponent = exponent.negate();
        }
        BigInteger result = ONE;
        base = base.mod(modulus);
        while (exponent.compareTo(ZERO) > 0) {
            if (exponent.testBit(0)) {
                result = result.multiply(base).mod(modulus);
            }
            base = base.multiply(base).mod(modulus);
            exponent = exponent.shiftRight(1);
        }
        return result;
    }
    public static BigInteger[] extendedGcd(BigInteger a, BigInteger b) {
        BigInteger oldR = a, r = b;
        BigInteger oldS = ONE, s = ZERO;
        BigInteger oldT = ZERO, t = ONE;
        while (!r.equals(ZERO)) {
            BigInteger quotient = oldR.divide(r);
            BigInteger tempR = r;
            r = oldR.subtract(quotient.multiply(r));
            oldR = tempR;
            BigInteger tempS = s;
            s = oldS.subtract(quotient.multiply(s));
            oldS = tempS;
            BigInteger tempT = t;
            t = oldT.subtract(quotient.multiply(t));
            oldT = tempT;
        }
        return new BigInteger[]{oldR, oldS, oldT};
    }
    public static BigInteger modInverse(BigInteger a, BigInteger m) {
        BigInteger[] bgcd = extendedGcd(a.mod(m), m);
        BigInteger gcd = bgcd[0];
        BigInteger x = bgcd[1];
        if (!gcd.equals(ONE)) {
            throw new ArithmeticException("Modular inverse does not exist (gcd != 1)");
        }
        return x.mod(m);
    }
    public static Boolean isProbablePrime(BigInteger n, int rounds, SecureRandom random) {
        if (n.compareTo(TWO) < 0) {
            return false;
        }
        if (n.equals(TWO) || n.equals(THREE)) {
            return true;
        }
        if (!n.testBit(0)) {
            return false;
        }
        BigInteger nMinusOne = n.subtract(ONE);
        int s = nMinusOne.getLowestSetBit();
        BigInteger d = nMinusOne.shiftRight(s);
        for (int i = 0; i < rounds; i++) {
            BigInteger a = uniformRandomBase(TWO, n.subtract(TWO), random);
            BigInteger x = modPow(a, d, n);

            if (x.equals(ONE) || x.equals(nMinusOne)) {
                continue;
            }

            boolean composite = true;
            for (int r = 1; r < s; r++) {
                x = modPow(x, TWO, n);
                if (x.equals(nMinusOne)) {
                    composite = false;
                    break;
                }
            }
            if (composite) {
                return false;
            }
        }
        return true;
    }
    public static BigInteger generateLargePrime(int bitLength, SecureRandom random) {
        if (bitLength < 8) {
            throw new IllegalArgumentException("Bit length must be at least 8");
        }
        while (true) {
            BigInteger candidate = new BigInteger(bitLength, random)
                    .setBit(bitLength - 1)
                    .setBit(0);

            if (isProbablePrime(candidate, 40, random)) {
                return candidate;
            }
        }
    }
    private static BigInteger uniformRandomBase(BigInteger min, BigInteger max, SecureRandom random) {
        BigInteger range = max.subtract(min).add(ONE);
        BigInteger result;
        do {
            result = new BigInteger(range.bitLength(), random);
        } while (result.compareTo(range) >= 0);
        return result.add(min);
    }
}
