import java.math.BigInteger;
import java.security.SecureRandom;

public class DiffieHellman {

    public static class GroupParameters {
        public final BigInteger p;
        public final BigInteger g;

        public GroupParameters(BigInteger p, BigInteger g) {
            this.p = p;
            this.g = g;
        }
    }

    private final GroupParameters params;
    private final BigInteger privateKey;
    private final BigInteger publicKey;

    public DiffieHellman(GroupParameters params, SecureRandom random) {
        this.params = params;
        BigInteger candidate;
        BigInteger max = params.p.subtract(BigInteger.TWO);
        do {
            candidate = new BigInteger(256, random);
        } while (candidate.compareTo(BigInteger.TWO) < 0 || candidate.compareTo(max) > 0);

        this.privateKey = candidate;
        this.publicKey = ModularMath.modPow(params.g, this.privateKey, params.p);
    }
    public static GroupParameters generateSafePrimeGroup(int bitLength, SecureRandom random) {
        BigInteger q, p;
        while (true) {
            q = new BigInteger(bitLength - 1, random)
                    .setBit(bitLength - 2)
                    .setBit(0);
            if (!ModularMath.isProbablePrime(q, 1, random)) continue;
            p = q.shiftLeft(1).add(BigInteger.ONE);
            if (!ModularMath.isProbablePrime(p, 1, random)) continue;

            if (ModularMath.isProbablePrime(q, 40, random) && ModularMath.isProbablePrime(p, 40, random)) {
                break;
            }
        }
        BigInteger g = BigInteger.TWO;
        while (ModularMath.modPow(g, BigInteger.TWO, p).equals(BigInteger.ONE)
                || ModularMath.modPow(g, q, p).equals(BigInteger.ONE)) {
            g = g.add(BigInteger.ONE);
        }

        return new GroupParameters(p, g);
    }

    public BigInteger getPublicKey() {
        return publicKey;
    }
    public BigInteger computeSharedSecret(BigInteger otherPublicKey) {
        if (otherPublicKey.compareTo(BigInteger.TWO) < 0
                || otherPublicKey.compareTo(params.p.subtract(BigInteger.TWO)) > 0) {
            throw new SecurityException("Invalid Diffie-Hellman public key received");
        }
        return ModularMath.modPow(otherPublicKey, this.privateKey, params.p);
    }
}