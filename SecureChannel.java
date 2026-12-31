import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

public class SecureChannel {
    public static class HandshakeHello {
        public final String senderId;
        public final BigInteger ephemeralDhPublic;
        public final BigInteger rsaSignature;

        public HandshakeHello(String senderId, BigInteger ephemeralDhPublic, BigInteger rsaSignature) {
            this.senderId = senderId;
            this.ephemeralDhPublic = ephemeralDhPublic;
            this.rsaSignature = rsaSignature;
        }
    }
    public static class EncryptedPacket {
        public final byte[] iv;
        public final byte[] ciphertext;
        public final byte[] hmacTag;

        public EncryptedPacket(byte[] iv, byte[] ciphertext, byte[] hmacTag) {
            this.iv = iv;
            this.ciphertext = ciphertext;
            this.hmacTag = hmacTag;
        }
    }

    private final String nodeId;
    private final RSAEngine.KeyPair identityKeys;
    private final DiffieHellman ephemeralDh;
    private final SecureRandom random;

    private byte[] sessionEncKey;
    private byte[] sessionMacKey;

    public SecureChannel(String nodeId, RSAEngine.KeyPair identityKeys,
                         DiffieHellman.GroupParameters dhParams, SecureRandom random) {
        this.nodeId = nodeId;
        this.identityKeys = identityKeys;
        this.ephemeralDh = new DiffieHellman(dhParams, random);
        this.random = random;
    }
    public HandshakeHello createHello() {
        byte[] payloadToSign = buildTranscript(nodeId, ephemeralDh.getPublicKey());
        BigInteger signature = DigitalSignature.sign(payloadToSign, identityKeys.privateKey);
        return new HandshakeHello(nodeId, ephemeralDh.getPublicKey(), signature);
    }
    public void processPeerHello(HandshakeHello peerHello, RSAEngine.PublicKey peerIdentityPubKey) {
        byte[] signedData = buildTranscript(peerHello.senderId, peerHello.ephemeralDhPublic);
        boolean authentic = DigitalSignature.verify(signedData, peerHello.rsaSignature, peerIdentityPubKey);

        if (!authentic) {
            throw new SecurityException("MITM ALERT: Invalid signature on Diffie-Hellman key from " + peerHello.senderId);
        }

        BigInteger sharedSecret = ephemeralDh.computeSharedSecret(peerHello.ephemeralDhPublic);
        byte[] secretBytes = sharedSecret.toByteArray();
        this.sessionEncKey = HMAC.compute(secretBytes, "SESSION-ENCRYPTION-KEY-v1".getBytes(StandardCharsets.UTF_8));
        this.sessionMacKey = HMAC.compute(secretBytes, "SESSION-AUTHENTICATION-KEY-v1".getBytes(StandardCharsets.UTF_8));
    }
    public EncryptedPacket encryptAndAuthenticate(String plaintext) {
        if (sessionEncKey == null || sessionMacKey == null) {
            throw new IllegalStateException("Handshake not completed");
        }

        byte[] iv = new byte[16];
        random.nextBytes(iv);

        byte[] plainBytes = plaintext.getBytes(StandardCharsets.UTF_8);
        byte[] ciphertext = applyCounterStream(plainBytes, sessionEncKey, iv);
        byte[] authInput = concat(iv, ciphertext);
        byte[] tag = HMAC.compute(sessionMacKey, authInput);

        return new EncryptedPacket(iv, ciphertext, tag);
    }
    public String verifyAndDecrypt(EncryptedPacket packet) {
        if (sessionEncKey == null || sessionMacKey == null) {
            throw new IllegalStateException("Handshake not completed");
        }

        byte[] authInput = concat(packet.iv, packet.ciphertext);
        if (!HMAC.verify(sessionMacKey, authInput, packet.hmacTag)) {
            throw new SecurityException("INTEGRITY ALERT: Packet HMAC verification failed!");
        }

        byte[] plainBytes = applyCounterStream(packet.ciphertext, sessionEncKey, packet.iv);
        return new String(plainBytes, StandardCharsets.UTF_8);
    }
    private byte[] applyCounterStream(byte[] data, byte[] key, byte[] iv) {
        byte[] output = new byte[data.length];
        int counter = 0;
        int offset = 0;

        while (offset < data.length) {
            ByteBuffer blockInput = ByteBuffer.allocate(key.length + iv.length + 4);
            blockInput.put(key);
            blockInput.put(iv);
            blockInput.putInt(counter++);

            byte[] keystreamBlock = SHA256.hash(blockInput.array());
            int chunk = Math.min(keystreamBlock.length, data.length - offset);
            for (int i = 0; i < chunk; i++) {
                output[offset + i] = (byte) (data[offset + i] ^ keystreamBlock[i]);
            }
            offset += chunk;
        }
        return output;
    }

    private byte[] buildTranscript(String id, BigInteger dhPub) {
        byte[] idBytes = id.getBytes(StandardCharsets.UTF_8);
        byte[] dhBytes = dhPub.toByteArray();
        return concat(idBytes, dhBytes);
    }

    private byte[] concat(byte[] a, byte[] b) {
        byte[] res = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, res, a.length, b.length);
        return res;
    }
}