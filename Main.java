import java.security.SecureRandom;

public class Main {
    public static void main(String[] args) {
        SecureRandom random = new SecureRandom();

        System.out.println("=== 1. Provisioning Node Identity Keys & Safe-Prime Group ===");
        RSAEngine.KeyPair tehranKeys = RSAEngine.generateKeyPair(1024, random);
        RSAEngine.KeyPair beijingKeys = RSAEngine.generateKeyPair(1024, random);
        RSAEngine.KeyPair malloryKeys = RSAEngine.generateKeyPair(1024, random);
        DiffieHellman.GroupParameters dhGroup = DiffieHellman.generateSafePrimeGroup(512, random);

        SecureChannel tehranNode = new SecureChannel("Tehran-Core", tehranKeys, dhGroup, random);
        SecureChannel beijingNode = new SecureChannel("Beijing-Gateway", beijingKeys, dhGroup, random);
        System.out.println("\n=== 2. Executing Authenticated Diffie-Hellman Handshake ===");
        SecureChannel.HandshakeHello tehranHello = tehranNode.createHello();
        SecureChannel.HandshakeHello beijingHello = beijingNode.createHello();

        tehranNode.processPeerHello(beijingHello, beijingKeys.publicKey);
        beijingNode.processPeerHello(tehranHello, tehranKeys.publicKey);
        System.out.println("Handshake Succeeded! Mutual identity verified & Forward-Secret keys derived.");

        String classifiedPayload = "ROUTING_UPDATE: NextHop=10.24.0.1; AuthToken=0x7F3A9C12";
        SecureChannel.EncryptedPacket packet = tehranNode.encryptAndAuthenticate(classifiedPayload);
        System.out.println("Encrypted Ciphertext (Hex): " + SHA256.toHex(packet.ciphertext));

        String receivedText = beijingNode.verifyAndDecrypt(packet);
        System.out.println("Beijing Decrypted Payload:  " + receivedText);
        System.out.println("End-to-End Integrity & Confidentiality Verified? " + classifiedPayload.equals(receivedText));
        System.out.println("\n=== 3. Simulating Active Man-in-the-Middle (MITM) Attack ===");
        SecureChannel malloryMitm = new SecureChannel("Tehran-Core", malloryKeys, dhGroup, random);
        SecureChannel.HandshakeHello forgedHello = malloryMitm.createHello();

        try {
            beijingNode.processPeerHello(forgedHello, tehranKeys.publicKey);
            System.out.println("ERROR: MITM attack was not detected!");
        } catch (SecurityException ex) {
            System.out.println("Attack Blocked Successfully -> " + ex.getMessage());
        }
    }
}