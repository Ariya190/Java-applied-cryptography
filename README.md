# Java Applied Cryptography & Secure Protocol (From Scratch)

A self-contained cryptographic engineering library and authenticated transport protocol implemented **from scratch** in pure Java—without relying on high-level cryptographic providers (`javax.crypto`, `java.security.Signature`, or `MessageDigest`). Built to demonstrate the mathematical foundations of modern network security, including **Modular Number Theory, Asymmetric Encryption, Cryptographic Hashing, Digital Signatures, and MITM-Resistant Key Exchange**.

---

## Protocol & Dependency Architecture

Higher-level cryptographic primitives and the TLS-inspired secure channel are composed directly on top of the custom modular arithmetic engine and bitwise hash core:

```text
+-----------------------------------------------------------------------+
|                       SecureChannel.java (Phase 4)                    |
|     Authenticated DH Handshake + Encrypt-then-MAC Stream Transport    |
+-------------------+-------------------------------+-------------------+
                    |                               |
                    v                               v
        DigitalSignature.java                 HMAC.java (Phase 3)
        (PKCS#1 v1.5 RSA-SHA256)              (RFC 2104, Constant-Time)
            |               |                       |
            v               +-----------+-----------+
    RSAEngine.java (Phase 2)            |
    (Non-Deterministic Padding)         v
            |                   SHA256.java (Phase 3)
            |                   (FIPS 180-4 Bitwise Compression)
            v
    DiffieHellman.java (Phase 2)
    (Safe Prime p = 2q + 1 Group)
            |
            v
    ModularMath.java (Phase 1)
    (Square-and-Multiply, Extended GCD, Miller-Rabin Primality)
```

---

## Cryptographic Modules & Security Properties

| Module | Class | Standard / Algorithm | Key Security Properties |
| :--- | :--- | :--- | :--- |
| **Number Theory** | `ModularMath` | Square-and-Multiply, Extended Euclidean, Miller-Rabin ($k=40$) | $O(\log e)$ modular exponentiation; composite error bound $\le 4^{-40}$ |
| **Public-Key Cipher** | `RSAEngine` | RSA-1024/2048 with PKCS#1 v1.5 Type 2 Random Padding | Non-deterministic ciphertexts; mitigates chosen-plaintext guessing |
| **Key Exchange** | `DiffieHellman` | Ephemeral DH over Safe Primes ($p = 2q + 1$) | Resists small-subgroup confinement attacks; validates $1 < B < p - 1$ |
| **Hash Function** | `SHA256` | FIPS 180-4 Merkle-Damgård (64-Round Compression) | 256-bit digest; strong avalanche diffusion (~50% bit flip) |
| **Message Auth** | `HMAC` | RFC 2104 HMAC-SHA256 (`ipad`/`opad`) | Constant-time tag comparison to mitigate timing side-channels |
| **Authentication** | `DigitalSignature` | PKCS#1 v1.5 Type 1 Signature (`SHA-256` + `RSA`) | Verifies sender authenticity and payload integrity |
| **Transport Protocol** | `SecureChannel` | Signed Ephemeral DH + Counter-Mode `Encrypt-then-MAC` | Provides Perfect Forward Secrecy (PFS) and blocks active MITM |

---

## Mathematical & Protocol Highlights

1. **Probabilistic Primality & Safe-Prime Generation (`ModularMath`, `DiffieHellman`)**
   - Decomposes $n - 1 = 2^s \cdot d$ to run multi-round **Miller-Rabin** witness tests, accurately rejecting Carmichael numbers (e.g., $561 = 3 \times 11 \times 17$).
   - Generates Sophie Germain / Safe Prime pairs ($p = 2q + 1$) so the multiplicative group $\mathbb{Z}_p^*$ contains a large prime-order subgroup of size $q$.

2. **Bitwise SHA-256 & Side-Channel-Aware HMAC (`SHA256`, `HMAC`)**
   - Implements FIPS 180-4 message padding, 64-word schedule expansion ($\sigma_0, \sigma_1$), and round compression ($\Sigma_0, \Sigma_1, \text{Ch}, \text{Maj}$) using 32-bit integer rotations, verified against official NIST test vectors.
   - Uses XOR-accumulation (`diff |= a[i] ^ b[i]`) for constant-time MAC and signature verification.

3. **Authenticated Handshake & Encrypt-then-MAC (`SecureChannel`)**
   - Signs ephemeral Diffie-Hellman public keys with long-term RSA identity keys (`createHello` / `processPeerHello`) to detect and reject active Man-in-the-Middle (MITM) key substitution.
   - Derives independent encryption and authentication keys via domain-separated `HMAC-SHA256` labels and authenticates `IV || Ciphertext` prior to decryption.

---

## Project Structure

```text
Java-applied-cryptography/
├── ModularMath.java        # Modular exponentiation, Extended GCD, Miller-Rabin primality
├── RSAEngine.java          # RSA key generation and randomized PKCS#1-style encryption
├── DiffieHellman.java      # Safe-prime group generator and ephemeral DH key agreement
├── SHA256.java             # Pure bitwise implementation of SHA-256 (FIPS 180-4)
├── HMAC.java               # HMAC-SHA256 with constant-time tag verification
├── DigitalSignature.java   # RSA-SHA256 digital signature generation and verification
├── SecureChannel.java      # MITM-resistant handshake and Encrypt-then-MAC channel
├── Main.java               # End-to-end simulation including active MITM attack test
└── README.md               # Architectural documentation and mathematical overview
```

---

## Build & Run

```bash
javac *.java
java Main
```