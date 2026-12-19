# ML-KEM research report

**Module-Lattice-Based Key-Encapsulation Mechanism**

CipherMentis Core · `cm-mlkem` · 9 December 2026 · Crate notes updated 12 December 2026

## What ML-KEM is

ML-KEM is a post-quantum **key-encapsulation mechanism** (KEM). The recipient generates a public encapsulation key `ek` and a private decapsulation key `dk`. The sender uses `ek` to produce a ciphertext `c` and a 32-byte secret `K`. The recipient uses `dk` and `c` to derive its copy of `K`. NIST standardized ML-KEM in FIPS 203, based on the round-three CRYSTALS-Kyber submission. [FIPS 203, §§1 and 3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=10)

## Purpose

ML-KEM establishes shared keying material across a public channel. A protocol can use it to derive keys for authenticated encryption or to wrap a content-encryption key. The surrounding protocol supplies peer authentication and determines how the shared secret is used. The KEM ciphertext carries the encapsulation, and the symmetric ciphertext carries the application data. [NIST SP 800-227, §§4.1–4.3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf#page=24) · [RFC 9936, §2](https://www.rfc-editor.org/rfc/rfc9936.html#section-2)

## The problem and how ML-KEM addresses it

**The problem.** Two parties need to establish a secret while an eavesdropper can observe their messages. A sufficiently capable quantum computer running Shor’s algorithm could solve the factoring problem behind RSA and the discrete logarithm problem behind elliptic-curve Diffie–Hellman (ECDH). An adversary could record classical key-establishment traffic and encrypted data now for possible decryption later. This is known as **harvest now, decrypt later**. [NIST IR 8547, §§1–3](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=8)

**The approach.** In ECDH, a party chooses a random private scalar `d` and computes the public point `Q = dG` by exact elliptic-curve arithmetic. ML-KEM relies on **Module Learning With Errors** (MLWE). The recipient computes `t = A·s + e` over polynomials. The matrix `A` is public, `s` is secret, and `e` contains small random errors. Given `A`, the decisional MLWE problem asks whether `t` was generated this way or drawn uniformly at random. The security analysis relies on the presumed difficulty of MLWE, including for quantum adversaries. [NIST SP 800-56A Rev. 3, §5.6.1.2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Ar3.pdf#page=41) · [FIPS 203, §3.2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=22) · [CRYSTALS-Kyber specification, §4.3](https://pq-crystals.org/kyber/data/kyber-specification-round3-20210804.pdf#page=19)

## Algorithm

FIPS 203 uses a component encryption scheme called **K-PKE** as an internal subroutine. In the notation below, `‖` concatenates bytes. `H` is SHA3-256, `G` is SHA3-512 split into two 32-byte values, and `J` is SHAKE256 with a 32-byte output. [FIPS 203, §§3.3 and 4.1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=25)

### 1. Key generation (`KeyGen`)

The recipient draws two independent 32-byte random values `d` and `z`. K-PKE computes `(ρ, σ) = G(d ‖ byte(k))`, where `k` is the module rank. It uses `ρ` to generate the public matrix and `σ` to derive small coefficients for `s` and `e`. The encapsulation key `ek` contains the encoded Number-Theoretic Transform (NTT) representation of `t` followed by `ρ`. The expanded decapsulation key `dk` contains the encoded NTT representation of `s`, then `ek`, `H(ek)`, and `z`. [FIPS 203, Algorithms 13, 16, and 19](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=38)

### 2. Encapsulation (`Encaps`)

The sender uses an `ek` that passed the byte-array length and coefficient checks. The encoded coefficients must be in the range 0–3328. It samples a fresh 32-byte `m`, computes `(K, r) = G(m ‖ H(ek))`, and obtains `c = K-PKE.Encrypt(ek, m, r)`. It retains `K` and sends `c`. Key generation and encapsulation report an error if their random-bit generator fails. [FIPS 203, §§6.2 and 7.1–7.2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=45)

### 3. Decapsulation (`Decaps`)

The recipient checks the ciphertext type and length on each call. It also needs assurance that `dk` passed its type, length, and embedded-key hash checks. From checked inputs, it decrypts `c` to get `m′`, computes a candidate secret and `r′` from `G(m′ ‖ H(ek))`, and re-encrypts to obtain `c′`. It computes the fallback `J(z ‖ c)` and returns the candidate if `c′ = c`, or the fallback otherwise. The match result stays private. [FIPS 203, Algorithm 18 and §7.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=43)

This fallback is **implicit rejection**. A failure of the required input checks stops the operation before decapsulation. Re-encryption and implicit rejection are part of the Fujisaki–Okamoto transform. Under the scheme’s security assumptions, the resulting KEM is designed to provide **IND-CCA2**. In that model, an adversary who can request decapsulation of other ciphertexts still should be unable to distinguish the target secret from random. [FIPS 203, §§3.2 and 6.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=42) · [NIST SP 800-227, §2.3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf#page=18)

### Why K-PKE decryption works

K-PKE computes on polynomials of degree below 256, with coefficients modulo 3329 and products reduced modulo `x²⁵⁶ + 1`. The NTT speeds up multiplication. During encryption, `r` determines the small vector `y` and errors `e₁` and `e₂`. The polynomial `μ` encodes each bit of `m` as 0 or 1665. [FIPS 203, §4.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=33) · [FIPS 203, Algorithms 13–15](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=38)

```text
KeyGen       t = A·s + e
Encryption   u = Aᵀ·y + e₁,  v = tᵀ·y + e₂ + μ
Cancellation v − sᵀ·u = μ + eᵀ·y + e₂ − sᵀ·e₁
```

The last equation shows cancellation before accounting for compression. The actual ciphertext stores compressed `u` and `v`. The recipient decompresses them to `u′` and `v′`, computes `w = v′ − sᵀ·u′`, and rounds its coefficients back to bits. Recovery succeeds when the remaining noise and compression error stay within the decoding margin. [FIPS 203, §4.2.1 and Algorithm 15](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=40)

## Samples

### Exchange between two parties

The party receiving `c` owns the key pair. In an honest exchange, the recipient’s `K′` equals the sender’s `K` with overwhelming probability. [FIPS 203, Figure 1 and §3.2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=21)

```text
Recipient                 Public channel                 Sender
KeyGen() → (ek, dk)       ──────── ek ────────▶
                          ◀─────── c ─────────   Encaps(ek) → (K, c)
Decaps(dk, c) → K′
```

### Published known-answer tests

NIST’s Automated Cryptographic Validation Protocol (ACVP) publishes the input `ek` and fixed test input `m`, along with the expected ciphertext `c` and shared secret `K`. Use the test-group and test-case identifiers below to retrieve the full records. Live encapsulation samples a fresh `m`. [NIST ACVP test format](https://pages.nist.gov/ACVP/draft-celi-acvp-ml-kem.html) · [Pinned NIST vector file](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json)

```text
ML-KEM-512  (group 1, case 1)
K = 750762FFF91F75F35AF36CDA90E5A77D1F2C93B3F82135F4279EEF169B234270
ML-KEM-768  (group 2, case 26)
K = 35EF26BA6059871449DB4367B76AAC203869E75362F6E6AF7864AF6E0DE22C88
ML-KEM-1024 (group 3, case 51)
K = 007AECD6B1C6562157983764F89C0DB5DFEBCEF26002D9F7F2209C1C3DE912CA
```

OpenSSL 3.5.9 reproduced the full ciphertext and the 32-byte secret for each encapsulation above. It also reproduced the expected secrets for decapsulation cases 77, 86, and 96 in groups 4, 5, and 6, respectively. [Pinned NIST vector file](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json) · [OpenSSL ML-KEM test interface](https://docs.openssl.org/3.5/man7/EVP_KEM-ML-KEM/)

## Usage

**TLS 1.3.** RFC 10024 specifies `X25519MLKEM768`. The client supplies an ephemeral ML-KEM-768 encapsulation key and its X25519 share. The server encapsulates to that key and returns the ML-KEM ciphertext with its X25519 share. The hybrid shared secret feeds the TLS key schedule, which derives distinct client and server traffic keys. TLS can use AES-GCM to encrypt and authenticate the application data. Peer authentication comes from the TLS handshake. [RFC 10024, §4](https://www.rfc-editor.org/rfc/rfc10024.html#section-4) · [RFC 9846, §§4, 5, and 7](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1)

**Encrypted messages and files.** RFC 9936 specifies ML-KEM for Cryptographic Message Syntax (CMS). A sender encapsulates to a recipient’s public key, derives a key-encryption key, and uses that key to wrap the separately generated content-encryption key. The content-encryption key protects the message or file. Appendix C gives a full example with ML-KEM-512 and AES-128-GCM. [RFC 9936, §2 and Appendix C](https://www.rfc-editor.org/rfc/rfc9936.html#appendix-C)

## Security levels

FIPS 203 assigns categories 1, 3, and 5. NIST compares these categories with the work required for exhaustive key search against AES-128, AES-192, and AES-256, respectively. These are benchmarks for attack cost. The 32-byte shared-secret length is the same across all three categories. NIST identifies ML-KEM-768 as the default parameter set. [FIPS 203, §§3.2 and 8](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=48) · [RFC 9958, Table 2](https://www.rfc-editor.org/rfc/rfc9958.html#table-2)

| Set | Category | Rank `k` | Encapsulation key | Decapsulation key | Ciphertext | Secret |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-512 | 1 | 2 | 800 | 1,632 | 768 | 32 |
| ML-KEM-768 | 3 | 3 | 1,184 | 2,400 | 1,088 | 32 |
| ML-KEM-1024 | 5 | 4 | 1,568 | 3,168 | 1,568 | 32 |

Sizes in the table are serialized bytes, with expanded `dk` sizes in the decapsulation key column. FIPS 203 also allows storing the 64-byte seed pair `(d, z)` under the same protections as `dk` and regenerating the key pair later. [FIPS 203, §7.1 and Table 3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=44)

**Honest-exchange reliability.** NIST estimates mismatch probabilities at `2^(−138.8)`, `2^(−164.8)`, and `2^(−174.8)` for ML-KEM-512, ML-KEM-768, and ML-KEM-1024, respectively. These estimates condition on successful randomness generation and model hash functions and extendable-output functions as uniform random functions. [FIPS 203, §3.2 and Table 1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=24)

## Threats and assumptions

**Key substitution and weak authentication.** An active intermediary can substitute a public key during an unauthenticated exchange. A protocol can bind a static `ek` to its owner via a certificate or authenticate the transcript of an ephemeral exchange. The protocol determines whether one or both endpoints authenticate. [NIST SP 800-227, §§4.2 and 5.2.2–5.2.3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf#page=26)

**Weak randomness and key compromise.** Predictable seeds undermine key generation or encapsulation. A leaked static `dk` can expose secrets from previously recorded encapsulations to that key. Forward secrecy depends on the surrounding protocol and its use and disposal of ephemeral secrets. [FIPS 203, §§3.3 and 7](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=25) · [NIST SP 800-227, §§4.1–4.2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf#page=24) · [RFC 9936, §4](https://www.rfc-editor.org/rfc/rfc9936.html#section-4)

**Side channels and implementation defects.** Timing or other observable behavior can leak private intermediate values. Implementations must protect the implicit-rejection decision and perform the specified input checks. Constant-time comparison and key selection help protect decapsulation, and the compiled code needs to preserve those properties on the target platform. [FIPS 203, §§6.3 and 7.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=42) · [NIST SP 800-227, §3.3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf#page=22)

## Documented attacks and exploits

**KyberSlash1 and KyberSlash2.** Bernstein and coauthors demonstrated secret-key recovery in affected Kyber implementations on experimental devices. The vulnerabilities came from variable-time division on secret-dependent values. The reported recoveries concern specific implementations and platforms. [KyberSlash paper, IACR ePrint 2024/1049](https://eprint.iacr.org/2024/1049.pdf)

**CVE-2024-36405.** The Open Quantum Safe advisory describes a compiler-induced timing leak in certain Kyber builds and reports a local proof of concept that recovered the full secret key. The advisory lists liboqs versions through 0.10.0 as affected and 0.10.1 as the first patched release. This case shows why compiled machine code matters to constant-time assurances. [Open Quantum Safe advisory](https://github.com/open-quantum-safe/liboqs/security/advisories/GHSA-f2v9-5498-2vpp)

**Mathematical cryptanalysis.** The Kyber submission analyzes primal and dual lattice-reduction attacks on the underlying learning-with-errors problem. Their estimated costs depend on the attack and computing model. After assessing recent cryptanalysis, NIST stated on 3 December 2026 that it remained confident in its post-quantum standards. [CRYSTALS-Kyber specification, §5.1](https://pq-crystals.org/kyber/data/kyber-specification-round3-20210804.pdf#page=25) · [FIPS 203, §8](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=49) · [NIST assessment, 3 December 2026](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)

## Standard errata and CipherMentis crate status

NIST lists two potential corrections. Appendix A includes the NTT table entry `1` at index 0 for direct indexing. Algorithms 9 and 10 use indices 1–127. The comment on line 7 of Algorithm 15 should name `w`, which the pseudocode already uses. [NIST FIPS 203 potential updates](https://csrc.nist.gov/files/pubs/fips/203/final/docs/fips-203-potential-updates.xlsx)

`cm-mlkem` is a dependency-free `no_std` Rust crate. The `ml_kem_512`, `ml_kem_768`, and `ml_kem_1024` modules expose parameter-specific key and ciphertext types. They share the KEM, K-PKE, polynomial arithmetic, and SHA-3 code. The caller supplies the cryptographic random-bit generator.

Decapsulation-key import checks the serialized length, the stored hash of the embedded encapsulation key, and that key’s coefficient encoding. `encapsulation_key()` returns that embedded key. Pairwise consistency is a separate check described in FIPS 203. [FIPS 203, §§7.1–7.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=44)

For [recovery](../../../docs/integration.md#account-recovery), `DecapsulationKey::from_bytes_checked` also checks private coefficient encoding, compares the embedded key to an independently trusted public key, and tests the pair with a fresh local encapsulation. This probabilistic test cannot validate the rejection seed `z`. Authenticate the complete backup before import. Ordinary decapsulation retains implicit rejection. [FIPS 203, §7.1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=45)

The crate’s Rust tests cover 501 NIST ACVP cases across the three parameter sets, including exact implicit-rejection outputs. They use both of NIST’s current encapsulation–decapsulation test revisions, `FIPS203` and `FIPS203-tr1`. The crate also tests its SHA-3 and SHAKE functions against NIST vectors. The examples above record an independent OpenSSL 3.5.9 cross-check.

## References

- NIST (2024). *Module-Lattice-Based Key-Encapsulation Mechanism Standard*. [FIPS 203 and errata](https://csrc.nist.gov/pubs/fips/203/final)
- NIST (2025). *Recommendations for Key-Encapsulation Mechanisms*. [SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final)
- NIST (2026). *Transition to Post-Quantum Cryptography Standards*. [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)
- NIST (2018). *Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography*. [SP 800-56A Rev. 3](https://csrc.nist.gov/pubs/sp/800/56/a/r3/final)
- Avanzi et al. (2021). *CRYSTALS-Kyber algorithm specifications and supporting documentation*, version 3.02. [Round-three submission](https://pq-crystals.org/kyber/data/kyber-specification-round3-20210804.pdf)
- NIST ACVP-Server. ML-KEM FIPS 203 encapsulation and decapsulation sample vectors. [Revision c719d09](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json)
- OpenSSL Project. ML-KEM encapsulation and deterministic test interface. [OpenSSL 3.5 documentation](https://docs.openssl.org/3.5/man7/EVP_KEM-ML-KEM/)
- IETF (2026). *The Transport Layer Security (TLS) Protocol Version 1.3*. [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html)
- IETF (2026). *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*. [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)
- IETF (2026). *Use of ML-KEM in the Cryptographic Message Syntax (CMS)*. [RFC 9936](https://www.rfc-editor.org/rfc/rfc9936.html)
- IETF (2026). *Post-Quantum Cryptography for Engineers*. [RFC 9958](https://www.rfc-editor.org/rfc/rfc9958.html)
- Bernstein et al. (2024). *KyberSlash: Exploiting secret-dependent division timings in Kyber implementations*. [IACR ePrint 2024/1049](https://eprint.iacr.org/2024/1049.pdf)
- Open Quantum Safe (2024). Kyber control-flow timing leak advisory. [CVE-2024-36405](https://github.com/open-quantum-safe/liboqs/security/advisories/GHSA-f2v9-5498-2vpp)
- NIST (3 December 2026). *NIST Statement on Implications of Recent Research on Cryptographic Security*. [NIST statement](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)
