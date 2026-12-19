# ML-DSA research report

**Module-Lattice-Based Digital Signature Algorithm**

CipherMentis Core · `cm-mldsa` · 9 December 2026 · Crate notes updated 12 December 2026

## What ML-DSA is

ML-DSA is a post-quantum digital signature scheme. A signer generates a public verification key `pk` and a private signing key `sk`. The signer uses `sk` to produce a signature for a message, and anyone with `pk` can check that signature. NIST standardized ML-DSA in FIPS 204, based on CRYSTALS-Dilithium version 3.1. [FIPS 204, §1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=11) · [FIPS 204, Appendix D](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=64)

## Purpose

A valid signature provides evidence that the signed bytes are intact and that the signer possessed the corresponding private key. To associate that key with a person, service, or publisher, the verifier needs a trusted binding, such as a validated certificate or a preconfigured public key. This lets applications authenticate software releases, signed messages, and certificates. [FIPS 204, §§1–1.1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=11) · [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)

## The problem and how ML-DSA addresses it

**The problem.** A verifier must detect tampering and distinguish authentic signatures from forgeries. RSA signatures rely on the hardness of factoring-related problems, and ECDSA relies on the elliptic-curve discrete logarithm problem. A sufficiently capable quantum computer running Shor’s algorithm could recover classical private signing keys from public information. This could let an attacker sign a counterfeit update, document, or certificate under an otherwise trusted key. [NIST IR 8547, §§2.1.1 and 3.1](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf#page=10)

**The approach.** ML-DSA computes a noisy public-key relation `t = A·s₁ + s₂` over polynomials. The matrix `A` is public, `s₁` is secret, and the small secret vector `s₂` is the error term. FIPS 204 relates security to **Module Learning With Errors** (MLWE) and **SelfTargetMSIS**, a variant of Module Short Integer Solution. Signing uses a commitment, a challenge derived from the message and commitment, and a short response. Rejection sampling limits the information that accepted responses reveal about the secret. [FIPS 204, §§3.2–3.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=19)

## Algorithm

FIPS 204 defines **pure ML-DSA** and **HashML-DSA**, a domain-separated pre-hash variant. For byte-aligned messages, pure ML-DSA formats `M′ = 0x00 ‖ byte(len(ctx)) ‖ ctx ‖ M`. HashML-DSA uses `0x01` and includes the pre-hash algorithm identifier and the message digest. Both support a context `ctx` of up to 255 bytes. Below, `H` denotes SHAKE256 with the indicated output length in bytes. [FIPS 204, §§5.2–5.4 and 7](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=27)

### 1. Key generation (`KeyGen`)

The signer samples a 32-byte seed `ξ`. The internal algorithm expands `ξ` and the matrix dimensions `k` and `ℓ` into `ρ`, `ρ′`, and `K`. The public seed `ρ` determines `A`, and the private seed `ρ′` determines the small vectors `s₁` and `s₂`. The signer computes `t = A·s₁ + s₂` and uses `Power2Round` to split it into `t₁` and `t₀`. The public key encodes `(ρ, t₁)`. The expanded private key encodes `(ρ, K, tr, s₁, s₂, t₀)`, where `tr = H(pk, 64)`. [FIPS 204, Algorithms 1 and 6](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=33) · [FIPS 204 errata](https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx)

### 2. Signature generation (`Sign`)

The signer computes `μ = H(tr ‖ M′, 64)` and derives a mask seed from `K`, `rnd`, and `μ`. The default hedged mode draws 32 fresh random bytes for `rnd`. The optional deterministic mode uses 32 zero bytes. On each trial the signer derives a mask vector `y`, computes `w = A·y`, and hashes `μ ‖ w1Encode(HighBits(w))` to obtain the challenge digest `c̃`. It derives `c` from `c̃` and computes `z = y + c·s₁`. It checks the response and commitment bounds before constructing a hint vector `h`. It encodes `(c̃, z, h)` for a trial that also passes the final correction and hint bounds. [FIPS 204, Algorithms 2 and 7](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=35)

### 3. Signature verification (`Verify`)

The verifier checks the public-key and signature lengths, decodes the signature, and rejects an invalid hint encoding. It rebuilds `A` from `ρ`, derives `μ` from the public key and formatted message, and derives `c` from `c̃`. It computes `w′ = A·z − c·2ᵈ·t₁` and uses `h` to reconstruct the high bits of the commitment. It accepts when `z` meets the prescribed bound and hashing the reconstructed commitment with `μ` reproduces `c̃`. [FIPS 204, Algorithms 3 and 8](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=37)

### Why signature verification works

Polynomials have degree below 256, with coefficients modulo 8,380,417 and products reduced modulo `x²⁵⁶ + 1`. The Number-Theoretic Transform (NTT) speeds up multiplication. With `t = 2ᵈ·t₁ + t₀` and `d = 13`, substitution gives the relation below. The signer’s bounds and hint allow the verifier to reconstruct the same commitment high bits. Binding the challenge to the public key, message, and context makes altered inputs fail verification under the security assumptions. [FIPS 204, Table 1 and §§6.2–6.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=35)

```text
Signing response        z = y + c·s₁
Verification expression w′ = A·z − c·2ᵈ·t₁
After substitution      w′ = A·y − c·s₂ + c·t₀
```

## Samples

### Sign and verify a release manifest

The publisher signs the release manifest with `sk`. The verifier checks the manifest and signature against the publisher’s trusted `pk` and the application’s context. If the verifier changes a message byte, the original signature should fail validation. [FIPS 204, §§5.2–5.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=28)

```text
Publisher                              Verifier
KeyGen() → (pk, sk)                    Obtain trusted pk
Sign(sk, manifest, ctx) → signature    Verify(pk, manifest, signature, ctx)
```

### Published known-answer tests

Each case below uses NIST’s published private key, message, context, and expected signature for **deterministic pure ML-DSA**. The digest is a SHA-256 fingerprint of the full expected signature for easy comparison. [NIST ACVP test format](https://pages.nist.gov/ACVP/draft-celi-acvp-ml-dsa.html) · [Pinned NIST sigGen vectors](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json)

```text
ML-DSA-44 (group 1, case 1, 2,420 bytes)
ab459c06c5f91cc8f700b131f4887196d3d958292e4040f27c7a8f5d9e7b5201
ML-DSA-65 (group 3, case 31, 3,309 bytes)
40e66acacd9feda88c6323f92c69a2daab7a81f0fd0359f1b9c98029a973b131
ML-DSA-87 (group 5, case 61, 4,627 bytes)
359b3fa6e2f8284eab241b23d542a164b69c1a11207df57afee6568b28acdf77
```

OpenSSL 3.5.9 reproduced all three signatures byte-for-byte and rejected their one-byte message changes. It also derived the expected public key for one seed per parameter set and matched one accept and one reject case per set from NIST’s separate verification vectors. [Pinned keyGen vectors](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json) · [Pinned sigVer vectors](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json) · [OpenSSL ML-DSA API](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/)

## Usage

**X.509 certificates.** RFC 9881 specifies algorithm identifiers and key encodings for ML-DSA in X.509, including signatures on certificates and certificate revocation lists. The verifier still applies its certificate path validation and trust policy. [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)

**Signed messages.** RFC 9882 specifies pure ML-DSA for Cryptographic Message Syntax (CMS), with an empty ML-DSA context. CMS can digest content and sign a set of attributes that includes that digest. This is the CMS content-binding step within its pure ML-DSA profile. [RFC 9882, §§3.1–3.2](https://www.rfc-editor.org/rfc/rfc9882.html#section-3.1)

**Software and firmware.** Update systems can use signatures to authenticate releases before installation. The signed bytes must cover the content or a manifest that binds the content. Verification uses a trusted publisher key and the update system’s authorization and version policy. ML-DSA is an option for deployments whose signers and verifiers support it. [FIPS 204, §1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=11) · [NIST SP 800-193](https://csrc.nist.gov/pubs/sp/800/193/final)

## Security levels

The suffix of each parameter-set name gives the dimensions `k × ℓ` of `A`. NIST’s category benchmarks use collision search against SHA-256 or SHA3-256 for category 2, and exhaustive key search against AES-192 and AES-256 for categories 3 and 5. These categories express attack-cost benchmarks. The table lists the raw encoded lengths in bytes, including the expanded private key. [FIPS 204, §4 and Tables 1–2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=25) · [RFC 9958, Table 2](https://www.rfc-editor.org/rfc/rfc9958.html#table-2)

| Set | Category | `k × ℓ` | Public key | Private key | Signature | Benchmark |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| ML-DSA-44 | 2 (target) | 4 × 4 | 1,312 | 2,560 | 2,420 | SHA-256 |
| ML-DSA-65 | 3 | 6 × 5 | 1,952 | 4,032 | 3,309 | AES-192 |
| ML-DSA-87 | 5 | 8 × 7 | 2,592 | 4,896 | 4,627 | AES-256 |

For ML-DSA-44, FIPS 204 claims category 2 when the approved random-bit generator used for key generation has at least 192 bits of security strength. With at least 128 but fewer than 192 bits, the claim is category 1. [FIPS 204, §3.6.1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=22)

FIPS 204 permits retaining the 32-byte seed `ξ` to regenerate the key pair. The seed is private key material and requires the same protection as `sk`. [FIPS 204, §§3.6 and 4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=26) · [RFC 9881, §6](https://www.rfc-editor.org/rfc/rfc9881.html#section-6)

## Threats and assumptions

**Forgery and trust failures.** The intended security property is strong unforgeability under adaptive chosen-message attack. Even after obtaining signatures on chosen messages, an attacker should be unable to produce a new valid message-and-signature pair, including a new signature for an already signed message. In deployment, key substitution, compromised trust anchors, or failure to enforce authorization can still cause a verifier to accept an attacker’s signature. [FIPS 204, §§3.1–3.2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=19) · [Dilithium round-three specification, §6.2](https://pq-crystals.org/dilithium/data/dilithium-specification-round3-20210208.pdf#page=24)

**Key compromise, randomness, and context.** Exposure of `sk` or its seed enables signatures under that key. Key generation needs a secure random source. Hedged signing combines fresh randomness with secret key material and a message representative. Applications bind context and check the exact signed bytes, and handle freshness or rollback through signed metadata and verifier policy. [FIPS 204, §§3.6 and 5.2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=22) · [NIST SP 800-193](https://csrc.nist.gov/pubs/sp/800/193/final)

**Side channels and faults.** Timing, power, or physical fault injection can expose information from a vulnerable implementation. The signing loop handles sensitive masks and rejected attempts. Implementations need protections appropriate to the device and its threat model. [FIPS 204, §3.6.1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=22) · [NIST conference presentation on Dilithium side channels](https://csrc.nist.gov/Presentations/2024/single-trace-side-channel-attacks)

## Documented attacks and exploits

**Fault injection against hedged Dilithium.** Sönke Jendral reported recovery of a secret key vector from a vulnerable hedged Dilithium implementation in a physical fault-injection experiment. The result illustrates a hardware implementation risk even when signing uses fresh randomness. [IACR ePrint 2024/238](https://opencryptology.org/2024/238)

**CVE-2025-15469.** OpenSSL reported that its affected `dgst` command could silently process only a prefix of an oversized input when using one-shot signature algorithms, including ML-DSA. In workflows that both signed and verified through that command, trailing data could escape the integrity check. The advisory identifies 3.5.5 and 3.6.1 as the fixes for the affected branches. [OpenSSL security advisory, 27 January 2026](https://openssl-library.org/news/secadv/20260127.txt)

**Mathematical cryptanalysis.** The Dilithium submission analyzes lattice-reduction methods against the underlying assumptions. These estimates depend on the cost model. After assessing recent cryptanalysis, NIST stated on 3 December 2026 that it remained confident in the security of its post-quantum standards. [Dilithium round-three specification, §6.3](https://pq-crystals.org/dilithium/data/dilithium-specification-round3-20210208.pdf#page=26) · [NIST assessment, 3 December 2026](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)

## Standard errata and CipherMentis crate status

NIST’s 31 July 2026 workbook lists pending corrections. Relevant examples clarify the NTT evaluation points, identify `M′` as the formatted message in internal signing and verification, and align the prose challenge-hash order with Algorithm 7, which places `μ` before encoded `w₁`. The workbook also proposes revised signing-loop estimates. These entries are potential updates to the published standard. [NIST FIPS 204 potential updates](https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx)

`cm-mldsa` is a dependency-free `no_std` Rust crate. The `ml_dsa_44`, `ml_dsa_65`, and `ml_dsa_87` modules expose parameter-specific public-key, private-key, and signature types. They share the ML-DSA, polynomial arithmetic, and SHAKE code. The crate implements pure ML-DSA with hedged and deterministic signing and contexts of up to 255 bytes. It does not implement HashML-DSA. The caller supplies the cryptographic random-bit generator.

Private-key import checks the serialized length, that `s₁` and `s₂` lie in `[−η, η]`, and that `t₀` and `tr` match the values recomputed from `ρ`, `s₁`, and `s₂`. `verifying_key()` returns the public key recomputed from the private key. Public keys and signatures need only the correct length, and verification rejects a malformed hint encoding. [FIPS 204, Algorithm 21](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=42) · [FIPS 204, Algorithm 25](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=44)

The public key cannot validate the signing seed `K`. Authenticate all private bytes together with the account and key version before [recovery](../../../docs/integration.md#account-recovery). For contexts over 255 bytes, the Rust signing API returns `ContextTooLong` and verification returns `InvalidSignature`. The implementation caps signing at 1,000 attempts. The published minimum for a bounded loop is 814. [FIPS 204, Appendix C](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=62)

The crate’s Rust tests cover 1,020 NIST ACVP cases across the three parameter sets. They cover key generation, and signing and verification through both the public API and the internal interface, including the external-`μ` cases. They use both of NIST’s current signing test revisions, `FIPS204` and `FIPS204-tr1`, and skip the 315 HashML-DSA cases. The crate reproduces the three known-answer signatures above byte for byte and tests its SHAKE functions against NIST vectors. The examples above record an independent OpenSSL 3.5.9 cross-check.

## References

- NIST (2024). *Module-Lattice-Based Digital Signature Standard*. [FIPS 204 and errata](https://csrc.nist.gov/pubs/fips/204/final)
- NIST (2026). *Transition to Post-Quantum Cryptography Standards*. [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)
- NIST (2018). *Platform Firmware Resiliency Guidelines*. [SP 800-193](https://csrc.nist.gov/pubs/sp/800/193/final)
- Bai et al. (2021). *CRYSTALS-Dilithium algorithm specifications and supporting documentation*, version 3.1. [Round-three submission](https://pq-crystals.org/dilithium/data/dilithium-specification-round3-20210208.pdf)
- NIST ACVP-Server. ML-DSA FIPS 204 sample vectors at revision c719d09. [Key generation](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json) · [Signing](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json) · [Verification](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json)
- OpenSSL Project. ML-DSA signature options and test interface. [OpenSSL 3.5 documentation](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/)
- IETF (2025). ML-DSA in X.509 public key infrastructure. [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)
- IETF (2025). *Use of the ML-DSA Signature Algorithm in the Cryptographic Message Syntax (CMS)*. [RFC 9882](https://www.rfc-editor.org/rfc/rfc9882.html)
- IETF (2026). *Post-Quantum Cryptography for Engineers*. [RFC 9958](https://www.rfc-editor.org/rfc/rfc9958.html)
- Jendral (2024). *A Single Trace Fault Injection Attack on Hedged CRYSTALS-Dilithium*. [IACR ePrint 2024/238](https://opencryptology.org/2024/238)
- OpenSSL Project (2026). Security advisory for CVE-2025-15469. [27 January 2026 advisory](https://openssl-library.org/news/secadv/20260127.txt)
- NIST (3 December 2026). *NIST Statement on Implications of Recent Research on Cryptographic Security*. [NIST statement](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)
