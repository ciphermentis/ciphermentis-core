# SLH-DSA research report

**Stateless Hash-Based Digital Signature Algorithm**

CipherMentis Core · `cm-slhdsa` · 11 December 2026 · Crate notes updated 12 December 2026

The accompanying PDF and DOCX are abridged editions dated 11 December. Their test counts describe that snapshot.

## What SLH-DSA is

SLH-DSA is a post-quantum digital signature scheme standardized in NIST FIPS 205 and based on SPHINCS+ version 3.1. A signer retains a private key `SK` and distributes a public key `PK`. Verifiers use `PK` to check signatures. The signer can reuse the key without maintaining a counter that assigns a new leaf to each signature. [FIPS 205, §3.1 and Appendix A](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf)

## Purpose

A valid signature provides evidence that the signed bytes are intact and were signed with the corresponding private key. The verifier still needs a trusted binding between the public key and the signer. The scheme offers a hash-based option for signing certificates, messages, and software or firmware manifests. [FIPS 205, §§1 and 3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) · [RFC 9909, §§1 and 8](https://www.rfc-editor.org/rfc/rfc9909.html#section-1)

## The problem and how SLH-DSA addresses it

**The problem.** A signer needs to resist forgery even if an adversary can obtain signatures on chosen messages. A sufficiently capable quantum computer running Shor’s algorithm threatens RSA and elliptic-curve signatures. Stateful hash-based schemes provide another option, but their security depends on preserving the state that tracks consumed one-time keys. [RFC 9909, §1](https://www.rfc-editor.org/rfc/rfc9909.html#section-1) · [RFC 9814, §2](https://www.rfc-editor.org/rfc/rfc9814.html#section-2)

**The approach.** SLH-DSA selects a signing position from a message digest and uses a few-time scheme called **Forest of Random Subsets** (FORS) to sign the digest at that position. A hypertree of Merkle trees links that FORS public key to the signer’s public root. The scheme relies on properties of its underlying SHA-2 or SHAKE functions and their use at distinct tree and chain addresses. [FIPS 205, §§3–4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=19)

## Algorithm

FIPS 205 defines **pure SLH-DSA** and **HashSLH-DSA**. Pure signing formats the message as `M′ = 0x00 ‖ byte(len(ctx)) ‖ ctx ‖ M`. The pre-hash form sets `M′ = 0x01 ‖ byte(len(ctx)) ‖ ctx ‖ DER(OID(PH)) ‖ PH(M)`, where `PH` is the pre-hash function and `DER(OID(PH))` is its encoded object identifier, including the ASN.1 tag and length. Both accept a context `ctx` of up to 255 bytes. The notation `‖` concatenates values, and `n` is the parameter set’s security parameter in bytes. [FIPS 205, §§10.2–10.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=48)

### 1. Key generation (`KeyGen`)

The signer draws three fresh `n`-byte values from an approved random-bit generator instantiated at a security strength of at least `8n` bits. `SK.seed` derives the WOTS+ and FORS secret values, `SK.prf` keys the message randomizer, and `PK.seed` is public and used in the hash functions. Key generation computes `PK.root`, the root of the top Merkle tree. The encodings are `PK = PK.seed ‖ PK.root` and `SK = SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`. [FIPS 205, §§9.1 and 10.1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=43)

### 2. Signature generation (`Sign`)

The signer computes the randomizer `R = PRF_msg(SK.prf, opt_rand, M′)`. Hedged signing uses fresh `n`-byte randomness for `opt_rand`, while deterministic signing uses `PK.seed`. FIPS 205 recommends using each key pair for only one signing variant. [FIPS 205, §§9.1–9.2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=44)

The signer hashes `R`, the public seed, the public root, and `M′` to derive a FORS digest and the tree and leaf indices. FORS signs the digest. A hypertree signature authenticates the FORS public key via successive XMSS layers. Each layer uses a Winternitz one-time signature (WOTS+) and a Merkle authentication path. The final signature encodes `R ‖ SIG_FORS ‖ SIG_HT`. [FIPS 205, §§7–9 and Algorithm 22](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=36)

### 3. Signature verification (`Verify`)

Verification takes a public key with two `n`-byte fields. The external algorithm rejects contexts longer than 255 bytes and formats the message with the selected mode and context. Internal verification checks the signature length and recomputes the digest and indices from `R`, `PK`, and `M′`. It reconstructs a candidate FORS public key from the digest and signature, then follows the hypertree signature through each XMSS layer to compute a candidate top root. It accepts when that root equals `PK.root`. [FIPS 205, §§9.3 and 10.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=46)

### Why signature verification works

At each XMSS layer, the verifier finishes the WOTS+ hash chains from their supplied positions to recover a public key. A Merkle authentication path supplies the sibling nodes needed to compute that layer’s root. The next layer authenticates that root, all the way to the one the verifier trusts. Hash addresses distinguish layers, trees, nodes, and chains. The message digest determines what FORS authenticates and where the path begins. [FIPS 205, §§4–8](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=21)

```text
Formatted message, R, PK → FORS digest + tree and leaf indices
Digest and FORS signature → candidate FORS public key
FORS public key and hypertree signature → candidate top root
Accept when candidate top root equals PK.root
```

## Samples

### Sign and verify a firmware manifest

The publisher signs a manifest that binds the firmware image to its version and digest. The verifier checks the exact manifest bytes and context with the trusted public key, validates the image digest, and applies its version policy before installation. [FIPS 205, Algorithms 21, 22, and 24](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=47) · [NIST SP 800-193](https://csrc.nist.gov/pubs/sp/800/193/final)

```text
Publisher                            Verifier
slh_keygen() → (SK, PK)              Obtain trusted PK
slh_sign(manifest, ctx, SK) → SIG    slh_verify(manifest, SIG, ctx, PK)
```

### Published known-answer tests

These three NIST ACVP cases use deterministic pure `SLH-DSA-SHA2-128f` through the external signing interface. The pinned records contain the complete test keys, messages, contexts, and expected signatures. Each signature is 17,088 bytes. The values below are SHA-256 fingerprints of those full signature bytes. [NIST ACVP test format](https://pages.nist.gov/ACVP/draft-livelsberger-acvp-slh-dsa.html) · [Pinned NIST sigGen vectors](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json)

```text
Group 1, case 1 (181-byte context)
bbb6d871d044d556479ec254c41c961a398d720052bad526592525a338eaf645
Group 1, case 2 (empty context)
1fad53bd39c411b9e25dae16efda929414fa980092a472896e620583262bbc8a
Group 1, case 3 (255-byte context)
6c5e0b06d2d47d89ef2a820bb34ec403ccae4ae05e393dc039481e4fcd775b44
```

OpenSSL 3.5.9 reproduced all three signatures byte for byte, verified them with the published public keys and contexts, and rejected a one-bit change to each message. [OpenSSL SLH-DSA signature interface](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-SLH-DSA/)

## Usage

**X.509 certificates.** RFC 9909 specifies SLH-DSA key and signature encodings in certificates and certificate revocation lists. The profile uses an empty context and distinguishes pure and pre-hash modes by their identifiers. For an SLH-DSA signature on a certificate or revocation list, the issuer’s verification key and the signature must use the same algorithm identifier. [RFC 9909, §§1, 3–5, and 8](https://www.rfc-editor.org/rfc/rfc9909.html#section-1)

**Signed messages.** RFC 9814 profiles pure SLH-DSA with an empty context in CMS signed-data. When signed attributes are present, the signature covers their DER encoding, and their message-digest attribute binds the content. [RFC 9814, §§1 and 4](https://www.rfc-editor.org/rfc/rfc9814.html#section-4)

**Software and firmware.** Update systems can authenticate a release manifest with a trusted publisher key. Compact public keys can help in constrained verifiers, while signature size and verification cost depend on the chosen parameter set. [FIPS 205, Table 2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=53) · [NIST SP 800-193](https://csrc.nist.gov/pubs/sp/800/193/final)

## Security levels

FIPS 205 defines 12 parameter sets. Each row applies to both the `SLH-DSA-SHA2-` and `SLH-DSA-SHAKE-` families. The `s` sets optimize signature size. The `f` sets trade larger signatures and slower verification for faster key generation and signing. Categories 1, 3, and 5 use exhaustive key search against AES-128, AES-192, and AES-256, respectively, as benchmarks. Sizes are raw encoded bytes. [FIPS 205, §11 and Table 2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=53) · [RFC 9909, §1](https://www.rfc-editor.org/rfc/rfc9909.html#section-1)

| Suffix (both hash families) | Category | `n` | Public key | Private key | Signature |
| --- | ---: | ---: | ---: | ---: | ---: |
| `128s` | 1 | 16 | 32 | 64 | 7,856 |
| `128f` | 1 | 16 | 32 | 64 | 17,088 |
| `192s` | 3 | 24 | 48 | 96 | 16,224 |
| `192f` | 3 | 24 | 48 | 96 | 35,664 |
| `256s` | 5 | 32 | 64 | 128 | 29,792 |
| `256f` | 5 | 32 | 64 | 128 | 49,856 |

The category claims assume at most `2⁶⁴` signatures under one key pair. FORS security degrades gradually if the same signing position is selected for multiple messages. [FIPS 205, §§8 and 11](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=53)

## Threats and assumptions

**Forgery and signer trust.** The design target is existential unforgeability under chosen-message attack. Access to signatures on chosen messages should leave forgery of a valid signature on a new message infeasible. A verifier still needs to authenticate the public key and enforce which signer is authorized for the message. [FIPS 205, §§3 and 11](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) · [RFC 9909, §9](https://www.rfc-editor.org/rfc/rfc9909.html#section-9)

**Key exposure, randomness, and pre-hashing.** A leaked private key enables forgery. Key generation requires fresh random material, including for signers that later use deterministic signing. To preserve the parameter set’s strength when pre-hashing or signing an application-level digest, FIPS 205 calls for at least `8n` bits of classical collision and second-preimage resistance. [FIPS 205, §§3.1 and 10](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=47)

**Message binding.** FIPS 205 distinguishes resistance to forgery by outsiders from resistance to a key owner deliberately producing a signature that is valid for two different messages. NIST estimates that the work for the key owner to do so falls below the security category benchmark for ten of the twelve parameter sets. The exceptions are the two `128f` sets. Applications that require this stronger property need to account for it when choosing parameters or use an additional message-binding construction. [FIPS 205, §11](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=54)

**Side channels and faults.** Physical leakage and faults in tree computation can affect a signing implementation. FIPS 205 uses hedged signing by default and favors it where side channels are a concern. RFC 9909 identifies redundant signing computations as a countermeasure for devices exposed to faults. [FIPS 205, §9.2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=46) · [RFC 9909, §9](https://www.rfc-editor.org/rfc/rfc9909.html#section-9)

## Documented attacks and exploits

**Fault injection against the SPHINCS family.** Published research found that faults during signing could make signature forgery possible in vulnerable SPHINCS-family implementations. A practical demonstration ran on the original SPHINCS scheme, a predecessor of SPHINCS+. The result concerns physical integrity of the signing computation. [IACR ePrint 2018/674](https://opencryptology.org/2018/674) · [On Protecting SPHINCS+ Against Fault Attacks](https://opencryptology.org/2023/042)

**Cryptanalysis of earlier SPHINCS+ parameters.** Perlner, Kelsey, and Cooper identified weaker-than-claimed security in older category 5 constructions that used SHA-256 in certain functions. As part of standardization, larger SHA-512-based instantiations were adopted for selected functions at the higher security categories. [NIST publication on SPHINCS+ and SHA-256](https://www.nist.gov/publications/breaking-category-five-sphincs-sha-256) · [FIPS 205, §11.2.2 and Appendix A](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=61)

## Standard errata and CipherMentis crate status

NIST’s FIPS 205 publication page lists the August 2024 final standard. FIPS 205 references SP 800-230 as forthcoming. NIST lists SP 800-230 as an initial public draft proposing six additional parameter sets for limited-use signing with a `2²⁴` signature budget per key. The table above describes the general-purpose parameter sets approved in FIPS 205. [FIPS 205, reference 24](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=59) · [FIPS 205 publication status](https://csrc.nist.gov/pubs/fips/205/final) · [SP 800-230 initial public draft](https://csrc.nist.gov/pubs/sp/800/230/ipd)

`cm-slhdsa` is a dependency-free `no_std` Rust crate. The twelve modules from `slh_dsa_sha2_128s` to `slh_dsa_shake_256f` expose parameter-specific public-key, private-key, and signature types with one shared API. They share the SLH-DSA, SHA-2, and SHAKE code. The crate implements pure SLH-DSA with hedged and deterministic signing and contexts of up to 255 bytes. It does not implement HashSLH-DSA or the SP 800-230 parameter sets. The caller supplies the cryptographic random-bit generator.

For the SHA2-128 sets, the crate checks that the full SHA-256 input is shorter than 2⁶¹ bytes. Signing counts the message and context plus 82 bytes for the HMAC inner pad, `opt_rand`, and the pure-mode prefix. Verification counts the message and context plus 50 bytes for `R`, `PK.seed`, `PK.root`, and the prefix. [FIPS 205, §11.2.1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=55) · [FIPS 180-4, §1](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

Private-key import checks the serialized length and recomputes `PK.root` from `SK.seed` and `PK.seed`, as FIPS 205 §3.1 describes for regeneration. `verifying_key()` returns the `PK.seed ‖ PK.root` held in the private key. Public keys and signatures need only the correct length. [FIPS 205, §3.1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=19)

Root regeneration cannot detect changes to `SK.prf`. Authenticate the complete private record before [recovery](../../../docs/integration.md#account-recovery). During WOTS+ signing, the implementation computes each chain in guarded scratch space and copies the completed element to the signature. The guard wipes the scratch bytes on return and unwind.

The crate’s Rust tests cover 912 NIST ACVP cases across the twelve parameter sets. They cover key generation from both of NIST’s current test revisions, `FIPS205` and `FIPS205-tr1`, and signing and verification through both the public API and the internal interface, and skip the 456 HashSLH-DSA cases. The crate reproduces the three known-answer signatures above byte for byte and tests its SHA-2, HMAC, and SHAKE functions against NIST vectors. The examples above record an independent OpenSSL 3.5.9 cross-check.

## References

- NIST (2024). *Stateless Hash-Based Digital Signature Standard*. [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)
- Moody and Dang (2026). *Additional SLH-DSA Parameter Sets for Limited Signature Use Cases*. [NIST SP 800-230 initial public draft](https://csrc.nist.gov/pubs/sp/800/230/ipd)
- NIST (2018). *Platform Firmware Resiliency Guidelines*. [SP 800-193](https://csrc.nist.gov/pubs/sp/800/193/final)
- NIST ACVP-Server. SLH-DSA FIPS 205 signature-generation sample vectors. [Revision c719d09](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json)
- OpenSSL Project. SLH-DSA signature options and test interface. [OpenSSL 3.5 documentation](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-SLH-DSA/)
- IETF (2025). Use of SLH-DSA in CMS. [RFC 9814](https://www.rfc-editor.org/rfc/rfc9814.html)
- IETF (2025). SLH-DSA identifiers and encodings in X.509. [RFC 9909](https://www.rfc-editor.org/rfc/rfc9909.html)
- Genêt, Kannwischer, Pelletier, and McLauchlan (2018). *Practical Fault Injection Attacks on SPHINCS*. [IACR ePrint 2018/674](https://opencryptology.org/2018/674)
- Genêt (2023). *On Protecting SPHINCS+ Against Fault Attacks*. [IACR ePrint 2023/042](https://opencryptology.org/2023/042)
- Perlner, Kelsey, and Cooper (2022). *Breaking Category Five SPHINCS+ with SHA-256*. [NIST publication page](https://www.nist.gov/publications/breaking-category-five-sphincs-sha-256)
