# ciphermentis-core

The post-quantum cryptography under CipherMentis: ML-DSA and SLH-DSA digital
signatures (FIPS 204 and FIPS 205) and the ML-KEM key-encapsulation mechanism
(FIPS 203), with AES-GCM authenticated encryption (FIPS 197 and SP 800-38D)
to encrypt payloads under an ML-KEM shared secret, in Rust, with no
dependencies. CipherMentis builds its post-quantum authentication, account
management and payload management on ML-DSA and ML-KEM. SLH-DSA, whose
security rests only on its hash functions, is available as a second
signature scheme, with larger signatures and slower signing.

## Crates

| Crate | Standard | What it gives you | Parameter sets |
|-------|----------|-------------------|----------------|
| [`cm-mldsa`](crates/cm-mldsa) | FIPS 204 (ML-DSA) | Digital signatures: evidence that the signed bytes are intact and that the signer held the matching signing key | ML-DSA-44, ML-DSA-65, ML-DSA-87 (target categories 2, 3, 5) |
| [`cm-mlkem`](crates/cm-mlkem) | FIPS 203 (ML-KEM) | Key encapsulation: in an honest exchange, sender and recipient derive the same 32-byte secret with overwhelming probability | ML-KEM-512, ML-KEM-768, ML-KEM-1024 (categories 1, 3, 5) |
| [`cm-slhdsa`](crates/cm-slhdsa) | FIPS 205 (SLH-DSA) | Digital signatures, as from `cm-mldsa`, built from hash functions alone: smaller keys, larger signatures and slower signing | SLH-DSA-SHA2 and SLH-DSA-SHAKE, each 128s, 128f, 192s, 192f, 256s and 256f (categories 1, 3, 5) |
| [`cm-aesgcm`](crates/cm-aesgcm) | FIPS 197 (AES), SP 800-38D (GCM) | Authenticated encryption: encrypts a payload and authenticates its ciphertext and associated data with a 128-bit tag | AES-128-GCM, AES-192-GCM, AES-256-GCM (128-, 192- and 256-bit keys) |

All four crates are `no_std` and have no dependencies. `cm-mldsa` contains its
own SHAKE128 and SHAKE256, `cm-mlkem` its own SHA3-256, SHA3-512, SHAKE128 and
SHAKE256 (FIPS 202), `cm-slhdsa` its own SHA-256 and SHA-512 (FIPS 180-4)
and SHAKE256, and `cm-aesgcm` its own AES. Each parameter set is its own
module (`ml_dsa_65`, `ml_kem_768`, `slh_dsa_shake_192s`, `aes_256_gcm`, …)
with parameter-specific key, signature, ciphertext, nonce and tag types.
The caller supplies the cryptographic random-bit generator, by implementing the
crate's `CryptoRng` trait (one method, `try_fill_bytes`) for the platform's
generator. For ML-DSA-44, FIPS 204 §3.6.1 assigns category 2 when the
approved generator used to create the key has at least 192 bits of security
strength. With at least 128 but fewer than 192 bits, the claim is category 1.

Sizes in bytes for the middle sets, with private keys in their expanded
encoding:

| | Public key | Private key | Signature / ciphertext |
|-|-----------:|------------:|-----------------------:|
| ML-DSA-65 | 1,952 | 4,032 | 3,309 |
| ML-KEM-768 | 1,184 | 2,400 | 1,088 (plus a 32-byte shared secret) |
| SLH-DSA-SHA2-192s, SLH-DSA-SHAKE-192s | 48 | 96 | 16,224 |
| SLH-DSA-SHA2-192f, SLH-DSA-SHAKE-192f | 48 | 96 | 35,664 |

SLH-DSA is also slow to sign. In a release build on arm64, across the
parameter sets, signing took 0.5–0.9 s with the `s` sets and 22–95 ms with
the `f` sets, key generation 60–100 ms and 1–5 ms, and verification under
3 ms.

An AES-GCM key is 16, 24 or 32 bytes. Each message also needs a 12-byte
nonce and gets a 16-byte tag; its ciphertext is as long as its plaintext.
`cm-aesgcm` computes AES without lookup tables or the processor's AES
instructions, to avoid leaking the key through cache timing, and is slow for
it: in a release build on arm64 it encrypted and decrypted at 29–39 MB/s.

## What the crates are for

### Authentication

Authentication is proof of possession of an ML-DSA signing key. The prover
signs a fresh challenge; the verifier checks the signature against the
prover's verifying key, which it must already trust as the prover's, for
example one registered with the account. The signing key never leaves the
prover, and ML-DSA is designed so that neither the verifying key nor earlier
signatures let anyone produce a new valid signature. For replay protection,
the verifier ties each challenge to the current authentication attempt and
accepts a successful response only once.

Signing and verification each take a `context` of up to 255 bytes, which is
hashed together with the message. The verifier supplies the context separately.
Using distinct contexts for authentication and payloads binds a signature to
its intended use. Each verification path must supply its own expected context.

### Account management

An account is a pair of key pairs: ML-DSA to prove who it is and sign what it
sends, ML-KEM to receive payloads. The crates handle the key material:

- **Generation.** `generate` draws each key pair from the caller's random-bit
  generator; if the generator fails, it returns an error instead of a key.
- **Encoding.** Keys, signatures and ciphertexts are fixed-length byte arrays
  in the FIPS 203, 204 and 205 encodings (`as_bytes`, `from_bytes`). ML-DSA
  and ML-KEM private keys use the expanded encoding, not the seed; an SLH-DSA
  private key is its two secret seeds and its public key.
- **Import checks.** `SigningKey::from_bytes` checks the serialized length,
  that s₁ and s₂ lie in [−η, η], and that t₀ and tr match the values
  recomputed from ρ, s₁ and s₂. `DecapsulationKey::from_bytes` checks the
  serialized length, the stored hash of the embedded encapsulation key, and
  that key's coefficient encoding. `EncapsulationKey::from_bytes` checks the
  length and the coefficient encoding. SLH-DSA's `SigningKey::from_bytes`
  checks the length and recomputes PK.root from SK.seed and PK.seed using
  the regeneration check in FIPS 205 §3.1. This costs as much as key generation.
  Verifying keys, signatures and ciphertexts need only the right length for
  import. The constructors return an error if a required check fails.
- **Public keys.** `SigningKey::verifying_key` returns the verifying key that
  belongs to the signing key (ML-DSA recomputes it; an SLH-DSA signing key
  holds it, checked on import), so a claimed verifying key can be checked
  against its signing key. `DecapsulationKey::encapsulation_key` returns the
  encapsulation key embedded in the decapsulation key; pairwise consistency,
  whether the two halves work together, is a separate check described in
  FIPS 203 §7.1.
- **Signing mode.** `sign` is hedged: it draws 32 fresh random bytes for each
  signature, the FIPS 204 default. `sign_deterministic` uses 32 zero bytes
  instead, for a signer with no fresh randomness at signing time; FIPS 204 says
  not to use it where side-channel attacks, fault attacks in particular, are a
  concern and cannot be otherwise mitigated (§3.4). Both give up with an error
  after 1,000 rejected attempts, which FIPS 204 allows and a correct run
  reaches with probability below 2⁻³⁰⁰. SLH-DSA's `sign` draws n fresh random
  bytes (16, 24 or 32), and its `sign_deterministic` uses the public seed
  instead (FIPS 205 §9.2); FIPS 205 says each key pair should be used for only
  one of the two (§9.1). SLH-DSA uses no rejection loop. Signing can still
  return an input-length error, and hedged signing can return an RNG error.
- **Secrets in memory.** Signing keys, decapsulation keys, shared secrets and
  AES-GCM keys are zeroed when dropped. The cryptographic operations listed
  below also attempt to clear their stack workspace on return or unwind (see
  [Secrets on the stack](#secrets-on-the-stack)).

### Payload management

- **Confidentiality.** The sender uses the recipient's encapsulation key to
  produce a ciphertext and a 32-byte shared secret, and sends the ciphertext.
  The recipient uses its decapsulation key and the ciphertext to derive its
  copy of the secret. The secret keys the payload's authenticated cipher,
  such as AES-256-GCM from `cm-aesgcm`, directly or through a key-derivation
  function. The ciphertext constructor rejects a wrong length. For a
  correctly sized ciphertext, decapsulation returns the derived secret if
  re-encryption matches, or a deterministic fallback secret otherwise
  (FIPS 203 Algorithm 18). The recipient checks the payload's authentication
  tag before releasing the plaintext.
- **Authenticated encryption.** AES-GCM decrypts only if the tag matches the
  ciphertext, the nonce and the associated data, such as a header sent in the
  clear; otherwise it returns an error and leaves the payload as it was. The
  tag shows only that the sender held the key, not which account sent it. Each
  message encrypted under a key needs a nonce not yet used to encrypt with
  that key.
  When using random nonces from `Nonce::generate`, SP 800-38D §8.3 limits
  encryption to 2³² invocations in total across all devices using that key.
- **Key authenticity.** The sender needs the recipient's genuine encapsulation
  key: an active attacker who substitutes their own can read the payload. The
  protocol must bind the key to its owner, for example with a signature from
  the recipient's account.
- **Origin and integrity.** The sender's ML-DSA signature, made under the
  payload context, shows that the payload's bytes are intact and were signed
  with the sending account's signing key, provided the verifier already trusts
  that account's verifying key.

### Scope

The crates are the primitives and nothing around them:

- No key-derivation function: the ML-KEM shared secret is returned as 32
  bytes, which can key AES-256-GCM directly (FIPS 203 §3.3). Keys derived
  from it must come from an approved key-derivation function (SP 800-108 or
  SP 800-56C), which the caller supplies.
- AES-GCM with 96-bit nonces and 128-bit tags only; SP 800-38D's other IV
  lengths, its shorter tags and the other AES modes are not implemented.
- Raw FIPS encodings only; no PEM, DER or X.509.
- Pure ML-DSA and pure SLH-DSA only; HashML-DSA and HashSLH-DSA, the pre-hash
  variants, are not implemented, nor are the SP 800-230 SLH-DSA parameter sets
  for limited signature counts.

## Example

```rust
use cm_aesgcm::aes_256_gcm;
use cm_mldsa::ml_dsa_65;
use cm_mlkem::ml_kem_768;

const AUTH: &[u8] = b"ciphermentis/auth";
const PAYLOAD: &[u8] = b"ciphermentis/payload";

fn example(
    dsa_rng: &mut impl cm_mldsa::CryptoRng,
    kem_rng: &mut impl cm_mlkem::CryptoRng,
    aes_rng: &mut impl cm_aesgcm::CryptoRng,
    challenge: &[u8],
) {
    // Authentication: proof of possession of the signing key
    let (verifying_key, signing_key) = ml_dsa_65::generate(dsa_rng).unwrap();
    let proof = signing_key.sign(dsa_rng, challenge, AUTH).unwrap();
    assert!(verifying_key.verify(challenge, AUTH, &proof).is_ok());
    // The proof does not verify as a payload signature
    assert!(verifying_key.verify(challenge, PAYLOAD, &proof).is_err());

    // Payload: only the ciphertext is sent; both sides end up with the same
    // 32-byte shared secret
    let (encapsulation_key, decapsulation_key) = ml_kem_768::generate(kem_rng).unwrap();
    let (ciphertext, sender_secret) = encapsulation_key.encapsulate(kem_rng).unwrap();
    let recipient_secret = decapsulation_key.decapsulate(&ciphertext);
    assert_eq!(sender_secret, recipient_secret);

    // The shared secret keys AES-256-GCM, which encrypts the payload and
    // authenticates it together with a header sent in the clear
    let sender_key = aes_256_gcm::Key::from_bytes(sender_secret.as_bytes()).unwrap();
    let nonce = aes_256_gcm::Nonce::generate(aes_rng).unwrap();
    let mut payload = *b"payload";
    let tag = sender_key.encrypt(&nonce, b"header", &mut payload).unwrap();

    // The recipient sees the payload only if nonce, header and tag all match
    let recipient_key = aes_256_gcm::Key::from_bytes(recipient_secret.as_bytes()).unwrap();
    recipient_key.decrypt(&nonce, b"header", &mut payload, &tag).unwrap();
    assert_eq!(&payload, b"payload");
}
```

The crates are not published on crates.io yet; depend on them by path or git.

## Verification

`cargo test --workspace` runs:

- NIST's ACVP test vectors, read directly from NIST's files: 501 ML-KEM cases,
  including exact implicit-rejection outputs; 1,020 ML-DSA cases covering key
  generation, and signing and verification through both the public API and
  the internal interface (the 315 HashML-DSA cases are skipped); and 912
  SLH-DSA cases across all twelve parameter sets, covering the same (the 456
  HashSLH-DSA cases are skipped). The ML-KEM encapsulation–decapsulation tests,
  the ML-DSA signing tests and the SLH-DSA key-generation tests use both of
  NIST's current test revisions (`FIPS203` and `FIPS203-tr1`, `FIPS204` and
  `FIPS204-tr1`, `FIPS205` and `FIPS205-tr1`). Also 2,138 AES block-cipher
  cases for the three key sizes.
- NIST's CAVP vectors for SHA-256, SHA-512, HMAC, SHA-3 and SHAKE, and 2,250
  AES-GCM cases across the three key sizes with 96-bit nonces and 128-bit
  tags, 577 of them altered inputs that decryption must reject.
- Six ML-DSA signatures on an empty message, which NIST's files do not cover,
  made with OpenSSL 4.0.3.
- Behavior tests: rejection of wrong lengths, bad keys, modified signatures
  and long contexts, failure of the random-bit generator, the signing
  attempt limit, and AES-GCM leaving the payload unchanged when its tag does
  not match.

The test data, its sources and its SHA-256 hashes are listed in each crate's
`tests/data/README.md`. In addition, 3,000 random cases (keys from seeds, both
signing modes, encapsulation, implicit rejection) were compared byte for byte
with OpenSSL 3.5.9, and 4.0.3 for empty messages: all 16,500 comparisons
matched. After the signing-attempt limit was added, 1,200 further random
cases, which also checked that both reject altered signatures and wrong
contexts, matched OpenSSL 4.0.3 in all 16,200 comparisons. For SLH-DSA, 330
random cases across all twelve parameter sets (keys from seeds, both signing
modes with messages up to 70 KB, rejection of altered signatures and wrong
contexts) matched OpenSSL 4.0.3 in all 5,280 comparisons. For AES-GCM, 900
random cases across the three key sizes (messages up to 400 KB, rejection of
altered ciphertexts, associated data and tags) matched OpenSSL 4.0.3 in all
6,888 comparisons.

### Secrets on the stack

The operations in the table overwrite a fixed-size stack region before
returning or when a panic unwinds through them. Clearing their former work
buffers this way is best effort. It relies on the compiler placing the zeroing
over the operation's stack frames, which Rust does not guarantee; it was
checked on arm64 and x86-64 with rustc 1.98, by filling the stack with a
marker byte, running each operation and reading the stack back. It does not
clear CPU registers, or copies of a value the caller moves in its own frames.

The zeroed region has a fixed size, the same in every build, so each operation
needs that much stack on top of its caller's frames. (Unoptimized builds use
the most stack, and Cargo lets a build turn optimization and debug assertions
on and off separately, so neither can pick the size.)

| Operation | Stack zeroed |
|-----------|-------------:|
| ML-DSA signing | 336 KiB |
| ML-DSA key generation, signing-key import and `verifying_key` | 288 KiB |
| ML-DSA verification | 240 KiB |
| ML-KEM key generation, encapsulation, decapsulation and decapsulation-key import | 80 KiB |
| SLH-DSA key generation, signing-key import, signing and verification | 48 KiB |
| AES-GCM key generation, key import, encryption and decryption | 48 KiB |

On arm64, a new thread needed a 336 KiB stack (352 KiB in a debug build) for
ML-DSA signing, and 80 KiB (up to 96 KiB) for ML-KEM. SLH-DSA's operations
needed 48 KiB, except signing, which also holds the signature: 96 KiB
(288 KiB) for SLH-DSA-SHA2-256f, whose signatures are 49,856 bytes. AES-GCM's
operations needed 48 KiB.

## Status

Version 0.1.0, unreleased. The code has not yet been reviewed by an
independent cryptographer, and the timing behavior of the compiled code has
not been measured. Do not rely on it in production until it has. Deployment
assurance also depends on the target build, the caller's random-bit generator
and the surrounding protocol.

Background on each algorithm, its known attacks and the standard's errata is
in the research reports
[`ml-dsa-research.md`](crates/cm-mldsa/docs/ml-dsa-research.md),
[`ml-kem-research.md`](crates/cm-mlkem/docs/ml-kem-research.md),
[`slh-dsa-research.md`](crates/cm-slhdsa/docs/slh-dsa-research.md) and
[`aes-gcm-research.md`](crates/cm-aesgcm/docs/aes-gcm-research.md).

Building needs Rust 1.85 or newer (edition 2024).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this work by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.

The NIST test vectors in `crates/*/tests/data` are NIST's work and keep NIST's
terms; see [NOTICE](NOTICE).
