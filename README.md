# ciphermentis-core

The post-quantum cryptography under CipherMentis: ML-DSA digital signatures
(FIPS 204) and the ML-KEM key-encapsulation mechanism (FIPS 203), in Rust, with
no dependencies. CipherMentis builds its post-quantum authentication, account
management and payload management on these two crates.

## Crates

| Crate | Standard | What it gives you | Parameter sets |
|-------|----------|-------------------|----------------|
| [`cm-mldsa`](crates/cm-mldsa) | FIPS 204 (ML-DSA) | Digital signatures: evidence that the signed bytes are intact and that the signer held the matching signing key | ML-DSA-44, ML-DSA-65, ML-DSA-87 (security categories 2, 3, 5) |
| [`cm-mlkem`](crates/cm-mlkem) | FIPS 203 (ML-KEM) | Key encapsulation: the sender sends only a ciphertext over a public channel, and sender and recipient each end up with the same 32-byte shared secret | ML-KEM-512, ML-KEM-768, ML-KEM-1024 (categories 1, 3, 5) |

Both crates are `no_std` and have no dependencies. `cm-mldsa` contains its own
SHAKE128 and SHAKE256, and `cm-mlkem` its own SHA3-256, SHA3-512, SHAKE128 and
SHAKE256 (FIPS 202). Each parameter set is its own module (`ml_dsa_65`,
`ml_kem_768`, …) with parameter-specific key, signature and ciphertext types.
The caller supplies the cryptographic random-bit generator, by implementing the
crate's `CryptoRng` trait (one method, `try_fill_bytes`) for the platform's
generator.

Sizes in bytes for the middle sets, with private keys in their expanded
encoding:

| | Public key | Private key | Signature / ciphertext |
|-|-----------:|------------:|-----------------------:|
| ML-DSA-65 | 1,952 | 4,032 | 3,309 |
| ML-KEM-768 | 1,184 | 2,400 | 1,088 (plus a 32-byte shared secret) |

## What the crates are for

### Authentication

Authentication is proof of possession of an ML-DSA signing key. The prover
signs a fresh challenge; the verifier checks the signature against the
prover's verifying key, which it must already trust as the prover's, for
example one registered with the account. The signing key never leaves the
prover, and ML-DSA is designed so that neither the verifying key nor earlier
signatures let anyone produce a new valid signature. A challenge that is never
reused stops a captured signature from being replayed.

Signing and verification each take a `context` of up to 255 bytes, which is
hashed together with the message. The signature does not carry the context:
the verifier supplies it separately, and a signature verifies only under the
context it was made with. Giving authentication and payloads separate contexts
means a signature made as proof of possession never verifies as a payload
signature, and the reverse.

### Account management

An account is a pair of key pairs: ML-DSA to prove who it is and sign what it
sends, ML-KEM to receive payloads. The crates handle the key material:

- **Generation.** `generate` draws each key pair from the caller's random-bit
  generator; if the generator fails, it returns an error instead of a key.
- **Encoding.** Keys, signatures and ciphertexts are fixed-length byte arrays
  in the FIPS 203 and FIPS 204 encodings (`as_bytes`, `from_bytes`). Private
  keys use the expanded encoding, not the seed.
- **Import checks.** `SigningKey::from_bytes` checks the serialized length,
  that s₁ and s₂ lie in [−η, η], and that t₀ and tr match the values
  recomputed from ρ, s₁ and s₂. `DecapsulationKey::from_bytes` checks the
  serialized length, the stored hash of the embedded encapsulation key, and
  that key's coefficient encoding. `EncapsulationKey::from_bytes` checks the
  length and the coefficient encoding. Verifying keys, signatures and
  ciphertexts need only the right length. A key that fails is rejected, not
  repaired.
- **Public keys.** `SigningKey::verifying_key` returns the verifying key
  recomputed from the signing key, so a claimed verifying key can be checked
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
  reaches with probability below 2⁻³⁰⁰.
- **Secrets in memory.** Signing keys, decapsulation keys and shared secrets
  are zeroed when dropped. Each operation that handles secrets also zeroes the
  stack it ran in, when it returns or panics, on a best-effort basis (see
  [Secrets on the stack](#secrets-on-the-stack)).

### Payload management

- **Confidentiality.** The sender uses the recipient's encapsulation key to
  produce a ciphertext and a 32-byte shared secret, and sends the ciphertext.
  The recipient uses its decapsulation key and the ciphertext to derive its
  copy of the secret. The secret keys the payload's authenticated cipher,
  directly or through a key-derivation function. A modified ciphertext gives
  the recipient an unrelated secret instead of an error (FIPS 203's implicit
  rejection), so the cipher rejects the payload.
- **Key authenticity.** The sender needs the recipient's genuine encapsulation
  key: an active attacker who substitutes their own can read the payload. The
  protocol must bind the key to its owner, for example with a signature from
  the recipient's account.
- **Origin and integrity.** The sender's ML-DSA signature, made under the
  payload context, shows that the payload's bytes are intact and were signed
  with the sending account's signing key, provided the verifier already trusts
  that account's verifying key.

### Scope

The crates are the two primitives and nothing around them:

- No key-derivation function or authenticated cipher: the ML-KEM shared
  secret is returned as 32 bytes for the caller to key a cipher with.
- Raw FIPS encodings only; no PEM, DER or X.509.
- Pure ML-DSA only; HashML-DSA, the pre-hash variant, is not implemented.

## Example

```rust
use cm_mldsa::ml_dsa_65;
use cm_mlkem::ml_kem_768;

const AUTH: &[u8] = b"ciphermentis/auth";
const PAYLOAD: &[u8] = b"ciphermentis/payload";

fn example(
    dsa_rng: &mut impl cm_mldsa::CryptoRng,
    kem_rng: &mut impl cm_mlkem::CryptoRng,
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
}
```

The crates are not published on crates.io yet; depend on them by path or git.

## Verification

`cargo test --workspace` runs:

- NIST's ACVP test vectors, read directly from NIST's files: 501 ML-KEM cases,
  including exact implicit-rejection outputs, and 1,020 ML-DSA cases covering
  key generation, and signing and verification through both the public API
  and the internal interface (the 315 HashML-DSA cases are skipped). The
  encapsulation–decapsulation and signing tests use both of NIST's current test
  revisions (`FIPS203` and `FIPS203-tr1`, `FIPS204` and `FIPS204-tr1`).
- NIST's CAVP vectors for SHA-3 and SHAKE.
- Six ML-DSA signatures on an empty message, which NIST's files do not cover,
  made with OpenSSL 4.0.3.
- Behavior tests: rejection of wrong lengths, bad keys, modified signatures
  and long contexts, failure of the random-bit generator, and the signing
  attempt limit.

The test data, its sources and its SHA-256 hashes are listed in each crate's
`tests/data/README.md`. In addition, 3,000 random cases (keys from seeds, both
signing modes, encapsulation, implicit rejection) were compared byte for byte
with OpenSSL 3.5.9, and 4.0.3 for empty messages: all 16,500 comparisons
matched. After the signing-attempt limit was added, 1,200 further random
cases, which also checked that both reject altered signatures and wrong
contexts, matched OpenSSL 4.0.3 in all 16,200 comparisons.

### Secrets on the stack

Each operation that handles secrets zeroes the stack it ran in before
returning, and also if a panic (from the caller's `CryptoRng`, say) unwinds
through it. This is best effort. It relies on the compiler placing the zeroing
over the operation's stack frames, which Rust does not guarantee; it was
checked on arm64 and x86-64 with rustc 1.98, by filling the stack with a
marker byte, running each operation and reading the stack back. It does not
clear CPU registers, or copies of a value the caller moves in its own frames.

The zeroed region has a fixed size, so each operation needs that much stack on
top of its caller's frames:

| Operation | Release build | Debug build |
|-----------|--------------:|------------:|
| ML-DSA signing | 256 KiB | 336 KiB |
| ML-DSA key generation, key import and `verifying_key` | 208 KiB | 288 KiB |
| ML-DSA verification | 160 KiB | 240 KiB |
| ML-KEM key generation, encapsulation, decapsulation and key import | 48 KiB | 80 KiB |

On arm64, a new thread needed a 272 KiB stack (384 KiB in a debug build) for
ML-DSA signing, and 64 KiB (96 KiB) for ML-KEM.

## Status

Version 0.1.0, unreleased. The code has not yet been reviewed by an
independent cryptographer, and the timing behavior of the compiled code has
not been measured. Do not rely on it in production until it has. Deployment
assurance also depends on the target build, the caller's random-bit generator
and the surrounding protocol.

Background on each algorithm, its known attacks and the standard's errata is
in the research reports
[`ml-dsa-research.md`](crates/cm-mldsa/docs/ml-dsa-research.md) and
[`ml-kem-research.md`](crates/cm-mlkem/docs/ml-kem-research.md).

Research reports are also available for
[AES-GCM](crates/cm-aesgcm/docs/aes-gcm-research.md) and
[SLH-DSA](crates/cm-slhdsa/docs/slh-dsa-research.md).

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
