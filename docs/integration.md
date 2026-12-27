# Integration guide

The [four crates](../README.md#crates) are experimental. The examples use
disposable keys. See [production readiness](testing.md#production-readiness)
for the reviews still pending.

- [Parameter sets and sizes](#parameter-sets-and-sizes)
- [Authentication](#authentication) and [account management](#account-management)
- [Account recovery](#account-recovery)
- [Payload management](#payload-management)
- [Long-term data](#long-term-data) and [key commitment](#key-commitment)
- [Scope](#scope) and [stack usage](#secrets-on-the-stack)
- [Research reports](#research)

## Parameter sets and sizes

| Crate | Parameter sets | Target categories |
| --- | --- | --- |
| [`cm-mldsa`](../crates/cm-mldsa) | ML-DSA-44, 65, 87 | 2, 3, 5 |
| [`cm-mlkem`](../crates/cm-mlkem) | ML-KEM-512, 768, 1024 | 1, 3, 5 |
| [`cm-slhdsa`](../crates/cm-slhdsa) | SHA2 and SHAKE, each with 128s, 128f, 192s, 192f, 256s, 256f | 1, 3, 5 |
| [`cm-aesgcm`](../crates/cm-aesgcm) | AES-128-GCM, AES-192-GCM, AES-256-GCM | — |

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

### Key and message sizes

Sizes are in bytes. Private keys use their expanded encoding.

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

ML-DSA signing time varies, because signing repeats until an attempt passes
its checks. In 20,000 signatures per parameter set, a signature took 4–5
attempts on average, as FIPS 204 expects. Depending on the set, 1 in 1,000
took 23–34 attempts or more. In a release build on arm64, a typical signature
took 0.1–0.3 ms, and 1 in 1,000 took over 0.8–1.4 ms.

An AES-GCM key is 16, 24 or 32 bytes. Each message also needs a 12-byte
nonce and gets a 16-byte tag. Its ciphertext is as long as its plaintext.
`cm-aesgcm` computes AES without lookup tables or the processor's AES
instructions. In a release build on arm64 it encrypted and decrypted at
29–39 MB/s, so 1 GB takes about half a minute.

## Authentication

Authentication is proof of possession of an ML-DSA signing key. The prover
signs a fresh challenge. The verifier checks the signature against the
prover's verifying key, which it must already trust as the prover's, for
example one registered with the account. The signing key never leaves the
prover, and ML-DSA is designed so that neither the verifying key nor earlier
signatures let anyone produce a new valid signature. For replay protection,
the verifier ties each challenge to the current account, service and login
attempt, sets a short expiry and atomically consumes a successful challenge
once. Login does not authenticate later encapsulations or messages.

Signing and verification each take a `context` of up to 255 bytes, which is
hashed together with the message. The verifier supplies the context separately.
Using distinct contexts for authentication and payloads binds a signature to
its intended use. Each verification path must supply its own expected context.

## Account management

The example account uses an ML-DSA pair to authenticate and sign messages
and a separate ML-KEM pair to receive payloads. Applications manage account
identity, key registration, rotation, revocation and backups.

- **Generation.** `generate` draws each key pair from the caller's random-bit
  generator. If the generator fails, key generation returns an error.
- **Encoding.** Keys, signatures and ciphertexts use fixed-length byte arrays
  (`as_bytes`, `from_bytes`). ML-DSA signing keys and ML-KEM decapsulation
  keys use expanded encodings. An SLH-DSA private key contains its two
  secret seeds and its public key.
- **Compact storage.** Each ML-DSA and ML-KEM module also has a distinct
  `Seed` type. Use `Seed::generate(rng)` and `seed.expand()` when you want
  to retain the seed. Protect `seed.as_bytes()` as private key material.
  ML-DSA uses 32 bytes (ξ), ML-KEM uses 64 bytes (`d || z`). The ordinary
  `generate` function discards the seed. Never reuse seeds across algorithms,
  parameter sets or accounts. See the [NIST key format FAQ](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/faqs).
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
  belongs to the signing key. ML-DSA recomputes it. SLH-DSA stores it in
  the signing key and checks it on import.
  `DecapsulationKey::encapsulation_key` returns the embedded encapsulation
  key. Use the separate
  [recovery check](#account-recovery) to test whether the pair works together.
- **ML-DSA signing.** The default hedged mode, `sign`, draws 32 fresh random
  bytes per signature (FIPS 204). `sign_deterministic` uses 32 zero bytes
  instead, for a signer with no fresh randomness at signing time. FIPS 204 says
  not to use it where side-channel attacks, fault attacks in particular, are a
  concern and cannot be otherwise mitigated (§3.4). Both give up with an error
  after 1,000 rejected attempts. This exceeds the minimum of 814 in
  [FIPS 204 Appendix C, Table 3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=62).
- **SLH-DSA signing.** `sign` draws 16, 24 or 32 fresh random bytes and
  `sign_deterministic` uses the public seed
  instead (FIPS 205 §9.2). FIPS 205 says each key pair should be used for only
  one of the two (§9.1). SLH-DSA uses no rejection loop. Signing can still
  return an input-length error, and hedged signing can return an RNG error.
- **Checked signing.** For public messages, `sign_checked(rng, message, context, &expected)`
  and `sign_deterministic_checked(message, context, &expected)` verify against
  a separately trusted public key before returning a signature. A mismatch
  returns `InvalidSignature`. Budget for one extra verification. This check
  cannot guarantee fault resistance. The signing mode rules still apply.
- **Secrets in memory.** Seeds, signing keys, decapsulation keys, shared secrets and
  AES-GCM keys are zeroed when dropped. The cryptographic operations listed
  below also attempt to clear their stack workspace on return or unwind (see
  [Secrets on the stack](#secrets-on-the-stack)). Seeds do not implement
  `Clone` or `Copy`. Prefer borrowing keys and clear any caller-owned copies.

## Account recovery

**Authenticate the entire private record before parsing it.** A structurally
valid private key can belong to another account or contain altered bytes.
The public key cannot check ML-DSA’s signing seed `K`, SLH-DSA’s `SK.prf`
or ML-KEM’s rejection seed `z`. The ordinary ML-KEM import checks the
embedded public key and hash. A mismatched private half can still pass.

1. Encrypt and authenticate the complete backup under an independently
   protected wrapping key. Use a fresh nonce for every save. Bind the format,
   account ID, algorithms, parameter sets and key version as associated data.
2. On restore, obtain the expected metadata and registered public keys
   independently of the backup. Enforce the current version from trusted,
   rollback-resistant state. A valid old backup can still authenticate.
3. Verify the tag before importing any private key. For a seed backup use
   `Seed::from_bytes(bytes)?.expand_checked(&expected)` with the registered
   public key of the same parameter set. The seed import checks length only.
   The public key cannot validate ML-KEM's `z`, even after regeneration.
   For expanded backups, compare each restored
   `SigningKey::verifying_key()` to its registered key. Call
   `DecapsulationKey::from_bytes_checked(bytes, &expected, rng)` for ML-KEM.
   It rejects noncanonical private coefficients, checks the embedded key
   against the trusted key and compares the secrets from a fresh local
   exchange. The pairwise check follows
   [FIPS 203 §7.1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=45).
   This probabilistic check cannot validate every private byte.
4. Enable the account only after all checks succeed. Protect and clear
   temporary plaintext copies, including on errors.

## Payload management

Anyone with the recipient’s encapsulation key can create a new exchange.
First authenticate that key and bind it to the intended recipient. A valid
AES-GCM tag authenticates the ciphertext and associated data under a key
and nonce. A recorded message can verify again. Sender identity and
[freshness](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf#page=38)
need separate checks.

The following example of an ordered channel uses ML-DSA-65, ML-KEM-768
and AES-256-GCM. Version 1 fixes this suite. Each record arrives as one
bounded message. Integers are unsigned and big-endian.

| Field in wire order | Bytes | Meaning |
| --- | ---: | --- |
| Header | 25 | Version (1), sender signing-key ID (8), recipient encapsulation-key ID (8), sequence number (8) |
| KEM ciphertext | 1,088 | Fresh encapsulation for this message |
| Nonce | 12 | AES-GCM IV |
| Encrypted payload | Variable | All remaining bytes before the fixed tag and signature |
| Tag | 16 | AES-GCM authentication tag with the exact header as associated data |
| Signature | 3,309 | ML-DSA over every preceding byte in wire order under `ciphermentis/payload/v1` |

The receiver uses the expected sender’s registered verifying key and the
payload context. It verifies the signature, checks the header against the
expected channel, and rejects old or duplicate sequence numbers. It
reconstructs the KEM ciphertext, nonce and tag from bytes and decapsulates
locally. A correctly sized KEM ciphertext that fails the re-encryption
check yields a fallback secret through implicit rejection. Only a successful
GCM tag check permits delivery. Failed checks leave replay state unchanged.

Start the sequence at 1. Persist a high-water mark per ordered pair of key
IDs, initially 0. Atomically check and advance it before releasing plaintext.
This policy discards out-of-order messages. Coordinate writers, survive
restarts, and rotate to fresh key IDs before exhaustion. Never reset the
counter for a reused key pair. Applications must provide durable storage
and concurrency control.

Never reuse a nonce for encryption under one AES-GCM key, even after a
restart. The crate does not track nonce use. With random nonces from
`Nonce::generate`, [SP 800-38D §8.3](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf)
limits total invocations across all devices sharing a key to 2³².

## Long-term data

Some data must stay secret for decades. An attacker can copy it today and
wait until an algorithm is broken. Nobody can encrypt that copy again, so
choose for the whole lifetime at the start.

- **Strongest parameter sets.** Use ML-KEM-1024, AES-256-GCM, ML-DSA-87 and
  SLH-DSA-SHA2-256s.
- **Two signatures.** Sign with both ML-DSA and SLH-DSA. ML-DSA relies on
  lattices and SLH-DSA on hash functions, so a break of one leaves the other.
  The two signatures take 34,419 bytes, and making them took about 0.7 s in a
  release build on arm64.
- **Label.** Start each record with a version and the names of its algorithms.
  Use the label as associated data and sign it with the rest. It shows later
  which records need new protection.
- **Data that only its owner reads.** Encrypt a backup with a random AES-256
  key and leave out ML-KEM. The backup then does not depend on ML-KEM.
  Store the key somewhere else.
- **Renewal.** When an algorithm weakens, encrypt and sign the records again
  while the old signatures can still be trusted.

To open a record

1. Compare the label with the one you expect.
2. Verify both signatures with the registered keys. Continue only if both are
   valid.
3. Decapsulate and decrypt.
4. Check the 32 zero bytes described below.

If any step fails, refuse the record.

### Key commitment

An AES-GCM tag does not show that a message belongs to one key only. Someone
who knows two keys can make a single ciphertext and tag that both accept,
each with a different plaintext. This matters if several people receive the
same ciphertext, if a program tries more than one key, for example after
a key change, or if a record must have the same content for everyone who
opens it later.

Put 32 zero bytes in front of the message before encryption, and refuse the
message after decryption if they are missing. Finding two keys that both give
these zeros takes about 2¹²⁸ attempts
([Albertini and others, section 5.3](https://www.usenix.org/conference/usenixsecurity22/presentation/albertini)).

```rust
// Before encryption
let mut data = vec![0; 32];
data.extend_from_slice(message);
let tag = key.encrypt(&nonce, label, &mut data)?;

// After decryption
key.decrypt(&nonce, label, &mut data, &tag)?;
let Some(message) = data.strip_prefix(&[0; 32]) else {
    return Err("The message does not belong to this key".into());
};
```

## Scope

The four libraries provide cryptographic primitives. The example protocol
is illustrative and has not been independently reviewed.

- The example uses one fresh 32-byte ML-KEM secret directly as one AES-256
  key ([FIPS 203 §3.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=25)).
  ML-KEM-768 remains category 3. For shorter keys, additional keys or context
  binding, follow the relevant protocol and
  [SP 800-227 §4.3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf#page=27).
  These crates provide no key-derivation function.
- AES-GCM supports 96-bit nonces and 128-bit tags only.
- The crates use raw FIPS encodings. They omit PEM, DER and X.509.
- Each call takes its whole input at once. There is no streaming interface, so
  a file must fit in memory to be signed or encrypted. Encrypting it in
  separate parts needs a protocol that detects missing, repeated and
  reordered parts.
- The signature crates implement pure ML-DSA and pure SLH-DSA. They omit
  the pre-hash variants (HashML-DSA and HashSLH-DSA) and the SP 800-230
  SLH-DSA parameter sets for limited signature counts.
- A [weekly check](testing.md#weekly-leak-check) looks for jumps and memory
  addresses that depend on secrets in builds for x86-64, ARM64, RISC-V
  (RV32IM) and Cortex-M0. Check your own build for any other processor. On
  RISC-V and Cortex-M0, versions 0.1.0 and 0.1.1 of `cm-mldsa` and `cm-mlkem`
  contain such jumps.
- The crates do not defend against processors that prefetch data based on its
  value. On Apple's M1, [GoFetch](https://gofetch.fail/) let a program extract
  keys from constant-time code on the same machine, including implementations
  of Kyber and Dilithium, the designs behind ML-KEM and ML-DSA. M2 and M3
  behave similarly. These crates have not been tested against it.

## Secrets on the stack

The crates guard the temporary random bytes used for key generation,
encapsulation and randomized signing. They wipe these buffers on success,
error and panic unwinding. Unit tests check the borrowed buffers after
each exit path. A process abort skips destructors. ML-DSA packs coefficients
directly and drops the decoded signing key before the signing loop.

After length checks on key inputs, the operations below overwrite a fixed
stack region on return or unwind. Clearing their former work
buffers this way is best effort. It relies on the compiler placing the zeroing
over the operation's stack frames, which Rust does not guarantee. This was
checked on arm64 and x86-64 with rustc 1.98, by filling the stack with a
marker byte, running each operation and reading the stack back. It does not
clear CPU registers, or copies of a value the caller moves in its own frames.

Checked signing performs signing and verification in sequence and keeps a
signature live across verification. Checked ML-KEM recovery of an expanded
key performs import, encapsulation and decapsulation
in sequence. The historical measurements predate that wrapper, the WOTS+
scratch-buffer change, the random-byte guards and the ML-DSA packing changes.
Measure the complete call path for your target and build settings.

The zeroed region has a fixed size, the same in every build, so each operation
needs that much stack on top of its caller's frames. (Unoptimized builds use
the most stack, and Cargo lets a build turn optimization and debug assertions
on and off separately, so neither can pick the size.)

| Operation | Stack zeroed |
|-----------|-------------:|
| ML-DSA signing | 336 KiB |
| ML-DSA key generation, seed operations, signing-key import and `verifying_key` | 288 KiB |
| ML-DSA verification | 240 KiB |
| ML-KEM key generation, seed operations, encapsulation, decapsulation and decapsulation-key import | 80 KiB |
| SLH-DSA key generation, signing-key import, signing and verification | 48 KiB |
| AES-GCM key generation, key import, encryption and decryption | 48 KiB |

ML-DSA exports `KEY_STACK_WIPE_KIB`, `SIGN_STACK_WIPE_KIB` and
`VERIFY_STACK_WIPE_KIB`. The other libraries export `STACK_WIPE_KIB`.
These values describe the wipe region only. Before deploying on a
constrained device, measure the full call chain on that device and allow
space for interrupts and other callers. A successful `no_std` cross-build
does not establish that the application fits in the available stack.

On arm64, a new thread that did not pass its result on needed a 336 KiB stack
(352 KiB in a debug build) for ML-DSA signing, and 80 KiB (up to 96 KiB) for
ML-KEM. SLH-DSA's operations needed 48 KiB except for signing, which also
holds the signature. Signing with SLH-DSA-SHA2-256f needed 96 KiB (288 KiB in
debug builds) for a 49,856-byte signature. AES-GCM operations needed 48 KiB.

Passing a signature or new keys on needs more, because each function on the
way can hold another copy. So does checked signing, which keeps the signature
while verifying it. On arm64 with rustc 1.98, a new thread that returned its
signature or keys needed this much:

| Operation | Release build | Debug build |
|-----------|--------------:|------------:|
| ML-DSA signing | 352 KiB | 384 KiB |
| ML-DSA checked signing | 352 KiB | 400 KiB |
| ML-KEM-1024 key generation | 96 KiB | 128 KiB |
| SLH-DSA-SHA2-256f signing | 192 KiB | 624 KiB |
| SLH-DSA-SHA2-256f checked signing | 288 KiB | 880 KiB |

Rust gives its threads 2 MiB by default, enough for all of these. On macOS, a
thread created outside Rust has 512 KiB unless its creator asks for more.

## Research

Background on each algorithm, its known attacks and the standard's errata is
in the research reports
[`ml-dsa-research.md`](../crates/cm-mldsa/docs/ml-dsa-research.md),
[`ml-kem-research.md`](../crates/cm-mlkem/docs/ml-kem-research.md),
[`slh-dsa-research.md`](../crates/cm-slhdsa/docs/slh-dsa-research.md) and
[`aes-gcm-research.md`](../crates/cm-aesgcm/docs/aes-gcm-research.md).

The linked Markdown files are the maintained editions. PDF and DOCX
exports are dated snapshots. The SLH-DSA exports are abridged and include
test counts for that snapshot. Use the repository tests for current counts.
