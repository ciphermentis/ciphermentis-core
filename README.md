# ciphermentis-core

**Experimental.** Independent cryptographic review and target-specific timing
validation are pending. [Do not rely on this code in production.](#production-readiness)
See the [security policy](SECURITY.md) to request a private reporting channel.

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
the verifier ties each challenge to the current account, service and login
attempt, sets a short expiry and atomically consumes a successful challenge
once. Login does not authenticate later encapsulations or messages.

Signing and verification each take a `context` of up to 255 bytes, which is
hashed together with the message. The verifier supplies the context separately.
Using distinct contexts for authentication and payloads binds a signature to
its intended use. Each verification path must supply its own expected context.

### Account management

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
  belongs to the signing key (ML-DSA recomputes it; an SLH-DSA signing key
  holds it, checked on import), so a claimed verifying key can be checked
  against its signing key. `DecapsulationKey::encapsulation_key` returns the
  encapsulation key embedded in the decapsulation key. Use the separate
  [recovery check](#account-recovery) to test whether the pair works together.
- **Signing mode.** `sign` is hedged: it draws 32 fresh random bytes for each
  signature, the FIPS 204 default. `sign_deterministic` uses 32 zero bytes
  instead, for a signer with no fresh randomness at signing time; FIPS 204 says
  not to use it where side-channel attacks, fault attacks in particular, are a
  concern and cannot be otherwise mitigated (§3.4). Both give up with an error
  after 1,000 rejected attempts. This exceeds the minimum of 814 in
  [FIPS 204 Appendix C, Table 3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=62).
  SLH-DSA's `sign` draws n fresh random bytes (16, 24 or 32), and its
  `sign_deterministic` uses the public seed
  instead (FIPS 205 §9.2); FIPS 205 says each key pair should be used for only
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

### Account recovery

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

### Payload management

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

### Scope

The four libraries provide cryptographic primitives. The example protocol
is illustrative and has not been independently reviewed.

- The example uses one fresh 32-byte ML-KEM secret directly as one AES-256
  key ([FIPS 203 §3.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=25)).
  ML-KEM-768 remains category 3. For shorter keys, additional keys or context
  binding, follow the relevant protocol and
  [SP 800-227 §4.3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf#page=27).
  These crates provide no key-derivation function.
- AES-GCM with 96-bit nonces and 128-bit tags only; SP 800-38D's other IV
  lengths, its shorter tags and the other AES modes are not implemented.
- Raw FIPS encodings only; no PEM, DER or X.509.
- Pure ML-DSA and pure SLH-DSA only; HashML-DSA and HashSLH-DSA, the pre-hash
  variants, are not implemented, nor are the SP 800-230 SLH-DSA parameter sets
  for limited signature counts.

## Building

Build all four libraries with Rust 1.85 or newer (edition 2024).

```sh
cargo build --workspace --release --locked --offline
```

The crates are not published on crates.io yet. Depend on them by path or git.

### Local example

The [example application](examples/local) combines the four libraries on
macOS and Linux using the system random device and disposable keys. It
uses a separate Cargo workspace so the libraries have no dependencies.
Run these commands from the repository root.

```sh
cargo run --manifest-path examples/local/Cargo.toml --release --frozen
cargo test --manifest-path examples/local/Cargo.toml --release --frozen
sh scripts/check-dependencies.sh
sh scripts/check-parameters.sh
```

The first script checks all target configurations, including optional,
test and build dependencies. The second compares implementations across
parameter sets, allowing for different documentation, names and sizes.

## Verification

The [CI workflow](.github/workflows/ci.yml) runs on pull requests, pushes
to `main`, version tags beginning with `v` and manual dispatches. It has
read-only repository access and no publishing step.

The [nightly workflow](.github/workflows/nightly.yml) requests a run at
02:17 Manila time (18:17 UTC) on the default branch. It runs the library
suite once and repeats the [application scenarios](examples/local/README.md#workflow-tests)
ten times with fresh keys. Both workflows report failures without editing
or publishing the source. To reproduce the nightly run on Linux or macOS,
use `sh scripts/test-scenarios.sh 10`. Omit the number for one round.

### Nightly checks on macOS

The [local scheduler](scripts/nightly-macos.sh) runs the same checks at
02:17 in the Mac's local time zone while the user is logged in. It uses
the current checkout, including uncommitted code. Use a trusted checkout
and uninstall the job before moving the directory or switching to untrusted
code. Installation is per user. Run the following from the repository root.

| Action | Command |
| --- | --- |
| Install the schedule | `sh scripts/nightly-macos.sh install` |
| View state and latest output | `sh scripts/nightly-macos.sh status` |
| Stop and remove the schedule | `sh scripts/nightly-macos.sh uninstall` |

The job uses the installed stable Rust toolchain and writes build files
under `target/nightly`. Check `~/Library/Logs/com.ciphermentis.core.tests/`
for `latest.log`, the most recent failed run in `last-failure.log` if any,
and launch errors. Uninstalling preserves those logs. A failure stops the
test run for inspection. Reproduce it with the named test before making
a correction and rerun the full suite after the change.

### Continuous integration coverage

| Check | Coverage |
| --- | --- |
| Release tests | Stable Rust on Linux and macOS (x86-64 and ARM64), and Windows (x86-64 and i686 MSVC) |
| Local application | Kernel randomness, login, recovery, manifest signatures, ordered records and simultaneous requests on macOS and Linux |
| Compatibility | Rust 1.85.0 release tests and stable Rust debug tests on Linux x86-64 |
| WebAssembly runtime | Library unit tests on 32-bit `wasm32-wasip1` using Node.js |
| Cross-builds only | `wasm32v1-none`, `x86_64-pc-windows-gnu`, `thumbv7em-none-eabi` |
| Source checks | Formatting, Clippy, private and public rustdoc, fixture hashes and shared source consistency |
| Distribution | Build and test unpacked archives, check size and bundled notices, and log SHA-256 checksums |

Run the main checks locally with stable Rust, Clippy and rustfmt installed.

```sh
cargo fmt --all -- --check
rustfmt --edition 2024 --check crates/*/tests/common/vectors.rs crates/*/src/checked.rs crates/*/src/seed.rs
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --locked --offline
cargo test --workspace --locked --offline
cargo test --workspace --release --locked --offline
```

To repeat the WASI check on macOS or Linux, use the `wasm32-wasip1` Rust
target and Node.js 22 or newer. The [test runner](scripts/run-wasi-test.cjs)
uses built-in modules only. Cargo starts it in each crate's directory.

```sh
CARGO_TARGET_WASM32_WASIP1_RUNNER="node ../../scripts/run-wasi-test.cjs" \
    cargo test --workspace --lib --target wasm32-wasip1 --release --frozen
```

Replace `--lib` with `--tests` to include the integration and vector tests.
WASI aborts on panic. The success and error paths run on both targets.
Tests that intentionally panic run only on builds with panic unwinding.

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
  not match. The AES-GCM tests also check counter carries against Apple
  CryptoKit reference tags at 4,064, 4,065, 1,048,544 and 1,048,545 bytes.

The test data, sources and SHA-256 hashes are listed in each crate’s
`tests/data/README.md`. Run the full suite from the repository with
`cargo test --workspace --release --locked --offline`. Package archives
include the public API tests, unit tests and smaller fixtures. The large
AES-GCM and signature vector suites run only from the repository.

The following historical comparisons were run separately from Cargo.
In addition to the committed fixtures, 3,000 random cases (keys from seeds, both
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

The crates guard the temporary random bytes used for key generation,
encapsulation and randomized signing. They wipe these buffers on success,
error and panic unwinding. Unit tests check the borrowed buffers after
each exit path. A process abort skips destructors. ML-DSA packs coefficients
directly and drops the decoded signing key before the signing loop.

After length checks on key inputs, the operations below overwrite a fixed
stack region on return or unwind. Clearing their former work
buffers this way is best effort. It relies on the compiler placing the zeroing
over the operation's stack frames, which Rust does not guarantee; it was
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

On arm64, a new thread needed a 336 KiB stack (352 KiB in a debug build) for
ML-DSA signing, and 80 KiB (up to 96 KiB) for ML-KEM. SLH-DSA's operations
needed 48 KiB, except signing, which also holds the signature: 96 KiB
(288 KiB) for SLH-DSA-SHA2-256f, whose signatures are 49,856 bytes. AES-GCM's
operations needed 48 KiB.

## Status

Version 0.1.0, unreleased. All four crates are experimental.

### Production readiness

Do not use these crates to protect production data. The test suite checks
functional behavior. The following reviews are still pending.

| Decision | Evidence still needed |
| --- | --- |
| Independent review | An independent cryptographer's assessment of the release commit, scope, findings and verification of fixes. The earlier self-review does not qualify. |
| Target-specific assurance | Independent sign-off covering side-channel behavior and secret handling for each intended CPU, compiler and release configuration. The earlier limited timing checks are insufficient. |
| Deployment | Runtime results on the actual targets, stack budgets and a review of the application's random generator, key storage, nonce allocation, replay protection and recovery process. |
| Regulated use | If FIPS validation is required, confirm a [NIST validation certificate](https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules) covering the module and configuration. This project claims no certificate. |

### Research

Background on each algorithm, its known attacks and the standard's errata is
in the research reports
[`ml-dsa-research.md`](crates/cm-mldsa/docs/ml-dsa-research.md),
[`ml-kem-research.md`](crates/cm-mlkem/docs/ml-kem-research.md),
[`slh-dsa-research.md`](crates/cm-slhdsa/docs/slh-dsa-research.md) and
[`aes-gcm-research.md`](crates/cm-aesgcm/docs/aes-gcm-research.md).

The linked Markdown files are the maintained editions. PDF and DOCX
exports are dated snapshots. The SLH-DSA exports are abridged and include
test counts for that snapshot. Use the repository tests for current counts.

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
