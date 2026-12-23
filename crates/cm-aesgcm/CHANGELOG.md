# Changelog

Notable changes to `cm-aesgcm`. The crate follows semantic versioning; while it
is 0.x, a minor-version bump marks a breaking change.

## 0.1.0 — 2026-12-19

- Exposed stack wipe sizes in KiB for application stack planning.
- A drop guard clears the temporary key bytes during generation, including
  when the generator returns an error or unwinds.
- AES-GCM authenticated encryption (FIPS 197, NIST SP 800-38D) with the three
  AES key sizes in the modules `aes_128_gcm`, `aes_192_gcm` and
  `aes_256_gcm`, which all have the same API: `generate` and
  `Key::from_bytes` make a key, `Key::encrypt` encrypts a buffer in place and
  returns a `Tag`, and `Key::decrypt` checks the tag and decrypts in place.
  `Nonce` and `Tag` convert to and from bytes, and `Nonce::generate` draws a
  random nonce from the caller's `CryptoRng`. No feature flags: all three are
  always built.
- Nonces (IVs) are 96 bits and tags the full 128 bits: the IV length SP
  800-38D recommends (§5.2.1.1) and its longest tag. Other IV lengths and
  shorter tags, which it also allows, are not supported. Messages can be up
  to 2^36 − 32 bytes and associated data up to 2^61 − 1 bytes (§5.2.1.1);
  longer ones return `InvalidLength`.
- Decryption computes the expected tag, compares it with the received one in
  constant time, and decrypts only if they match (Algorithm 5). On a mismatch
  it returns `AuthenticationFailed` and leaves the buffer as it was, so no
  unauthenticated plaintext is released. `Tag`'s `==` is also constant time.
- `Nonce` carries SP 800-38D's rules: use a fresh nonce for each encryption
  under a key, including when only the associated data changes (§8);
  build nonces either from a counter or other unique field (§8.2.1) or
  from a random-bit generator (§8.2.2), and use only one of the two with a
  key; and with random nonces, encrypt at most 2^32 messages per key (§8.3).
- AES implemented in the crate: key expansion and the forward cipher only
  (FIPS 197 Algorithms 1 and 2), since GCM never uses the inverse cipher. No
  dependencies.
- No lookup tables indexed by secrets. AES is usually computed with tables,
  which can leak the key through the CPU cache; here the S-box is a fixed
  circuit of logic gates (Boyar and Peralta's) applied to all 16 bytes of the
  state at once, and MixColumns doubles bytes with masks. GHASH multiplies in
  GF(2^128) with masks rather than branches (SP 800-38D Algorithm 1). Rust
  does not promise that the compiled code keeps these properties.
  Target-specific timing validation is pending.
- The cost is speed: in a release build on arm64, encryption and decryption
  ran at about 39 MB/s with AES-128, 33 MB/s with AES-192 and 29 MB/s with
  AES-256, far slower than code that uses the processor's AES instructions.
- `Tag` is marked `#[must_use]` so discarding the result of a successful
  encryption after `?` triggers the default unused-result warning.
- Secrets are wiped from memory in two ways. Keys (the key bytes, the round
  keys and the hash subkey H) are wiped when dropped, and work buffers that
  hold secrets, such as the S-box's bit planes, the GHASH state, the key
  stream and the expected tag, when no longer needed. Then key generation,
  key import, encryption and decryption overwrite a fixed stack region on
  return or unwind. This may clear compiler copies in overlapping stack
  frames. Coverage depends on the compiled layout. CPU registers are outside
  the wipe. Rust can leave copies in the caller's own stack frames, such as
  the key `generate` returns. Messages are encrypted and decrypted in the
  caller's buffer, which the crate does not wipe.
- All work buffers live on the stack and are small: the operations use under
  2 KiB (5 KiB unoptimized), and unwinding after a panic in the caller's
  `CryptoRng` up to 24 KiB (26 KiB). The stack zeroing covers a fixed 48 KiB
  in every build (Cargo lets a build turn optimization and debug assertions
  on and off separately, so neither tells how much stack a build uses), so
  each operation needs at least that much stack on top of its caller's
  frames. On arm64, each operation ran on a new thread with a 48 KiB stack.
  Checked on arm64 and x86-64 with rustc 1.98, for the three key sizes in
  release and debug builds and in unoptimized builds without debug
  assertions, by filling the stack with a marker byte, running each operation
  and reading the stack back: everything the operation had used was zero,
  apart from the zeroing call's own frames (its return address and saved
  registers and, in an unoptimized build, its loop's calls: under 150 bytes
  in all). The same check, with
  a generator that panics, found under 70 bytes at the top of the zeroed area
  in release builds, and up to 1.7 KiB in debug builds: the unwinding that
  continues to the caller's `catch_unwind` writes its own records there after
  the zeroing.
- Tested against NIST's own test files, read directly by the Rust tests: the
  CAVP AES-GCM vectors with 96-bit IVs and 128-bit tags (2,250 tests across
  the three key sizes, 577 of them changed inputs that decryption must
  reject, each also checked to leave the buffer unchanged), and the ACVP
  AES-ECB vectors for the block cipher (2,138 tests), together with FIPS
  197's examples. Unit tests check the S-box circuit against the S-box's
  definition for all 256 bytes, and the GHASH multiplication against SP
  800-38D Algorithm 1 as written. See `tests/data/README.md`.
- Compared with OpenSSL 4.0.3 on 900 random cases (300 per key size,
  messages up to 400 KB, with changed ciphertexts, associated data and tags):
  every ciphertext, tag and decryption result matched.
