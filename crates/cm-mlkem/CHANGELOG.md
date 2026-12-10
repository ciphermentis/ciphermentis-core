# Changelog

Notable changes to `cm-mlkem`. The crate follows semantic versioning; while it
is 0.x, a minor-version bump marks a breaking change.

## 0.1.0 — unreleased

- ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203) in the modules
  `ml_kem_512`, `ml_kem_768` and `ml_kem_1024`, which all have the same API.
  No feature flags: all three are always built.
- SHA3-256, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202) implemented in the
  crate: no dependencies.
- FIPS 203 §§7.2–7.3 input checks in the `from_bytes` constructors, plus an
  encoding check on the encapsulation key embedded in an imported decapsulation
  key.
- Implicit rejection uses a full ciphertext comparison and masked key
  selection.
- Secrets are wiped from memory in two ways. Work buffers that hold secrets or
  values derived from them, including K-PKE's u and v and Keccak's working
  values, are wiped as soon as they are no longer needed (FIPS 203 §3.3), and
  decapsulation keys and shared secrets when dropped. Then key generation,
  encapsulation, decapsulation and decapsulation-key import each zero the stack
  they ran in before returning, and also if a panic, such as one from the
  caller's `CryptoRng`, unwinds through them. That also clears the copies the
  compiler makes: temporaries, spilled registers and moved values. It is best
  effort: it relies on the compiler placing the zeroing over the operation's
  frames, which Rust does not guarantee, and it does not clear CPU registers.
  Rust can still leave copies of a moved value in the caller's own stack
  frames, such as the key pair `generate` returns.
- The stack zeroing covers a fixed 48 KiB (80 KiB in a debug build), so those
  operations need at least that much stack on top of their caller's frames.
  On arm64, key generation, encapsulation and decapsulation on a new thread
  needed a 64 KiB stack in a release build and 96 KiB in a debug build.
  Checked on arm64 and x86-64 with rustc 1.98, by filling the stack with a
  marker byte, running each operation and reading the stack back: everything
  the operation had used was zero, apart from the zeroing call's own frames
  (its saved registers and, in a debug build, its loop's calls: under 256
  bytes in all). The same check, with a generator that panics during key
  generation, found the stack zeroed on that path too.
- Tested against NIST's own test files, read directly by the Rust tests: the
  ACVP known-answer vectors for ML-KEM (both encapsulation-decapsulation test
  revisions, `FIPS203` and `FIPS203-tr1`; 501 tests) and the CAVP vectors for
  SHA-3 and SHAKE (see `tests/data/README.md`).
