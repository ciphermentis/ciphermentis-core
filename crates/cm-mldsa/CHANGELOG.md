# Changelog

Notable changes to `cm-mldsa`. The crate follows semantic versioning; while it
is 0.x, a minor-version bump marks a breaking change.

## 0.1.0 — unreleased

- ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204) in the modules `ml_dsa_44`,
  `ml_dsa_65` and `ml_dsa_87`, which all have the same API. No feature flags:
  all three are always built.
- Pure ML-DSA: hedged signing (`sign`, with 32 fresh random bytes from the
  caller's `CryptoRng`) and deterministic signing (`sign_deterministic`), with
  a context of up to 255 bytes. HashML-DSA, the pre-hash variant, is not
  included.
- SHAKE128 and SHAKE256 (FIPS 202) implemented in the crate: no dependencies.
  The Keccak code is the same as `cm-mlkem`'s.
- Signing-key import checks the length, that s1 and s2 are in [−η, η], and
  that t0 and tr match the key rebuilt from ρ, s1 and s2. Verifying keys and
  signatures only need the right length; a malformed hint fails verification.
- A context longer than 255 bytes makes signing return `ContextTooLong` and
  verification return `InvalidSignature`, as the FIPS 204 errata asks
  (Algorithm 3 returns false rather than an error).
- `sign_deterministic` carries FIPS 204's caution: the deterministic variant
  should not be used where side-channel attacks are a concern and cannot be
  otherwise mitigated (§3.4), and its timing can reveal information about the
  message (§3.6.1).
- Signing gives up after 1,000 rejected attempts with
  `SigningAttemptsExhausted`, writing no signature and wiping the attempts'
  work buffers, as FIPS 204 requires of a limited loop (§6.2, footnote 10).
  FIPS 204 recommends no limit but allows one of at least 814 attempts
  (Appendix C); with the repetition rates revised in NIST's errata workbook,
  the minimum becomes 821. A correct run reaches 1,000 with probability below
  2⁻³⁰⁰, and the limit keeps ExpandMask's 16-bit counter from wrapping.
- Field arithmetic, rounding, packing and norm checks on secret numbers are
  written without secret-dependent branches or division. Rust does not promise
  that the compiled code keeps this property, and no timing tool has checked
  it.
- Verification treats its inputs as public, as FIPS 204 does: its timing can
  depend on the message, signature and key. It compares c̃ in constant time and
  wipes its buffers, but adds no other protection for confidential messages or
  signatures (FIPS 204 §3.6.3).
- Secrets are wiped from memory in two ways. Work buffers that hold secrets or
  values derived from them, including μ, the masks, the challenge and Keccak's
  working values, are wiped as soon as they are no longer needed (FIPS 204
  §3.6.3), and signing keys when dropped. Then each public operation zeroes the
  stack it ran in before returning, and also if a panic, such as one from the
  caller's `CryptoRng`, unwinds through it. That also clears the copies the
  compiler makes: temporaries, spilled registers and moved values. It is best
  effort: it relies on the compiler placing the zeroing over the operation's
  frames, which Rust does not guarantee, and it does not clear CPU registers.
  Rust can still leave copies of a moved value in the caller's own stack
  frames, such as the key pair `generate` returns.
- All work buffers live on the stack. The stack zeroing covers a fixed amount,
  so each operation needs at least that much stack on top of its caller's
  frames: signing 256 KiB; key generation, signing-key import and
  `verifying_key` 208 KiB; verification 160 KiB (336, 288 and 240 KiB in a
  debug build). On arm64, signing on a new thread needed a 272 KiB stack in a
  release build and 384 KiB in a debug build. Checked on arm64 and x86-64 with
  rustc 1.98, by filling the stack with a marker byte, running each operation
  and reading the stack back: everything the operation had used was zero,
  apart from the zeroing call's own frames (its saved registers and, in a
  debug build, its loop's calls: under 256 bytes in all). The same check, with
  a generator that panics during signing, found the stack zeroed on that path
  too.
- Tested against NIST's own test files, read directly by the Rust tests: the
  ACVP vectors for ML-DSA key generation, signing (both test revisions,
  `FIPS204` and `FIPS204-tr1`) and verification, through both the public API
  and the internal interface (1020 tests), and the CAVP vectors for SHAKE. The
  315 HashML-DSA vectors are skipped. NIST's files never sign an empty message,
  so six signatures on one, made with OpenSSL 4.0.3, are checked as well (see
  `tests/data/README.md`).
