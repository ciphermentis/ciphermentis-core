# Changelog

Notable changes to `cm-mldsa`. The crate follows semantic versioning; while it
is 0.x, a minor-version bump marks a breaking change.

## 0.1.2 — 2026-12-26

- Key generation and signing no longer branch on secret values on processors
  without a conditional move instruction, such as RISC-V and Cortex-M0. The
  source has no such branch, but the compiler turned masks into branches. In
  0.1.0 and 0.1.1 this affects all three parameter sets in every optimized
  build checked for these two processors. Update if you build for one of them.
- Signing on x86-64 at `opt-level = 1` no longer branches while it computes the
  hint. The signature gives away the values involved, so the branch in 0.1.0
  and 0.1.1 revealed no secret.
- On RISC-V and Cortex-M0, ML-DSA-65 takes 2–7% more instructions at
  `opt-level` 3 and `s`, and 7–20% more at `z`. On arm64, signing is 3–4%
  slower and other operations are as fast as before.
- Keys, signatures and the API are unchanged. Keys and seeds from earlier
  versions still work.
- The compiled code was checked with four Rust versions from 1.85 to 1.101. The
  arm64 and x86-64 builds ran under Valgrind, and the RISC-V (RV32IM) and
  Cortex-M0 builds in a simulator that follows secret values. Nothing was
  tested on a real RISC-V or Cortex-M0 chip.

## 0.1.1 — 2026-12-23

- Key generation and seed expansion on x86-64 no longer branch on the signs of
  the secret coefficients in s1 and s2. The source has no such branch, but the
  compiler turned a mask into one. In 0.1.0 this affects ML-DSA-65 in default
  release builds and all three parameter sets at `opt-level = 2`. None of the
  arm64 builds checked were affected.
- `Seed::generate`, `from_bytes`, `expand` and `expand_checked` no longer leave
  secrets in their own stack frames, which the stack zeroing missed. In 0.1.0,
  `expand` and `expand_checked` left the private key there in every build
  checked except those with fat LTO. `Seed::generate` left the seed there in
  size-optimized and unoptimized builds, and `from_bytes` in unoptimized ones.
- As with `generate`, the function that receives an expanded key can still
  leave a copy in its own stack frame.
- Keys, signatures and the API are unchanged. Keys and seeds from 0.1.0 still
  work.
- Both fixes were checked in compiled code on arm64 and x86-64: the branch with
  Valgrind at six optimization settings, and the stack by reading it back after
  each operation in 14 builds.

## 0.1.0 — 2026-12-19

- Added compact private seeds with generation, import, expansion and
  checked recovery against a registered public key.
- Added optional verification before returning a signature in both modes.
- Exposed stack wipe sizes in KiB for application stack planning.
- Packing now streams coefficients directly, without a second polynomial
  buffer. Signing drops the decoded key before the attempt loop. Drop guards
  clear key-generation and signing randomness on return, error and unwind.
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
  verification return `InvalidSignature`.
- `sign_deterministic` carries FIPS 204's caution: the deterministic variant
  should not be used where side-channel attacks are a concern and cannot be
  otherwise mitigated (§3.4), and its timing can reveal information about the
  message (§3.6.1).
- Signing gives up after 1,000 rejected attempts with
  `SigningAttemptsExhausted` and leaves the output unchanged. FIPS 204
  recommends no limit and allows one of at least 814 attempts (Appendix C,
  Table 3). The cap also keeps ExpandMask's 16-bit counter from wrapping.
- Field arithmetic, rounding, packing and norm checks on secret numbers are
  written without secret-dependent branches or division. Rust does not promise
  that the compiled code keeps this property. Target-specific timing
  validation is pending.
- Verification treats its inputs as public, as FIPS 204 does: its timing can
  depend on the message, signature and key. It compares c̃ in constant time and
  wipes its buffers, but adds no other protection for confidential messages or
  signatures (FIPS 204 §3.6.3).
- Signing reuses scratch buffers across attempts and wipes them on loop
  exit, after success or exhaustion. Signing keys are wiped on drop. Key
  generation, signing-key import, verifying-key derivation, signing and
  verification then overwrite a fixed stack region on return or unwind. This
  can clear compiler-generated temporaries and spilled values that occupied
  the same region. Coverage depends on the compiled stack layout. The wipe
  does not clear CPU registers. Rust can still leave copies of a moved value
  in the caller's own stack frames, such as the key pair `generate` returns.
- All work buffers live on the stack. The stack zeroing covers a fixed amount,
  so each operation needs at least that much stack on top of its caller's
  frames: signing 336 KiB; key generation, signing-key import and
  `verifying_key` 288 KiB; verification 240 KiB. The amounts are the same in
  every build: unoptimized builds use the most stack (up to 283 KiB, for
  signing), and Cargo lets a build turn optimization and debug assertions on
  and off separately, so neither tells how much stack a build uses. On arm64,
  signing on a new thread needed a 336 KiB stack in a release build and
  352 KiB in a debug build. Checked on arm64 and x86-64 with rustc 1.98, in
  release, debug and unoptimized builds without debug assertions (and on
  arm64 at `opt-level = 1`), by filling the stack with a marker byte, running
  each operation and reading the stack back: everything the operation had
  used was zero, apart from the zeroing call's own frames (its saved
  registers and, in an unoptimized build, its loop's calls: under 256 bytes
  in all). The same check, with
  a generator that panics during signing, found the stack zeroed on that path
  too.
- Tested against NIST's own test files, read directly by the Rust tests: the
  ACVP vectors for ML-DSA key generation, signing (both test revisions,
  `FIPS204` and `FIPS204-tr1`) and verification, through both the public API
  and the internal interface (1020 tests), and the CAVP vectors for SHAKE. The
  315 HashML-DSA vectors are skipped. NIST's files never sign an empty message,
  so six signatures on one, made with OpenSSL 4.0.3, are checked as well (see
  `tests/data/README.md`).
