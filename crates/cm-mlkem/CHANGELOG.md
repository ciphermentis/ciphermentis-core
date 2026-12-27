# Changelog

Notable changes to `cm-mlkem`. The crate follows semantic versioning; while it
is 0.x, a minor-version bump marks a breaking change.

## 0.1.2 — 2026-12-26

- Key generation, encapsulation and decapsulation no longer branch on secret
  values on processors without a conditional move instruction, such as RISC-V
  and Cortex-M0. The source has no such branch, but the compiler turned masks
  into branches. In 0.1.0 and 0.1.1 this affects all three parameter sets in
  every optimized build checked for these two processors. Update if you build
  for one of them. None of the arm64 and x86-64 builds checked were affected.
- On RISC-V and Cortex-M0, ML-KEM-768 takes 3–6% more instructions at
  `opt-level` 3 and `s`, and 11–15% more at `z`. On arm64 it is as fast as
  before.
- Keys, ciphertexts and the API are unchanged. Keys and seeds from earlier
  versions still work.
- The compiled code was checked with four Rust versions from 1.85 to 1.101. The
  arm64 and x86-64 builds ran under Valgrind, and the RISC-V (RV32IM) and
  Cortex-M0 builds in a simulator that follows secret values. Nothing was
  tested on a real RISC-V or Cortex-M0 chip.

## 0.1.1 — 2026-12-23

- `Seed::generate`, `from_bytes`, `expand` and `expand_checked` no longer leave
  secrets in their own stack frames, which the stack zeroing missed. In 0.1.0,
  `expand` and `expand_checked` left the private key there in every build
  checked except those with fat LTO. `Seed::generate` left the seed there in
  size-optimized and unoptimized builds, and `from_bytes` in unoptimized ones.
- As with `generate`, the function that receives an expanded key can still
  leave a copy in its own stack frame.
- Keys, ciphertexts and the API are unchanged. Keys and seeds from 0.1.0 still
  work.
- The fix was checked on arm64 and x86-64 by reading the stack back after each
  operation in 14 builds.

## 0.1.0 — 2026-12-19

- Added compact private seeds with generation, import, expansion and
  checked recovery against a registered public key.
- Exposed stack wipe sizes in KiB for application stack planning.
- Drop guards clear both key-generation seeds and the temporary
  encapsulation message on return, error and unwind.
- ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203) in the modules
  `ml_kem_512`, `ml_kem_768` and `ml_kem_1024`, which all have the same API.
  No feature flags: all three are always built.
- SHA3-256, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202) implemented in the
  crate: no dependencies.
- FIPS 203 §§7.2–7.3 input checks in the `from_bytes` constructors, plus an
  encoding check on the encapsulation key embedded in an imported decapsulation
  key.
- `DecapsulationKey::from_bytes_checked` checks private coefficient encoding,
  matches the trusted public key and performs a fresh exchange.
  The caller must authenticate the whole backup, including the rejection seed `z`.
- Implicit rejection uses a full ciphertext comparison and masked key
  selection.
- Secrets are wiped from memory in two ways. Work buffers that hold secrets
  or values derived from them, including K-PKE's u and v and Keccak's
  working values, are wiped as soon as they are no longer needed (FIPS 203
  §3.3), and decapsulation keys and shared secrets when dropped. Then key
  generation, encapsulation, decapsulation and decapsulation-key import
  overwrite a fixed stack region on return or unwind. This may clear
  compiler copies in overlapping stack frames. Coverage depends on the
  compiled layout. CPU registers are outside the wipe. Rust can leave copies
  in the caller's own stack frames, such as the key pair `generate` returns.
- The stack zeroing covers a fixed 80 KiB, so those operations need at least
  that much stack on top of their caller's frames. The amount is the same in
  every build: unoptimized builds use the most stack (up to 63 KiB, for
  ML-KEM-1024 key generation), and Cargo lets a build turn optimization and
  debug assertions on and off separately, so neither tells how much stack a
  build uses. On arm64, key generation, encapsulation and decapsulation on a
  new thread needed an 80 KiB stack in a release build and up to 96 KiB in a
  debug build. Checked on arm64 and x86-64 with rustc 1.98, in release, debug
  and unoptimized builds without debug assertions (and on arm64 at
  `opt-level = 1`), by filling the stack with a marker byte, running each
  operation and reading the stack back: everything the operation had used
  was zero, apart from the zeroing call's own frames (its saved registers
  and, in an unoptimized build, its loop's calls: under 256 bytes in all). The same check, with a generator that panics during key
  generation, found the stack zeroed on that path too.
- Tested against NIST's own test files, read directly by the Rust tests: the
  ACVP known-answer vectors for ML-KEM (both encapsulation-decapsulation test
  revisions, `FIPS203` and `FIPS203-tr1`; 501 tests) and the CAVP vectors for
  SHA-3 and SHAKE (see `tests/data/README.md`).
