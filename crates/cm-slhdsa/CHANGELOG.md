# Changelog

Notable changes to `cm-slhdsa`. The crate follows semantic versioning; while it
is 0.x, a minor-version bump marks a breaking change.

## 0.1.0 — 2026-12-19

- Added optional verification before returning a signature in both modes.
- Exposed stack wipe sizes in KiB for application stack planning.
- Drop guards clear key-generation seeds and signing randomness on
  return, error and unwind.
- The twelve SLH-DSA parameter sets of FIPS 205 in the modules
  `slh_dsa_sha2_128s`, `slh_dsa_shake_128s`, … `slh_dsa_shake_256f`, which all
  have the same API, the same as `cm-mldsa`'s. No feature flags: all twelve
  are always built.
- Pure SLH-DSA: hedged signing (`sign`, with n fresh random bytes from the
  caller's `CryptoRng` as opt_rand) and deterministic signing
  (`sign_deterministic`, with PK.seed as opt_rand), with a context of up to 255
  bytes. HashSLH-DSA, the pre-hash variant, and the SP 800-230 parameter sets
  are not included.
- SHA-256, SHA-512, HMAC and MGF1 (FIPS 180-4, FIPS 198-1, RFC 8017) and
  SHAKE256 (FIPS 202) implemented in the crate: no dependencies. SHA-256 and
  SHA-512 share one buffering and padding engine around their two compression
  functions, whose constants were computed from their FIPS 180-4 definitions.
  The SHA2-128 signing and verification APIs check the FIPS 180-4 SHA-256
  input limit before hashing. Signing counts the HMAC inner pad, opt_rand
  and the formatted message. Verification counts the three n-byte values
  before the formatted message. The Keccak code is the same as `cm-mldsa`'s
  and `cm-mlkem`'s.
- One module per section of FIPS 205 (addresses, WOTS+, XMSS, the hypertree,
  FORS), each function named after its algorithm; XMSS and FORS share the
  authentication-path climb. For the SHA2 sets, the block PK.seed ‖ zeros
  that starts every PRF, F, H and Tℓ call is hashed once per operation and
  copied for each call; a unit test checks the result against the §11.2
  definitions.
- Signing-key import checks the length and that PK.root matches the root
  recomputed from SK.seed and PK.seed by the FIPS 205 §3.1 regeneration
  check. That costs as much as key generation. SK.prf does not enter PK.root,
  so the check cannot detect a change to it. Verifying keys and signatures only need the right
  length (§3.1, Algorithm 20).
- A context longer than 255 bytes makes signing return `ContextTooLong` and
  verification return `InvalidSignature` (Algorithm 24 returns false).
- `sign_deterministic` carries FIPS 205's guidance: hedged signing is the
  default and the one to use where side-channel attacks are a concern, the
  deterministic variant is for platforms without a random-bit generator
  (§9.2), and each key pair should be used for only one of the two (§9.1).
- Secrets pass only through the hash functions: which chains, tree nodes and
  FORS leaves are used depends on the public message digest, and there are no
  other secret-dependent branches, indices or divisions. Rust does not promise
  that the compiled code keeps this property. Target-specific timing
  validation is pending.
- Verification treats its inputs as public: its timing can depend on the
  message, signature and key. It compares the final root in constant time and
  runs inside the stack wiping, but adds no other protection for confidential
  messages or signatures (FIPS 205 §3.1).
- WOTS+ signing copies only completed chain elements into the signature.
  Drop guards wipe the chain buffers on return and unwind.
- Secrets are wiped from memory in two ways. Work buffers that hold secrets,
  such as WOTS+ and FORS secret values, hash states and the key-generation
  seeds, are wiped when they are no longer needed (FIPS 205 §3.1), and
  signing keys when dropped. Then key generation, signing-key import,
  signing and verification overwrite a fixed stack region on return or
  unwind. This may clear compiler copies in overlapping stack frames.
  Coverage depends on the compiled layout. CPU registers are outside the
  wipe. Rust can leave copies in the caller's own stack frames, such as the
  key pair `generate` returns. Signatures are public and up to 49,856 bytes,
  so `sign` keeps the signature in the caller's frame, outside the zeroed
  stack.
- All work buffers live on the stack and are small: the operations use at
  most 7 KiB (14 KiB unoptimized), and unwinding after a panic in the
  caller's `CryptoRng` up to 25 KiB (27 KiB). The stack zeroing covers a
  fixed 48 KiB in every build (Cargo lets a build turn optimization and debug
  assertions on and off separately, so neither tells how much stack a build
  uses), so each operation needs at least that much stack on top of its
  caller's frames, and signing room for the signature as well. On arm64, key
  generation, key import and verification on a new thread needed a 48 KiB
  stack, and signing with SLH-DSA-SHA2-256f 96 KiB (288 KiB in a debug build,
  which copies the signature more). Checked on arm64 and x86-64 with rustc
  1.98, for all twelve sets in release and optimized-debug builds and for
  three sets unoptimized, with and without debug assertions, by filling the
  stack with a marker byte, running each operation and reading the stack
  back: everything the operation had used was zero, apart from the zeroing
  call's own frames (its return address and saved registers and, in an
  unoptimized build, its loop's calls: under 256 bytes in all). The same check,
  with a generator that panics during key generation, found the stack zeroed
  on that path too in optimized builds; in an unoptimized build, the unwinding
  that then continues to the caller's `catch_unwind` writes up to 24 KiB of
  its own records into the zeroed area afterwards.
- Tested against NIST's own test files, read directly by the Rust tests: the
  ACVP vectors for SLH-DSA key generation (both test revisions, `FIPS205` and
  `FIPS205-tr1`), signing and verification, through both the public API and
  the internal interface (912 tests across the twelve sets), and the CAVP
  vectors for SHA-256, SHA-512, HMAC and SHAKE256. The 456 HashSLH-DSA vectors
  are skipped (see `tests/data/README.md`).
- The workspace builds this crate optimized even in debug builds, with debug
  assertions and overflow checks still on, because SLH-DSA computes millions
  of hashes per signature: unoptimized, NIST's signing tests would take hours.
