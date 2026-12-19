# cm-mlkem

**Experimental.** Independent cryptographic review and target-specific timing
validation are pending. Do not rely on this crate in production.
See the [security policy](https://github.com/ciphermentis/ciphermentis-core/security/policy)
to request a private reporting channel.

ML-KEM-512, ML-KEM-768 and ML-KEM-1024 key encapsulation. Authenticate
the recipient’s public key before encapsulation. For recovery, authenticate
the whole backup and use `DecapsulationKey::from_bytes_checked` with a
trusted public key and fresh randomness.

Each parameter set has a 64-byte `d || z` private `Seed`. Generate it with
`Seed::generate` and derive keys with `expand`. For recovery authenticate
the entire seed record before `Seed::from_bytes`, then call `expand_checked`
with the independently registered public key.

`STACK_WIPE_KIB` reports the stack region wiped during operations.
Budget extra space for live frames and results.

This `no_std` crate has no dependencies. Supply a secure random generator
and check the stack requirements of your target build. See the
[CipherMentis Core repository](https://github.com/ciphermentis/ciphermentis-core)
for integration guidance, research reports and the full test corpus.
Run `cargo test --release` for the tests included in this package.
