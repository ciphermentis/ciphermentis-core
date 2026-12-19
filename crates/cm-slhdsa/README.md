# cm-slhdsa

**Experimental.** Independent cryptographic review and target-specific timing
validation are pending. Do not rely on this crate in production.
See the [security policy](https://github.com/ciphermentis/ciphermentis-core/security/policy)
to request a private reporting channel.

Pure SLH-DSA signatures for all twelve FIPS 205 parameter sets. Use each
key pair in one signing mode. Authenticate the entire private key record
before import. Root regeneration cannot validate `SK.prf`.

For public messages, `sign_checked` and `sign_deterministic_checked` verify
the signature with a trusted public key before returning it.

`STACK_WIPE_KIB` reports the stack region wiped during operations.
Budget extra space for live frames and results.

This `no_std` crate has no dependencies. Supply a secure random generator
and check the stack requirements of your target build. See the
[CipherMentis Core repository](https://github.com/ciphermentis/ciphermentis-core)
for integration guidance, research reports and the full test corpus.
Run `cargo test --release` for the tests included in this package.
