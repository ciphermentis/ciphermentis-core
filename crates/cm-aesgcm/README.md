# cm-aesgcm

**Experimental.** Independent cryptographic review and target-specific timing
validation are pending. Do not rely on this crate in production.
See the [security policy](https://github.com/ciphermentis/ciphermentis-core/security/policy)
to request a private reporting channel.

AES-GCM authenticated encryption with 128-, 192- and 256-bit keys.
Allocate a unique nonce per encryption under a key and keep the returned
tag with the ciphertext. Check sender identity and freshness separately.

`STACK_WIPE_KIB` reports the stack region wiped during operations.
Budget extra space for live frames and results.

This `no_std` crate has no dependencies. Supply a secure random generator
and check the stack requirements of your target build. See the
[CipherMentis Core repository](https://github.com/ciphermentis/ciphermentis-core)
for integration guidance, research reports and the full test corpus.
Run `cargo test --release` for the tests included in this package.
