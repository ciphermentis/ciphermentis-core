# cm-mldsa

**Experimental.** Independent cryptographic review and target-specific timing
validation are pending. Do not rely on this crate in production.
See the [security policy](https://github.com/ciphermentis/ciphermentis-core/security/policy)
to request a private reporting channel.

Pure ML-DSA-44, ML-DSA-65 and ML-DSA-87 signatures. Verify with a trusted
public key and the expected context. Authenticate the entire private key
record before import. The public key cannot validate the private seed `K`.

Each parameter set has a 32-byte private `Seed`. Generate it with
`Seed::generate` and derive keys with `expand`. For recovery authenticate
the entire seed record before `Seed::from_bytes`, then call `expand_checked`
with the independently registered public key.

For public messages, `sign_checked` and `sign_deterministic_checked` verify
the signature with a trusted public key before returning it.

The `KEY_STACK_WIPE_KIB`, `SIGN_STACK_WIPE_KIB` and `VERIFY_STACK_WIPE_KIB`
constants report the stack regions wiped during operations. Budget extra
space for live frames and results.

This `no_std` crate has no dependencies. Supply a secure random generator
and check the stack requirements of your target build. See the
[CipherMentis Core repository](https://github.com/ciphermentis/ciphermentis-core)
for integration guidance, research reports and the full test corpus.
Run `cargo test --release` for the tests included in this package.
