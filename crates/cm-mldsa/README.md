# cm-mldsa

**Experimental.** Independent cryptographic review and target-specific timing
validation are pending. Do not rely on this crate in production.
See the [security policy](https://github.com/ciphermentis/ciphermentis-core/security/policy)
to request a private reporting channel.

Pure ML-DSA-44, ML-DSA-65 and ML-DSA-87 signatures. Verify with a trusted
public key and the expected context. Authenticate the entire private key
record before import. The public key cannot validate the private seed `K`.

## Usage

Run `cargo add cm-mldsa` in your project. This program signs a message and
checks the signature.

```rust
use std::fs::File;
use std::io::Read;

use cm_mldsa::{CryptoRng, RngError, ml_dsa_65};

// Random bytes from the operating system (macOS and Linux)
struct SystemRandom(File);

impl CryptoRng for SystemRandom {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.0.read_exact(dest).map_err(|_| RngError)
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = SystemRandom(File::open("/dev/random")?);
    let message = b"release 1.2.0";
    let context = b"my-app/release"; // what the signature is for

    // Signer: make a key pair and sign the message
    let (verifying_key, signing_key) = ml_dsa_65::generate(&mut rng)?;
    let signature = signing_key.sign(&mut rng, message, context)?;

    // Verifier: check the signature with the signer's public key
    verifying_key.verify(message, context, &signature)?;
    println!("The signature is valid");
    Ok(())
}
```

The program runs on macOS and Linux. On other systems, fill `dest` from the
platform’s secure random generator.

Make the key pair once. Keep the signing key secret and give the verifying
key to whoever checks the signatures. `as_bytes` and `from_bytes` convert
keys and signatures to and from bytes.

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
