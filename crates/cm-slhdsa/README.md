# cm-slhdsa

**Experimental.** Independent cryptographic review and target-specific timing
validation are pending. Do not rely on this crate in production.
See the [security policy](https://github.com/ciphermentis/ciphermentis-core/security/policy)
to request a private reporting channel.

Pure SLH-DSA signatures for all twelve FIPS 205 parameter sets. Use each
key pair in one signing mode. Authenticate the entire private key record
before import. Root regeneration cannot validate `SK.prf`.

## Usage

Run `cargo add cm-slhdsa` in your project. This program signs a message and
checks the signature.

```rust
use std::fs::File;
use std::io::Read;

use cm_slhdsa::{CryptoRng, RngError, slh_dsa_shake_128f};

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
    let (verifying_key, signing_key) = slh_dsa_shake_128f::generate(&mut rng)?;
    let signature = signing_key.sign(&mut rng, message, context)?;

    // Verifier: check the signature with the signer's public key
    verifying_key.verify(message, context, &signature)?;
    println!("The signature is valid");
    Ok(())
}
```

The program runs on macOS and Linux. On other systems, fill `dest` from the
platform’s secure random generator. Use `cargo run --release`, because
SLH-DSA is slow in debug builds.

Make the key pair once. Keep the signing key secret and give the verifying
key to whoever checks the signatures. `as_bytes` and `from_bytes` convert
keys and signatures to and from bytes.

For public messages, `sign_checked` and `sign_deterministic_checked` verify
the signature with a trusted public key before returning it.

`STACK_WIPE_KIB` reports the stack region wiped during operations.
Budget extra space for live frames and results.

This `no_std` crate has no dependencies. Supply a secure random generator
and check the stack requirements of your target build. See the
[CipherMentis Core repository](https://github.com/ciphermentis/ciphermentis-core)
for integration guidance, research reports and the full test corpus.
Run `cargo test --release` for the tests included in this package.
