# cm-mlkem

**Experimental.** Independent cryptographic review and target-specific timing
validation are pending. Do not rely on this crate in production.
See the [security policy](https://github.com/ciphermentis/ciphermentis-core/security/policy)
to request a private reporting channel.

ML-KEM-512, ML-KEM-768 and ML-KEM-1024 key encapsulation. Authenticate
the recipient’s public key before encapsulation. For recovery, authenticate
the whole backup and use `DecapsulationKey::from_bytes_checked` with a
trusted public key and fresh randomness.

## Usage

Run `cargo add cm-mlkem` in your project. This program gives a sender and a
receiver the same secret key.

```rust
use std::fs::File;
use std::io::Read;

use cm_mlkem::{CryptoRng, RngError, ml_kem_768};

// Random bytes from the operating system (macOS and Linux)
struct SystemRandom(File);

impl CryptoRng for SystemRandom {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.0.read_exact(dest).map_err(|_| RngError)
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = SystemRandom(File::open("/dev/random")?);

    // Receiver: make a key pair and give the sender the encapsulation key
    let (encapsulation_key, decapsulation_key) = ml_kem_768::generate(&mut rng)?;

    // Sender: make a shared secret and a ciphertext to send
    let (ciphertext, sender_secret) = encapsulation_key.encapsulate(&mut rng)?;

    // Receiver: derive the shared secret from the ciphertext
    let receiver_secret = decapsulation_key.decapsulate(&ciphertext);
    assert_eq!(sender_secret, receiver_secret);
    println!("Both sides have the same secret");
    Ok(())
}
```

The program runs on macOS and Linux. On other systems, fill `dest` from the
platform’s secure random generator.

Keep the decapsulation key and the shared secret private. The secret is 32
bytes long and can be the key for AES-256-GCM in `cm-aesgcm`. An altered
ciphertext gives no error here. The two secrets then differ, and decrypting
the message fails. `as_bytes` and `from_bytes` convert keys and ciphertexts
to and from bytes.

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
