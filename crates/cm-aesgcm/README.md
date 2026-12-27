# cm-aesgcm

**Experimental.** Independent cryptographic review and target-specific timing
validation are pending. Do not rely on this crate in production.
See the [security policy](https://github.com/ciphermentis/ciphermentis-core/security/policy)
to request a private reporting channel.

AES-GCM authenticated encryption with 128-, 192- and 256-bit keys.
Allocate a unique nonce per encryption under a key and keep the returned
tag with the ciphertext. Check sender identity and freshness separately.

## Usage

Run `cargo add cm-aesgcm` in your project. This program encrypts a message
and decrypts it again.

```rust
use std::fs::File;
use std::io::Read;

use cm_aesgcm::{CryptoRng, RngError, aes_256_gcm};

// Random bytes from the operating system (macOS and Linux)
struct SystemRandom(File);

impl CryptoRng for SystemRandom {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.0.read_exact(dest).map_err(|_| RngError)
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = SystemRandom(File::open("/dev/random")?);
    let header = b"to: alice"; // authenticated but not encrypted
    let mut message = *b"meet at noon";

    // Both sides need the same secret key
    let key = aes_256_gcm::generate(&mut rng)?;

    // Sender: encrypt in place, with a new nonce for every message
    let nonce = aes_256_gcm::Nonce::generate(&mut rng)?;
    let tag = key.encrypt(&nonce, header, &mut message)?;

    // Recipient: decrypt in place, which fails if anything was changed
    key.decrypt(&nonce, header, &mut message, &tag)?;
    assert_eq!(&message, b"meet at noon");
    println!("The message was not changed");
    Ok(())
}
```

The program runs on macOS and Linux. On other systems, fill `dest` from the
platform’s secure random generator.

Send the nonce, the header, the encrypted message and the tag. To use a
shared secret from `cm-mlkem` as the key, call
`aes_256_gcm::Key::from_bytes(secret.as_bytes())`.

`STACK_WIPE_KIB` reports the stack region wiped during operations.
Budget extra space for live frames and results.

This `no_std` crate has no dependencies. Supply a secure random generator
and check the stack requirements of your target build. See the
[CipherMentis Core repository](https://github.com/ciphermentis/ciphermentis-core)
for integration guidance, research reports and the full test corpus.
Run `cargo test --release` for the tests included in this package.
