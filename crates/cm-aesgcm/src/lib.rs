//! AES-GCM authenticated encryption (FIPS 197 and NIST SP 800-38D), with no
//! dependencies.
//!
//! **Experimental.** This implementation has not undergone independent
//! cryptographic review or target-specific timing validation. Do not use it
//! to protect production data.
//!
//! Pick a key size: [`aes_128_gcm`], [`aes_192_gcm`] or [`aes_256_gcm`]. A
//! key encrypts a message in place and returns a tag that authenticates the
//! ciphertext together with associated data, such as a header sent in the
//! clear. The recipient decrypts only if the tag matches. This example runs
//! both sides locally.
//!
//! ```
//! use cm_aesgcm::{CryptoRng, Error, aes_256_gcm};
//!
//! fn example_payload(rng: &mut impl CryptoRng, shared_secret: &[u8; 32]) -> Result<(), Error> {
//!     // Both sides hold the same 32-byte key, such as an ML-KEM shared secret
//!     let key = aes_256_gcm::Key::from_bytes(shared_secret)?;
//!
//!     // Sender: a fresh nonce for every message under this key
//!     let nonce = aes_256_gcm::Nonce::generate(rng)?;
//!     let mut payload = *b"payload";
//!     let tag = key.encrypt(&nonce, b"header", &mut payload)?;
//!
//!     // Recipient: the payload is decrypted only if nonce, header and tag all match
//!     key.decrypt(&nonce, b"header", &mut payload, &tag)?;
//!     assert_eq!(&payload, b"payload");
//!     Ok(())
//! }
//! ```
//!
//! Nonces are 96 bits and tags the full 128 bits: the IV length SP 800-38D
//! recommends (§5.2.1.1) and its longest tag. Other IV lengths and shorter
//! tags, which it also allows, are not supported. Use a fresh nonce for each
//! encryption under a key, including when only the associated data changes. [`aes_256_gcm::Nonce`]
//! describes the two ways SP 800-38D allows to choose nonces.
//!
//! # Timing
//!
//! AES implementations that index lookup tables with secret bytes can leak
//! the key through the CPU cache. Here the S-box is computed by a
//! fixed circuit of logic gates instead, GHASH multiplies with masks rather
//! than branches, and tags are compared in constant time. Rust does not
//! promise that the compiled code keeps these properties. Target-specific
//! timing validation is pending.
//!
//! The price is speed: in a release build on arm64, encryption and decryption
//! ran at about 39 MB/s with AES-128 and 29 MB/s with AES-256, far slower than
//! code that uses the processor's AES instructions.
//!
//! # Memory
//!
//! Keys are zeroed when dropped. Key generation, key import, encryption and
//! decryption overwrite a fixed stack region on return or unwind.
//! Clearing former work buffers this way is best effort. It relies on
//! the compiler placing the zeroing over the operation's stack frames, which
//! Rust does not guarantee; it was checked on arm64 and x86-64 with rustc
//! 1.98. It does not clear CPU registers, or copies of a value you move, such
//! as the key `generate` returns, in your own stack frames, so move keys as
//! little as possible (a `Box` keeps one in place). Messages are encrypted and
//! decrypted in your own buffer, which this crate does not wipe.
//!
//! The zeroing covers a fixed 48 KiB of stack in every build, so each
//! operation needs that much on top of your own frames. On arm64 with rustc
//! 1.98, each ran on a new thread with a 48 KiB stack.
//!
//! # Keep the authentication tag
//!
//! Discarding the tag leaves the recipient unable to authenticate the message.
//!
//! ```compile_fail
//! #![deny(unused_must_use)]
//! use cm_aesgcm::{Error, aes_256_gcm::{Key, Nonce}};
//!
//! fn send(key: &Key, nonce: &Nonce, buf: &mut [u8]) -> Result<(), Error> {
//!     key.encrypt(nonce, b"", buf)?;
//!     Ok(())
//! }
//! ```

#![no_std]

mod aes; // the AES block cipher
mod common; // public types: Error, CryptoRng, RngError
mod gcm; // Galois/Counter Mode
mod secret; // constant-time comparison and wiping

pub mod aes_128_gcm;
pub mod aes_192_gcm;
pub mod aes_256_gcm;

pub use common::error::Error;
pub use common::rng::{CryptoRng, RngError};

/// Stack region overwritten in KiB by operations that wipe temporary storage.
/// Budget additional space for the caller, result and other live stack frames.
pub const STACK_WIPE_KIB: usize = gcm::aes_gcm::STACK_KIB;

// Tests can use std
#[cfg(test)]
extern crate std;

// Unit tests for the private parts live in tests/unit/, outside src/
#[cfg(test)]
#[path = "../tests/unit/mod.rs"]
mod tests;
