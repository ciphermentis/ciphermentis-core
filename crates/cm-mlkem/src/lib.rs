//! ML-KEM (FIPS 203) post-quantum key encapsulation, with no dependencies.
//!
//! **Experimental.** This implementation has not undergone independent
//! cryptographic review or target-specific timing validation. Do not use it
//! to protect production data.
//!
//! Pick a parameter set: [`ml_kem_512`], [`ml_kem_768`] (recommended) or
//! [`ml_kem_1024`]. Supply a [`CryptoRng`] backed by a secure random generator.
//! This example runs both sides of the exchange locally.
//!
//! ```
//! use cm_mlkem::{CryptoRng, Error, ml_kem_768};
//!
//! fn example_exchange(rng: &mut impl CryptoRng) -> Result<(), Error> {
//!     // Receiver: make a key pair
//!     let (encapsulation_key, decapsulation_key) = ml_kem_768::generate(rng)?;
//!
//!     // Sender: make a shared secret and a ciphertext to send
//!     let (ciphertext, sender_secret) = encapsulation_key.encapsulate(rng)?;
//!
//!     // Receiver: derive the shared secret from the ciphertext
//!     let receiver_secret = decapsulation_key.decapsulate(&ciphertext);
//!     assert_eq!(sender_secret, receiver_secret);
//!     Ok(())
//! }
//! ```
//!
//! # Memory
//!
//! Decapsulation keys and shared secrets are zeroed when dropped. Key generation,
//! decapsulation-key import, encapsulation and decapsulation overwrite a fixed
//! stack region on return or unwind. Clearing former work buffers this way is
//! best effort. It relies on the compiler placing the zeroing over the
//! operation's stack frames, which Rust does not guarantee; it was checked on
//! arm64 and x86-64 with rustc 1.98. It does not clear CPU registers, or copies
//! of a value you move, such as the key pair `generate` returns, in your own
//! stack frames, so move secrets as little as possible (a `Box` keeps one in
//! place).
//!
//! The zeroing covers a fixed 80 KiB of stack in every build, so those
//! operations need that much on top of your own frames. On arm64 with rustc
//! 1.98, a new thread that generated or imported keys and returned them needed
//! up to 96 KiB of stack in a release build and 128 KiB in a debug build.
//! Encapsulation needed 80 KiB (up to 96 KiB in a debug build) and
//! decapsulation 80 KiB.

#![no_std]

mod common; // public types: Error, CryptoRng, RngError, SharedSecret
mod kem; // the ML-KEM algorithms
mod math; // polynomial math
mod secret; // constant-time helpers and wiping
mod sha3; // SHA-3 and SHAKE hashes

pub mod ml_kem_1024;
pub mod ml_kem_512;
pub mod ml_kem_768;

pub use common::error::Error;
pub use common::rng::{CryptoRng, RngError};
pub use common::shared_secret::SharedSecret;

/// Stack region overwritten in KiB by operations that wipe temporary storage.
/// Budget additional space for the caller, result and other live stack frames.
pub const STACK_WIPE_KIB: usize = kem::ml_kem::STACK_KIB;

// Tests can use std
#[cfg(test)]
extern crate std;

// Unit tests for the private parts live in tests/unit/, outside src/
#[cfg(test)]
#[path = "../tests/unit/mod.rs"]
mod tests;
