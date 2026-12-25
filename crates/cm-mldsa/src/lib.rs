//! ML-DSA (FIPS 204) post-quantum digital signatures, with no dependencies.
//!
//! **Experimental.** This implementation has not undergone independent
//! cryptographic review or target-specific timing validation. Do not use it
//! to protect production data.
//!
//! Pick a parameter set: [`ml_dsa_44`], [`ml_dsa_65`] or [`ml_dsa_87`]. Supply a
//! [`CryptoRng`] backed by a secure random generator. This example runs both
//! the signer and the verifier locally.
//!
//! ```
//! use cm_mldsa::{CryptoRng, Error, ml_dsa_65};
//!
//! fn example_signature(rng: &mut impl CryptoRng) -> Result<(), Error> {
//!     // Signer: make a key pair
//!     let (verifying_key, signing_key) = ml_dsa_65::generate(rng)?;
//!
//!     // Signer: sign a message (the context here is empty)
//!     let signature = signing_key.sign(rng, b"release 1.2.0", b"")?;
//!
//!     // Verifier: check the signature with the signer's public key
//!     verifying_key.verify(b"release 1.2.0", b"", &signature)?;
//!     Ok(())
//! }
//! ```
//!
//! This crate implements pure ML-DSA. HashML-DSA, the pre-hash variant, is not
//! included.
//!
//! # Memory
//!
//! Signing keys are zeroed when dropped. Key generation, signing-key import,
//! public-key derivation, signing and verification overwrite a fixed stack
//! region on return or unwind. Clearing former work buffers this way is best
//! effort and depends on the compiler's stack layout. The layout was checked
//! on arm64 and x86-64 with rustc 1.98. The wipe does not
//! clear CPU registers, or copies of a value you move, such as the key pair
//! `generate` returns, in your own stack frames, so move signing keys as little
//! as possible (a `Box` keeps one in place).
//!
//! The zeroing covers a fixed amount of stack, the same in every build, so
//! each operation needs that much on top of your own frames: signing 336 KiB;
//! key generation, key import and `verifying_key` 288 KiB; verification
//! 240 KiB. On arm64 with rustc 1.98, a new thread that signed and returned
//! the signature needed up to 352 KiB of stack in a release build. In a debug
//! build it needed up to 384 KiB, or 400 KiB with checked signing.

#![no_std]

mod common; // public types: Error, CryptoRng, RngError
mod dsa; // the ML-DSA algorithms
mod math; // polynomial math
mod secret; // constant-time comparison and wiping
mod sha3; // SHAKE128 and SHAKE256

pub mod ml_dsa_44;
pub mod ml_dsa_65;
pub mod ml_dsa_87;

pub use common::error::Error;
pub use common::rng::{CryptoRng, RngError};

/// Stack region wiped in KiB during key and seed operations, excluding caller frames.
pub const KEY_STACK_WIPE_KIB: usize = dsa::ml_dsa::KEY_STACK_KIB;
/// Stack region wiped in KiB during signing. Allow additional space for live frames.
pub const SIGN_STACK_WIPE_KIB: usize = dsa::ml_dsa::SIGN_STACK_KIB;
/// Stack region wiped in KiB during verification, excluding caller frames.
pub const VERIFY_STACK_WIPE_KIB: usize = dsa::ml_dsa::VERIFY_STACK_KIB;

// Tests can use std
#[cfg(test)]
extern crate std;

// Unit tests for the private parts live in tests/unit/, outside src/
#[cfg(test)]
#[path = "../tests/unit/mod.rs"]
mod tests;
