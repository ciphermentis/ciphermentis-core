//! ML-DSA (FIPS 204) post-quantum digital signatures, with no dependencies.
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
//! Signing keys are zeroed when dropped, and each operation zeroes the stack it
//! ran in before returning, and also if a panic (from your [`CryptoRng`], say)
//! unwinds through it. This is best effort. It relies on the compiler placing
//! the zeroing over the operation's stack frames, which Rust does not
//! guarantee; it was checked on arm64 and x86-64 with rustc 1.98. It does not
//! clear CPU registers, or copies of a value you move, such as the key pair
//! `generate` returns, in your own stack frames, so move signing keys as little
//! as possible (a `Box` keeps one in place).
//!
//! The zeroing covers a fixed amount of stack, so each operation needs that
//! much on top of your own frames: signing 256 KiB; key generation, key import
//! and `verifying_key` 208 KiB; verification 160 KiB (336, 288 and 240 KiB in a
//! debug build). On arm64 with rustc 1.98, signing on a new thread needed a
//! 272 KiB stack in a release build and 384 KiB in a debug build.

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

// Tests can use std
#[cfg(test)]
extern crate std;

// Unit tests for the private parts live in tests/unit/, outside src/
#[cfg(test)]
#[path = "../tests/unit/mod.rs"]
mod tests;
