//! SLH-DSA (FIPS 205) post-quantum stateless hash-based digital signatures,
//! with no dependencies.
//!
//! **Experimental.** This implementation has not undergone independent
//! cryptographic review or target-specific timing validation. Do not use it
//! to protect production data.
//!
//! Pick a parameter set: one of the twelve modules below, named as in FIPS
//! 205. SHA2 or SHAKE names the hash family; 128, 192 and 256 give security
//! categories 1, 3 and 5; `s` sets have small signatures but slow signing,
//! `f` sets sign fast but have larger signatures. Supply a [`CryptoRng`]
//! backed by a secure random generator. This example runs both the signer and
//! the verifier locally.
//!
//! ```
//! use cm_slhdsa::{CryptoRng, Error, slh_dsa_shake_128f};
//!
//! fn example_signature(rng: &mut impl CryptoRng) -> Result<(), Error> {
//!     // Signer: make a key pair
//!     let (verifying_key, signing_key) = slh_dsa_shake_128f::generate(rng)?;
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
//! This crate implements pure SLH-DSA. HashSLH-DSA, the pre-hash variant, is
//! not included.
//!
//! | Parameter sets | Category | Verifying key | Signing key | Signature |
//! |----------------|---------:|--------------:|------------:|----------:|
//! | `slh_dsa_sha2_128s`, `slh_dsa_shake_128s` | 1 | 32 | 64 | 7,856 |
//! | `slh_dsa_sha2_128f`, `slh_dsa_shake_128f` | 1 | 32 | 64 | 17,088 |
//! | `slh_dsa_sha2_192s`, `slh_dsa_shake_192s` | 3 | 48 | 96 | 16,224 |
//! | `slh_dsa_sha2_192f`, `slh_dsa_shake_192f` | 3 | 48 | 96 | 35,664 |
//! | `slh_dsa_sha2_256s`, `slh_dsa_shake_256s` | 5 | 64 | 128 | 29,792 |
//! | `slh_dsa_sha2_256f`, `slh_dsa_shake_256f` | 5 | 64 | 128 | 49,856 |
//!
//! Sizes are in bytes. Signatures are fixed-size arrays returned by value.
//! A signature stored as a local variable can occupy its full size on the stack.
//!
//! # Memory
//!
//! Signing keys are zeroed when dropped. Key generation, signing-key import,
//! signing and verification overwrite a fixed stack region on return or
//! unwind. Clearing former work buffers this way is best effort and depends
//! on the compiler's stack layout. The layout was checked on arm64 and x86-64
//! with rustc 1.98. The wipe does not
//! clear CPU registers, or copies of a value you move, such as the key pair
//! `generate` returns, in your own stack frames, so move signing keys as little
//! as possible (a `Box` keeps one in place).
//!
//! The zeroing covers a fixed 48 KiB of stack in every build, so each
//! operation needs that much on top of your own frames. Signing also needs
//! room for the signature, and each function that passes the signature on can
//! hold another copy. On arm64 with rustc 1.98, key generation, key import and
//! verification ran on a new thread with a 48 KiB stack. A new thread that
//! signed with a 256f set, which has the largest signatures, and returned the
//! signature needed 192 KiB (624 KiB in a debug build). With checked signing,
//! which keeps the signature while verifying it, it needed 288 KiB (880 KiB).

#![no_std]

mod common; // public types: Error, CryptoRng, RngError
mod dsa; // the SLH-DSA algorithms
mod secret; // constant-time comparison and wiping
mod sha2; // SHA-256, SHA-512, HMAC and MGF1
mod sha3; // SHAKE256

pub mod slh_dsa_sha2_128f;
pub mod slh_dsa_sha2_128s;
pub mod slh_dsa_sha2_192f;
pub mod slh_dsa_sha2_192s;
pub mod slh_dsa_sha2_256f;
pub mod slh_dsa_sha2_256s;
pub mod slh_dsa_shake_128f;
pub mod slh_dsa_shake_128s;
pub mod slh_dsa_shake_192f;
pub mod slh_dsa_shake_192s;
pub mod slh_dsa_shake_256f;
pub mod slh_dsa_shake_256s;

pub use common::error::Error;
pub use common::rng::{CryptoRng, RngError};

/// Stack region overwritten in KiB by operations that wipe temporary storage.
/// Budget additional space for the caller, result and other live stack frames.
pub const STACK_WIPE_KIB: usize = dsa::slh_dsa::STACK_KIB;

// Tests can use std
#[cfg(test)]
extern crate std;

// Unit tests for the private parts live in tests/unit/, outside src/
#[cfg(test)]
#[path = "../tests/unit/mod.rs"]
mod tests;
