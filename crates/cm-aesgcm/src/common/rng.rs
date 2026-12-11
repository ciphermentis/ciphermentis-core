//! The random generator interface.

use core::fmt;

/// A secure random generator. Implement it for your platform's generator.
///
/// For key generation, use an approved random-bit generator that supports the
/// intended key strength (128, 192 or 256 bits). For 96-bit random nonces,
/// SP 800-38D §8.2.2 calls for an approved generator of sufficient strength
/// and independently instantiated generators on distinct devices.
pub trait CryptoRng {
    /// Returns success only after filling all of `dest` with fresh random bytes.
    ///
    /// # Errors
    ///
    /// Return [`RngError`] if the generator cannot supply them. The operation
    /// that asked then fails with
    /// [`Error::RandomGeneration`](crate::Error::RandomGeneration) and
    /// produces no key or nonce.
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError>;
}

/// The random generator failed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RngError;

// Error message
impl fmt::Display for RngError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("random-bit generator failure")
    }
}

impl core::error::Error for RngError {}
