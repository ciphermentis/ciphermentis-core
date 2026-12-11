//! The random generator interface.

use core::fmt;

/// A secure random generator. Implement it for your platform's generator.
///
/// FIPS 205 requires key generation to use an approved random-bit generator
/// with at least 8n bits of security strength: 128, 192 or 256 bits for the
/// 128, 192 and 256 parameter sets (§3.1). Hedged signing should also use one,
/// though FIPS 205 allows other sources of fresh random bytes there (§9.2).
pub trait CryptoRng {
    /// Returns success only after filling all of `dest` with fresh random bytes.
    ///
    /// # Errors
    ///
    /// Return [`RngError`] if the generator cannot supply them. The operation
    /// that asked then fails with
    /// [`Error::RandomGeneration`](crate::Error::RandomGeneration) and
    /// produces no key or signature.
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
