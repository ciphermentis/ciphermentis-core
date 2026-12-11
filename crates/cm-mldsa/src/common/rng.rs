//! The random generator interface.

use core::fmt;

/// A secure random generator. Implement it for your platform's generator.
///
/// FIPS 204 requires key generation to use an approved random-bit generator
/// with at least 192 bits of security strength for ML-DSA-65 and 256 bits for
/// ML-DSA-87. For ML-DSA-44 it requires at least 128 bits and recommends 192:
/// with less than 192, ML-DSA-44 counts as category 1 instead of 2. Hedged
/// signing should also use an approved generator, though FIPS 204 allows
/// other sources of fresh random bytes there (§3.6.1).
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
