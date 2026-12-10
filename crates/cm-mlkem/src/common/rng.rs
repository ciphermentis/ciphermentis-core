//! The random generator interface.

use core::fmt;

/// A secure random generator. Implement it for your platform's generator.
///
/// FIPS 203 requires an approved random-bit generator with at least 128, 192,
/// or 256 bits of security strength for ML-KEM-512, ML-KEM-768, or ML-KEM-1024,
/// respectively.
pub trait CryptoRng {
    /// Returns success only after filling all of `dest` with fresh random bytes.
    ///
    /// # Errors
    ///
    /// Return [`RngError`] if the generator cannot supply them. The operation
    /// that asked then fails with
    /// [`Error::RandomGeneration`](crate::Error::RandomGeneration) and
    /// produces no key, ciphertext or shared secret.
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
