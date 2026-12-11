//! The error type.

use core::fmt;

/// Errors this crate can return.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The random generator failed.
    RandomGeneration,
    /// The signing key is invalid.
    InvalidSigningKey,
    /// The signature does not verify.
    InvalidSignature,
    /// Signing was given a context longer than 255 bytes. (Verification
    /// reports such a context as [`Error::InvalidSignature`], as FIPS 205
    /// Algorithm 24 returns false for it.)
    ContextTooLong,
    /// The input has the wrong length.
    InvalidLength,
}

// Error messages
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let message = match self {
            Error::RandomGeneration => "random-bit generation failed",
            Error::InvalidSigningKey => "invalid SLH-DSA signing key",
            Error::InvalidSignature => "invalid SLH-DSA signature",
            Error::ContextTooLong => "the context is longer than 255 bytes",
            Error::InvalidLength => "input has the wrong length for this SLH-DSA parameter set",
        };
        f.write_str(message)
    }
}

impl core::error::Error for Error {}
