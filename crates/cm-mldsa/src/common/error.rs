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
    /// reports such a context as [`Error::InvalidSignature`], as the FIPS 204
    /// errata asks.)
    ContextTooLong,
    /// The input has the wrong length.
    InvalidLength,
    /// Signing gave up after 1,000 rejected attempts, which FIPS 204 allows.
    /// A correct run gets there with probability below 2⁻³⁰⁰.
    SigningAttemptsExhausted,
}

// Error messages
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let message = match self {
            Error::RandomGeneration => "random-bit generation failed",
            Error::InvalidSigningKey => "invalid ML-DSA signing key",
            Error::InvalidSignature => "invalid ML-DSA signature",
            Error::ContextTooLong => "the context is longer than 255 bytes",
            Error::InvalidLength => "input has the wrong length for this ML-DSA parameter set",
            Error::SigningAttemptsExhausted => {
                "ML-DSA signing gave up after too many rejected attempts"
            }
        };
        f.write_str(message)
    }
}

impl core::error::Error for Error {}
