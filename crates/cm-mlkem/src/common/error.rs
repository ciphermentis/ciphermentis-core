//! The error type.

use core::fmt;

/// Errors this crate can return.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The random generator failed.
    RandomGeneration,
    /// The encapsulation key is invalid.
    InvalidEncapsulationKey,
    /// The decapsulation key is invalid.
    InvalidDecapsulationKey,
    /// The input has the wrong length.
    InvalidLength,
}

// Error messages
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let message = match self {
            Error::RandomGeneration => "random-bit generation failed",
            Error::InvalidEncapsulationKey => "invalid ML-KEM encapsulation key",
            Error::InvalidDecapsulationKey => "invalid ML-KEM decapsulation key",
            Error::InvalidLength => "input has the wrong length for this ML-KEM parameter set",
        };
        f.write_str(message)
    }
}

impl core::error::Error for Error {}
