//! The error type.

use core::fmt;

/// Errors this crate can return.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The random generator failed.
    RandomGeneration,
    /// The input has the wrong length: a key, nonce or tag that is not its
    /// fixed size, or a message or associated data longer than SP 800-38D
    /// allows.
    InvalidLength,
    /// Decryption failed: the ciphertext, associated data, nonce or tag was
    /// changed, or the key is not the one that encrypted.
    AuthenticationFailed,
}

// Error messages
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let message = match self {
            Error::RandomGeneration => "random-bit generation failed",
            Error::InvalidLength => "input has the wrong length for AES-GCM",
            Error::AuthenticationFailed => "AES-GCM authentication failed",
        };
        f.write_str(message)
    }
}

impl core::error::Error for Error {}
