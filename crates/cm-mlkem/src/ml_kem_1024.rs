//! ML-KEM-1024 (security category 5).

use crate::kem::params::{ML_KEM_1024, Params};

// The parameter set this file uses
const PARAMS: Params = ML_KEM_1024;

/// Encapsulation key length in bytes.
pub const ENCAPSULATION_KEY_LEN: usize = 1568;

/// Decapsulation key length in bytes.
pub const DECAPSULATION_KEY_LEN: usize = 3168;

/// Ciphertext length in bytes.
pub const CIPHERTEXT_LEN: usize = 1568;

// Types and functions, shared by all parameter sets
include!("api.rs");
include!("seed.rs");
