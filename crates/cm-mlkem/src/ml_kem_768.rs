//! ML-KEM-768 (security category 3, recommended).

use crate::kem::params::{ML_KEM_768, Params};

// The parameter set this file uses
const PARAMS: Params = ML_KEM_768;

/// Encapsulation key length in bytes.
pub const ENCAPSULATION_KEY_LEN: usize = 1184;

/// Decapsulation key length in bytes.
pub const DECAPSULATION_KEY_LEN: usize = 2400;

/// Ciphertext length in bytes.
pub const CIPHERTEXT_LEN: usize = 1088;

// Types and functions, shared by all parameter sets
include!("api.rs");
include!("seed.rs");
