//! ML-KEM-512 (security category 1).

use crate::kem::params::{ML_KEM_512, Params};

// The parameter set this file uses
const PARAMS: Params = ML_KEM_512;

/// Encapsulation key length in bytes.
pub const ENCAPSULATION_KEY_LEN: usize = 800;

/// Decapsulation key length in bytes.
pub const DECAPSULATION_KEY_LEN: usize = 1632;

/// Ciphertext length in bytes.
pub const CIPHERTEXT_LEN: usize = 768;

// Types and functions, shared by all parameter sets
include!("api.rs");
include!("seed.rs");
