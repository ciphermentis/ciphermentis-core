//! ML-DSA-65 (security category 3).

use crate::dsa::params::{ML_DSA_65, Params};

// The parameter set this file uses
const PARAMS: Params = ML_DSA_65;

/// Verifying key length in bytes.
pub const VERIFYING_KEY_LEN: usize = 1952;

/// Signing key length in bytes.
pub const SIGNING_KEY_LEN: usize = 4032;

/// Signature length in bytes.
pub const SIGNATURE_LEN: usize = 3309;

// Types and functions, shared by all parameter sets
include!("api.rs");
include!("checked.rs");
include!("seed.rs");
