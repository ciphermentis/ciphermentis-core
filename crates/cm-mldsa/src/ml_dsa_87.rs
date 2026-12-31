//! ML-DSA-87 (security category 5).

use crate::dsa::params::{ML_DSA_87, Params};

// The parameter set this file uses
const PARAMS: Params = ML_DSA_87;

/// Verifying key length in bytes.
pub const VERIFYING_KEY_LEN: usize = 2592;

/// Signing key length in bytes.
pub const SIGNING_KEY_LEN: usize = 4896;

/// Signature length in bytes.
pub const SIGNATURE_LEN: usize = 4627;

// Types and functions, shared by all parameter sets
include!("api.rs");
include!("checked.rs");
include!("seed.rs");
