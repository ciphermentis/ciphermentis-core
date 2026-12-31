//! ML-DSA-44 targets security category 2 with an approved key-generation RBG
//! of at least 192-bit strength. At 128 to less than 192 bits, FIPS 204
//! §3.6.1 assigns category 1. See [`CryptoRng`].

use crate::dsa::params::{ML_DSA_44, Params};

// The parameter set this file uses
const PARAMS: Params = ML_DSA_44;

/// Verifying key length in bytes.
pub const VERIFYING_KEY_LEN: usize = 1312;

/// Signing key length in bytes.
pub const SIGNING_KEY_LEN: usize = 2560;

/// Signature length in bytes.
pub const SIGNATURE_LEN: usize = 2420;

// Types and functions, shared by all parameter sets
include!("api.rs");
include!("checked.rs");
include!("seed.rs");
