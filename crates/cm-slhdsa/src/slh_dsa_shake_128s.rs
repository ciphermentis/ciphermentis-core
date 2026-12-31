//! SLH-DSA-SHAKE-128s (security category 1): small signatures, slow signing.

use crate::dsa::params::{Params, SLH_DSA_SHAKE_128S};

// The parameter set this file uses
const PARAMS: Params = SLH_DSA_SHAKE_128S;

/// Verifying key length in bytes.
pub const VERIFYING_KEY_LEN: usize = 32;

/// Signing key length in bytes.
pub const SIGNING_KEY_LEN: usize = 64;

/// Signature length in bytes.
pub const SIGNATURE_LEN: usize = 7856;

// Types and functions, shared by all parameter sets
include!("api.rs");
include!("checked.rs");
