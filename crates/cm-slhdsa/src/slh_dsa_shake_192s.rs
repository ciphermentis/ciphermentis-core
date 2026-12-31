//! SLH-DSA-SHAKE-192s (security category 3): small signatures, slow signing.

use crate::dsa::params::{Params, SLH_DSA_SHAKE_192S};

// The parameter set this file uses
const PARAMS: Params = SLH_DSA_SHAKE_192S;

/// Verifying key length in bytes.
pub const VERIFYING_KEY_LEN: usize = 48;

/// Signing key length in bytes.
pub const SIGNING_KEY_LEN: usize = 96;

/// Signature length in bytes.
pub const SIGNATURE_LEN: usize = 16224;

// Types and functions, shared by all parameter sets
include!("api.rs");
include!("checked.rs");
