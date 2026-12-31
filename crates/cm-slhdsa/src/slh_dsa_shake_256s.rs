//! SLH-DSA-SHAKE-256s (security category 5): small signatures, slow signing.

use crate::dsa::params::{Params, SLH_DSA_SHAKE_256S};

// The parameter set this file uses
const PARAMS: Params = SLH_DSA_SHAKE_256S;

/// Verifying key length in bytes.
pub const VERIFYING_KEY_LEN: usize = 64;

/// Signing key length in bytes.
pub const SIGNING_KEY_LEN: usize = 128;

/// Signature length in bytes.
pub const SIGNATURE_LEN: usize = 29792;

// Types and functions, shared by all parameter sets
include!("api.rs");
include!("checked.rs");
