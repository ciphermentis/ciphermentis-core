//! SLH-DSA-SHAKE-192f (security category 3): fast signing, larger signatures.

use crate::dsa::params::{Params, SLH_DSA_SHAKE_192F};

// The parameter set this file uses
const PARAMS: Params = SLH_DSA_SHAKE_192F;

/// Verifying key length in bytes.
pub const VERIFYING_KEY_LEN: usize = 48;

/// Signing key length in bytes.
pub const SIGNING_KEY_LEN: usize = 96;

/// Signature length in bytes.
pub const SIGNATURE_LEN: usize = 35664;

// Types and functions, shared by all parameter sets
include!("api.rs");
include!("checked.rs");
