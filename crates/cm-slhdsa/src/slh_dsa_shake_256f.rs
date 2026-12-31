//! SLH-DSA-SHAKE-256f (security category 5): fast signing, larger signatures.

use crate::dsa::params::{Params, SLH_DSA_SHAKE_256F};

// The parameter set this file uses
const PARAMS: Params = SLH_DSA_SHAKE_256F;

/// Verifying key length in bytes.
pub const VERIFYING_KEY_LEN: usize = 64;

/// Signing key length in bytes.
pub const SIGNING_KEY_LEN: usize = 128;

/// Signature length in bytes.
pub const SIGNATURE_LEN: usize = 49856;

// Types and functions, shared by all parameter sets
include!("api.rs");
include!("checked.rs");
