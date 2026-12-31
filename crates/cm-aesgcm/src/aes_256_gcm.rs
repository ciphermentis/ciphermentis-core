//! AES-256-GCM: AES with a 256-bit key, in Galois/Counter Mode.

use crate::aes::params::{AES_256, Params};

// The key size this file uses
const PARAMS: Params = AES_256;

/// Key length in bytes.
pub const KEY_LEN: usize = 32;

// Types and functions, shared by all key sizes
include!("api.rs");
