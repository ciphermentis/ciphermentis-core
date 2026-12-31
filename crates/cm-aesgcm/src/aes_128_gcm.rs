//! AES-128-GCM: AES with a 128-bit key, in Galois/Counter Mode.

use crate::aes::params::{AES_128, Params};

// The key size this file uses
const PARAMS: Params = AES_128;

/// Key length in bytes.
pub const KEY_LEN: usize = 16;

// Types and functions, shared by all key sizes
include!("api.rs");
