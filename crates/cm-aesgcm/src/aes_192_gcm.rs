//! AES-192-GCM: AES with a 192-bit key, in Galois/Counter Mode.

use crate::aes::params::{AES_192, Params};

// The key size this file uses
const PARAMS: Params = AES_192;

/// Key length in bytes.
pub const KEY_LEN: usize = 24;

// Types and functions, shared by all key sizes
include!("api.rs");
