//! Unit tests for the private parts, built into the library by `src/lib.rs`.
//! The public API is tested in `tests/aes_*_gcm.rs`.

mod aes; // the block cipher, against FIPS 197 and NIST's ACVP vectors
mod ghash; // multiplication in GF(2^128), and the length limits
mod params; // key sizes and rounds
mod sbox; // SubBytes, against the S-box's definition
mod secret; // constant-time comparison and wiping

// The test-data helpers and the JSON reader
#[path = "../common/data.rs"]
mod data;
#[path = "../common/json.rs"]
#[allow(dead_code)]
mod json;

pub use data::{hex, read_test_file};
