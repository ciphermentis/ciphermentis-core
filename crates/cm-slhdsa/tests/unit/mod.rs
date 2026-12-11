//! Unit tests for the private parts, built into the library by `src/lib.rs`.
//! The public API is tested in `tests/slh_dsa_*.rs`.

mod acvp; // NIST's internal-interface vectors
mod address; // ADRS, toInt and base_2b
mod hashes; // PRF, F, H and Tℓ, against FIPS 205 §11
mod params; // parameters and sizes
mod rsp; // the reader for NIST's .rsp files
mod secret; // constant-time comparison and wiping
mod sha2; // SHA-256, SHA-512 and HMAC, against NIST's files; MGF1
mod sha3; // SHAKE256, against NIST's files

// The test-data helpers and the JSON reader the integration tests use
#[path = "../common/data.rs"]
mod data;
#[path = "../common/json.rs"]
#[allow(dead_code)]
mod json;

pub use data::{hex, read_test_file};
