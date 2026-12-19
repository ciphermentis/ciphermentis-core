//! Unit tests for the private parts, built into the library by `src/lib.rs`.
//! The public API is tested in `tests/slh_dsa_*.rs`.

mod address; // ADRS, toInt and base_2b
mod hashes; // PRF, F, H and Tℓ, against FIPS 205 §11
mod params; // parameters and sizes
mod rsp; // the reader for NIST's .rsp files
mod secret; // constant-time comparison and wiping
mod sha2; // SHA-256, SHA-512 and HMAC, against NIST's files; MGF1
mod sha3; // SHAKE256, against NIST's files

// Unit tests need only the hex decoder.
#[allow(dead_code)]
#[path = "../common/data.rs"]
mod data;

pub use data::hex;
