//! Unit tests for the private parts, built into the library by `src/lib.rs`.
//! The public API is tested in `tests/ml_*.rs`.

mod kem; // key checks
mod math; // field, NTT, encoding and sampling
mod params; // sizes
mod secret; // constant-time helpers and wiping
mod sha3; // SHA-3 and SHAKE, against NIST's files

// The hex reader the integration tests use
#[path = "../common/data.rs"]
mod data;

pub use data::hex;
