//! Unit tests for the private parts, built into the library by `src/lib.rs`.
//! The public API is tested in `tests/ml_*.rs`.

mod keys; // the range of s1 and s2 in an imported signing key
mod math; // field, NTT, packing, rounding and sampling
mod params; // sizes
mod secret; // constant-time comparison and wiping
mod sha3; // SHAKE, against NIST's files
mod sign; // the signing loop's attempt limit and check on c·t0
mod verify; // the verifier's limit on z

// Unit tests need only the hex decoder.
#[allow(dead_code)]
#[path = "../common/data.rs"]
mod data;

pub use data::hex;
