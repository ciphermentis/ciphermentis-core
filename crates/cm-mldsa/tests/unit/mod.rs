//! Unit tests for the private parts, built into the library by `src/lib.rs`.
//! The public API is tested in `tests/ml_*.rs`.

mod acvp; // NIST's internal-interface and external-μ vectors
mod math; // field, NTT, packing, rounding and sampling
mod params; // sizes
mod secret; // constant-time comparison and wiping
mod sha3; // SHAKE, against NIST's files
mod sign; // the signing loop's attempt limit

// The test-data helpers and the JSON reader the integration tests use
#[path = "../common/data.rs"]
mod data;
#[path = "../common/json.rs"]
#[allow(dead_code)]
mod json;

pub use data::{hex, read_test_file};
