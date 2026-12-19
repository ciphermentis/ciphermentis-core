//! ML-KEM-512 public API tests.

mod common;
use cm_mlkem::ml_kem_512 as scheme;

const SET: &str = "ML-KEM-512";

#[path = "common/suite.rs"]
mod suite;
