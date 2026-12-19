//! ML-KEM-768 public API tests.

mod common;
use cm_mlkem::ml_kem_768 as scheme;

const SET: &str = "ML-KEM-768";

#[path = "common/suite.rs"]
mod suite;
