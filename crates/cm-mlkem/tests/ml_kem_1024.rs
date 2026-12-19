//! ML-KEM-1024 public API tests.

mod common;
use cm_mlkem::ml_kem_1024 as scheme;

const SET: &str = "ML-KEM-1024";

#[path = "common/suite.rs"]
mod suite;
