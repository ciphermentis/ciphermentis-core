//! Helpers shared by the `ml_kem_*.rs` test files.

// Each test file compiles its own copy of this module
#![allow(dead_code)]

pub mod data;
pub mod json;

use cm_mlkem::{CryptoRng, RngError};
pub use data::hex;
use json::Json;

// NIST's ML-KEM test files
pub const KEY_GENERATION_TESTS: &str = include_str!("../data/ML-KEM-keyGen-FIPS203.json");
// Both test revisions: FIPS203, and the newer FIPS203-tr1
pub const ENCAPSULATION_DECAPSULATION_TESTS: [&str; 2] = [
    include_str!("../data/ML-KEM-encapDecap-FIPS203.json"),
    include_str!("../data/ML-KEM-encapDecap-FIPS203-tr1.json"),
];

/// The test groups for one parameter set and function, from both
/// encapsulation-decapsulation files.
pub fn encapsulation_decapsulation_groups(set: &str, function: &str) -> Vec<Json> {
    let mut groups = Vec::new();
    for text in ENCAPSULATION_DECAPSULATION_TESTS {
        let file = Json::parse(text);
        for group in file.get("testGroups").items() {
            if group.get("parameterSet").text() == set && group.get("function").text() == function {
                groups.push(group.clone());
            }
        }
    }
    groups
}

/// Hands out fixed bytes as "random" ones, to replay NIST's test inputs.
pub struct ReplayRng {
    bytes: Vec<u8>,
    position: usize,
}

impl ReplayRng {
    pub fn new(bytes: Vec<u8>) -> ReplayRng {
        ReplayRng { bytes, position: 0 }
    }

    /// Whether every byte was handed out.
    pub fn is_used_up(&self) -> bool {
        self.position == self.bytes.len()
    }
}

impl CryptoRng for ReplayRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        let end = self.position + dest.len();
        dest.copy_from_slice(&self.bytes[self.position..end]);
        self.position = end;
        Ok(())
    }
}

/// A repeatable generator for tests (SplitMix64). Not secure.
pub struct TestRng(u64);

impl TestRng {
    pub fn new(seed: u64) -> TestRng {
        TestRng(seed)
    }
}

impl CryptoRng for TestRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        for byte in dest {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *byte = (z ^ (z >> 31)) as u8;
        }
        Ok(())
    }
}

/// A generator that fails after writing part of the requested buffer.
pub struct FailingRng;

impl CryptoRng for FailingRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        let partial = dest.len() / 2;
        dest[..partial].fill(0xa5);
        Err(RngError)
    }
}

/// A generator that works `successes` times, then fails.
pub struct FailsLaterRng {
    successes: usize,
}

impl FailsLaterRng {
    pub fn new(successes: usize) -> FailsLaterRng {
        FailsLaterRng { successes }
    }
}

impl CryptoRng for FailsLaterRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        if self.successes == 0 {
            return Err(RngError);
        }
        self.successes -= 1;
        dest.fill(1);
        Ok(())
    }
}
