//! Helpers shared by the `ml_dsa_*.rs` test files.

// Each test file compiles its own copy of this module
#![allow(dead_code)]

pub mod data;
pub mod json;

use cm_mldsa::{CryptoRng, RngError};
use data::read_test_file;
use json::Json;

// NIST's ML-DSA test files, read at run time (the tr1 file is 18 MB)
pub const KEY_GENERATION_TESTS: &str = "ML-DSA-keyGen-FIPS204.json";
pub const SIGNATURE_VERIFICATION_TESTS: &str = "ML-DSA-sigVer-FIPS204.json";
// Both signing revisions: FIPS204, and the newer FIPS204-tr1
pub const SIGNATURE_GENERATION_TESTS: [&str; 2] = [
    "ML-DSA-sigGen-FIPS204.json",
    "ML-DSA-sigGen-FIPS204-tr1.json",
];

// Signatures on an empty message, which NIST's files lack, made with OpenSSL
pub const EMPTY_MESSAGE_TESTS: &str = "ML-DSA-empty-message.json";

/// The test groups for one parameter set in a file.
pub fn test_groups(file: &str, set: &str) -> Vec<Json> {
    let tests = Json::parse(&read_test_file(file));
    let mut groups = Vec::new();
    for group in tests.get("testGroups").items() {
        if group.get("parameterSet").text() == set {
            groups.push(group.clone());
        }
    }
    groups
}

/// Whether a group tests pure ML-DSA through the public (external) interface.
///
/// The other groups are HashML-DSA (not implemented) or the internal
/// interface (tested in the unit tests).
pub fn is_pure_external(group: &Json) -> bool {
    group.get("signatureInterface").text() == "external" && group.get("preHash").text() == "pure"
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
