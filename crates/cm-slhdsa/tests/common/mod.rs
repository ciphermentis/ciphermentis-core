//! Helpers shared by the `slh_dsa_*.rs` test files.

// Each test file compiles its own copy of this module
#![allow(dead_code)]

pub mod data;
pub mod json;

use std::sync::OnceLock;

use cm_slhdsa::{CryptoRng, RngError};
pub use data::{hex, read_test_file};
use json::Json;

/// NIST's key-generation files: the FIPS205 revision and its newer tr1.
pub fn key_generation_files() -> &'static [Json; 2] {
    static FILES: OnceLock<[Json; 2]> = OnceLock::new();
    FILES.get_or_init(|| {
        [
            Json::parse(&read_test_file("SLH-DSA-keyGen-FIPS205.json")),
            Json::parse(&read_test_file("SLH-DSA-keyGen-FIPS205-tr1.json")),
        ]
    })
}

/// NIST's signing file, parsed once per test binary (it is 38 MB).
pub fn signature_generation_file() -> &'static Json {
    static FILE: OnceLock<Json> = OnceLock::new();
    FILE.get_or_init(|| Json::parse(&read_test_file("SLH-DSA-sigGen-FIPS205.json")))
}

/// NIST's verification file, parsed once per test binary (it is 31 MB).
pub fn signature_verification_file() -> &'static Json {
    static FILE: OnceLock<Json> = OnceLock::new();
    FILE.get_or_init(|| Json::parse(&read_test_file("SLH-DSA-sigVer-FIPS205.json")))
}

/// The test groups for one parameter set in a file.
pub fn test_groups<'a>(file: &'a Json, set: &str) -> Vec<&'a Json> {
    let mut groups = Vec::new();
    for group in file.get("testGroups").items() {
        if group.get("parameterSet").text() == set {
            groups.push(group);
        }
    }
    groups
}

/// The groups for one parameter set that use `interface`: "external" with
/// pure signing (the public API), or "internal" (M′ given directly). The
/// HashSLH-DSA ("preHash") groups are left out: it is not implemented.
pub fn interface_groups<'a>(file: &'a Json, set: &str, interface: &str) -> Vec<&'a Json> {
    let mut groups = test_groups(file, set);
    groups.retain(|group| {
        group.get("signatureInterface").text() == interface
            && group.get("preHash").text() != "preHash"
    });
    groups
}

/// The bytes of a hex field in a NIST test.
pub fn field(test: &Json, name: &str) -> Vec<u8> {
    hex(test.get(name).text())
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
