//! Helpers shared by the `aes_*_gcm.rs` test files.

// Each test file compiles its own copy of this module
#![allow(dead_code)]

pub mod data;

use cm_aesgcm::{CryptoRng, RngError};
pub use data::hex;

/// One test case from NIST's CAVP GCM files.
pub struct GcmCase {
    pub name: String, // the section and count, for messages
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    pub aad: Vec<u8>,
    pub plaintext: Option<Vec<u8>>, // None where decryption must fail
    pub ciphertext: Vec<u8>,
    pub tag: Vec<u8>,
}

/// Reads the cases with 96-bit IVs and 128-bit tags, the lengths this crate
/// supports, from a CAVP GCM file: `[Name = value]` section headers, then
/// cases as lines of `Name = value`, separated by blank lines. A decryption
/// case that must fail has the line `FAIL` instead of `PT`.
pub fn gcm_cases(file: &str) -> Vec<GcmCase> {
    let mut cases = Vec::new();
    let mut section = String::new();
    let (mut iv_bits, mut tag_bits) = (0, 0);
    let mut fields: Vec<(String, String)> = Vec::new();

    // A blank line after the last case ends it too
    for line in file.lines().chain(std::iter::once("")) {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            let header = line.trim_matches(|c| c == '[' || c == ']');
            let (name, value) = header.split_once('=').unwrap();
            match name.trim() {
                "Keylen" => section.clear(),
                "IVlen" => iv_bits = value.trim().parse().unwrap(),
                "Taglen" => tag_bits = value.trim().parse().unwrap(),
                _ => {}
            }
            section.push_str(&header.replace(' ', ""));
            section.push(' ');
        } else if line == "FAIL" {
            fields.push(("FAIL".to_string(), String::new()));
        } else if let Some((name, value)) = line.split_once('=') {
            fields.push((name.trim().to_string(), value.trim().to_string()));
        } else if line.is_empty() && !fields.is_empty() {
            if iv_bits == 96 && tag_bits == 128 {
                cases.push(case_from_fields(&section, &fields));
            }
            fields.clear();
        }
    }
    cases
}

/// Builds a case from its `Name = value` fields.
fn case_from_fields(section: &str, fields: &[(String, String)]) -> GcmCase {
    let get = |name: &str| -> Option<Vec<u8>> {
        fields
            .iter()
            .find(|field| field.0 == name)
            .map(|field| hex(&field.1))
    };
    let count = fields.iter().find(|field| field.0 == "Count").unwrap();
    let fails = fields.iter().any(|field| field.0 == "FAIL");
    GcmCase {
        name: format!("{section}Count = {}", count.1),
        key: get("Key").unwrap(),
        iv: get("IV").unwrap(),
        aad: get("AAD").unwrap(),
        plaintext: if fails { None } else { get("PT") },
        ciphertext: get("CT").unwrap(),
        tag: get("Tag").unwrap(),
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
