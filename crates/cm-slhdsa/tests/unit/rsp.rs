//! A reader for NIST's CAVP `.rsp` files: `[section]` headers, then cases as
//! lines of `Name = value`, each case ending with its expected output.

use std::string::String;
use std::vec::Vec;

use crate::tests::hex;

/// One test case.
pub struct Case {
    pub section: String, // the header above it without spaces, such as "L=32"
    pub key: Vec<u8>,    // HMAC only
    pub message: Vec<u8>,
    pub output: Vec<u8>, // MD, Output or Mac (truncated to Tlen for HMAC)
}

/// Reads every case in `file`.
pub fn read_cases(file: &str) -> Vec<Case> {
    let mut cases = Vec::new();
    let mut section = String::new();
    let mut key = Vec::new();
    let mut message = Vec::new();
    let mut message_bits = None;
    let mut key_bytes = None;

    for line in file.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            section = line.trim_matches(|c| c == '[' || c == ']').replace(' ', "");
            continue;
        }
        match line.split_once(" = ") {
            Some(("Len", value)) => message_bits = Some(value.parse::<usize>().unwrap()),
            Some(("Klen", value)) => key_bytes = Some(value.parse::<usize>().unwrap()),
            Some(("Key", value)) => key = hex(value),
            Some(("Msg", value)) => message = hex(value),
            // The expected output ends a case
            Some(("MD", value)) | Some(("Output", value)) | Some(("Mac", value)) => {
                // The empty message is written "Msg = 00", so cut to `Len`
                if let Some(bits) = message_bits {
                    assert_eq!(bits % 8, 0, "only whole-byte messages are tested");
                    message.truncate(bits / 8);
                }
                if let Some(bytes) = key_bytes {
                    assert_eq!(key.len(), bytes);
                }
                cases.push(Case {
                    section: section.clone(),
                    key,
                    message,
                    output: hex(value),
                });
                key = Vec::new();
                message = Vec::new();
                message_bits = None;
                key_bytes = None;
            }
            _ => {}
        }
    }
    cases
}
