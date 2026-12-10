//! Reading NIST's test data: hex fields.

// Spelled out because the unit tests in tests/unit/ also use this file, without the std prelude
use std::vec::Vec;

/// Hex text to bytes.
pub fn hex(text: &str) -> Vec<u8> {
    let digits = text.as_bytes();
    assert!(digits.len() % 2 == 0, "hex text has an odd length");
    let mut bytes = Vec::new();
    let mut i = 0;
    while i < digits.len() {
        bytes.push(hex_digit(digits[i]) * 16 + hex_digit(digits[i + 1]));
        i += 2;
    }
    bytes
}

/// One hex digit to its value.
fn hex_digit(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        b'A'..=b'F' => digit - b'A' + 10,
        _ => panic!("not a hex digit: {}", digit as char),
    }
}
