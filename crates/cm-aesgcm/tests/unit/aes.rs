//! The AES block cipher, checked against FIPS 197's examples and NIST's ACVP
//! vectors.

use crate::aes::cipher::{RoundKeys, encrypt_block};
use crate::aes::params::{AES_128, AES_192, AES_256};
use crate::tests::json::Json;
use crate::tests::{hex, read_test_file};

/// Encrypts the 16-byte `block` under `key`, picking the key size from its length.
fn encrypt(key: &[u8], block: &[u8]) -> [u8; 16] {
    let p = match key.len() {
        16 => AES_128,
        24 => AES_192,
        32 => AES_256,
        _ => panic!("no AES key is {} bytes", key.len()),
    };
    let mut output = [0u8; 16];
    output.copy_from_slice(block);
    encrypt_block(&RoundKeys::new(p, key), &mut output);
    output
}

#[test]
fn fips_197_examples() {
    // Appendix B, the cipher example
    assert_eq!(
        encrypt(
            &hex("2b7e151628aed2a6abf7158809cf4f3c"),
            &hex("3243f6a8885a308d313198a2e0370734")
        )[..],
        hex("3925841d02dc09fbdc118597196a0b32")[..]
    );

    // The example vectors of the original FIPS 197 (2001), Appendix C, which
    // the 2023 update moved to NIST's website
    let plaintext = hex("00112233445566778899aabbccddeeff");
    let examples = [
        (
            "000102030405060708090a0b0c0d0e0f",
            "69c4e0d86a7b0430d8cdb78070b4c55a",
        ),
        (
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "dda97ca4864cdfe06eaf70a0ec0d7191",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "8ea2b7ca516745bfeafc49904b496089",
        ),
    ];
    for (key, ciphertext) in examples {
        assert_eq!(
            encrypt(&hex(key), &plaintext)[..],
            hex(ciphertext)[..],
            "key {key}"
        );
    }
}

#[test]
fn acvp_vectors() {
    let file = Json::parse(&read_test_file("ACVP-AES-ECB-1.0.json"));
    let mut count = 0;
    for group in file.get("testGroups").items() {
        // The Monte Carlo groups chain thousands of encryptions; the others
        // give pairs of plaintext and ciphertext, in either direction
        if group.get("testType").text() != "AFT" {
            continue;
        }
        for test in group.get("tests").items() {
            let id = test.get("tcId").number();
            let key = hex(test.get("key").text());
            let plaintext = hex(test.get("pt").text());
            let ciphertext = hex(test.get("ct").text());
            // The multi-block (MMT) tests encrypt each block on its own
            for (block, expected) in plaintext.chunks(16).zip(ciphertext.chunks(16)) {
                assert_eq!(encrypt(&key, block)[..], expected[..], "test {id}");
            }
            count += 1;
        }
    }
    // Known-answer tests both ways for the three key sizes, and 60 multi-block tests
    assert_eq!(count, 2 * 1039 + 60);
}
