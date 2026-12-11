//! SHA-256, SHA-512 and HMAC, checked against NIST's `.rsp` files in
//! `tests/data/`, and MGF1 against its definition.

use crate::sha2::compress::{Core, Sha256Core, Sha512Core};
use crate::sha2::hash::{Sha2, Sha256, Sha512, hmac, mgf1};
use crate::tests::rsp::read_cases;

// NIST's test files
const SHA256_SHORT: &str = include_str!("../data/SHA256ShortMsg.rsp");
const SHA256_LONG: &str = include_str!("../data/SHA256LongMsg.rsp");
const SHA512_SHORT: &str = include_str!("../data/SHA512ShortMsg.rsp");
const SHA512_LONG: &str = include_str!("../data/SHA512LongMsg.rsp");
const HMAC: &str = include_str!("../data/HMAC.rsp");

/// The digest of `message`, hashed in one piece or in pieces of 1, 2, 3, … bytes.
fn digest<C: Core>(message: &[u8], in_pieces: bool) -> [u8; 64] {
    let mut hash = Sha2::<C>::new();
    if in_pieces {
        let mut start = 0;
        let mut piece = 1;
        while start < message.len() {
            let end = usize::min(start + piece, message.len());
            hash.update(&message[start..end]);
            start = end;
            piece += 1;
        }
    } else {
        hash.update(message);
    }
    let mut out = [0u8; 64];
    hash.finalize(&mut out[..C::DIGEST]);
    out
}

/// Checks every case in `file`, in one piece and in pieces.
fn check_file<C: Core>(file: &str, expected_case_count: usize) {
    let cases = read_cases(file);
    assert_eq!(cases.len(), expected_case_count, "number of cases");
    for (number, case) in cases.iter().enumerate() {
        for in_pieces in [false, true] {
            assert_eq!(
                digest::<C>(&case.message, in_pieces)[..C::DIGEST],
                case.output[..],
                "case {number}, in pieces: {in_pieces}"
            );
        }
    }
}

#[test]
fn sha256() {
    check_file::<Sha256Core>(SHA256_SHORT, 65);
    check_file::<Sha256Core>(SHA256_LONG, 64);
}

#[test]
fn sha512() {
    check_file::<Sha512Core>(SHA512_SHORT, 129);
    check_file::<Sha512Core>(SHA512_LONG, 128);
}

/// HMAC.rsp tags are truncated to Tlen bytes, so compare that much.
fn check_hmac<C: Core>(section: &str, expected_case_count: usize) {
    let mut count = 0;
    for (number, case) in read_cases(HMAC).iter().enumerate() {
        if case.section != section {
            continue;
        }
        let mut mac = [0u8; 64];
        hmac::<C>(&case.key, &[&case.message], &mut mac[..C::DIGEST]);
        assert_eq!(mac[..case.output.len()], case.output[..], "case {number}");
        count += 1;
    }
    assert_eq!(count, expected_case_count);
}

#[test]
fn hmac_sha256() {
    // [L=32]: keys shorter and longer than a block
    check_hmac::<Sha256Core>("L=32", 225);
}

#[test]
fn hmac_sha512() {
    check_hmac::<Sha512Core>("L=64", 375);
}

#[test]
fn mgf1_matches_its_definition() {
    // T = Hash(seed ‖ I2OSP(0, 4)) ‖ Hash(seed ‖ I2OSP(1, 4)) ‖ …, cut to the length asked
    let seed = [0x42u8; 50];
    let mut expected = [0u8; 128];
    for counter in 0..4u32 {
        let mut hash = Sha256::new();
        hash.update(&seed);
        hash.update(&counter.to_be_bytes());
        hash.finalize(&mut expected[32 * counter as usize..32 * (counter as usize + 1)]);
    }
    for len in [1, 30, 32, 34, 64, 100] {
        let mut out = [0u8; 128];
        // The seed in two parts, as H_msg passes it
        mgf1::<Sha256Core>(&[&seed[..20], &seed[20..]], &mut out[..len]);
        assert_eq!(out[..len], expected[..len], "{len} bytes");
    }

    let mut expected = [0u8; 64];
    let mut hash = Sha512::new();
    hash.update(&seed);
    hash.update(&0u32.to_be_bytes());
    hash.finalize(&mut expected);
    let mut out = [0u8; 49];
    mgf1::<Sha512Core>(&[&seed], &mut out);
    assert_eq!(out[..], expected[..49]);
}
