//! SUBBYTES(), checked against the S-box's definition in FIPS 197 §5.1.1 for
//! every byte.

use crate::aes::sbox::sub_bytes;

/// a · b in GF(2^8), modulo x^8 + x^4 + x^3 + x + 1, one bit at a time (§4.2).
fn multiply(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 == 1 {
            product ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

/// SBOX(b) by its definition: the multiplicative inverse ({00} for {00}),
/// then the affine transformation with c = {63}.
fn sbox_by_definition(b: u8) -> u8 {
    let inverse = if b == 0 {
        0
    } else {
        (1..=255u8).find(|&x| multiply(b, x) == 1).unwrap()
    };
    let mut output = 0;
    for i in 0..8 {
        let bit = (inverse >> i)
            ^ (inverse >> ((i + 4) % 8))
            ^ (inverse >> ((i + 5) % 8))
            ^ (inverse >> ((i + 6) % 8))
            ^ (inverse >> ((i + 7) % 8))
            ^ (0x63 >> i);
        output |= (bit & 1) << i;
    }
    output
}

#[test]
fn sbox_matches_its_definition_for_every_byte() {
    // 16 bytes at a time, each at a different position
    for start in (0..256).step_by(16) {
        let mut bytes = [0u8; 16];
        for j in 0..16 {
            bytes[j] = (start + j) as u8;
        }
        sub_bytes(&mut bytes);
        for j in 0..16 {
            let b = (start + j) as u8;
            assert_eq!(bytes[j], sbox_by_definition(b), "SBOX({b:#04x})");
        }
    }
}

#[test]
fn sbox_examples() {
    // §5.1.1: SBOX({53}) = {ed}; and SBOX({00}) = {63}
    let mut bytes = [0u8; 16];
    bytes[5] = 0x53;
    sub_bytes(&mut bytes);
    assert_eq!(bytes[5], 0xed);
    assert_eq!(bytes[0], 0x63);
}
