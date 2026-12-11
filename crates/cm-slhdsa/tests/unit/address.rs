//! ADRS (FIPS 205 Table 1 and §11.2), toInt and base_2b (§4.4), checked
//! against their definitions.

use crate::dsa::address::{Adrs, TREE};
use crate::dsa::convert::{base_2b, to_int};

#[test]
fn setters_write_the_words_of_table_1() {
    let mut adrs = Adrs::new();
    adrs.set_layer_address(0x0102_0304);
    adrs.set_tree_address(0x0506_0708_090a_0b0c);
    adrs.set_type_and_clear(0x0d0e_0f10);
    adrs.set_key_pair_address(0x1112_1314);
    adrs.set_chain_address(0x1516_1718);
    adrs.set_hash_address(0x191a_1b1c);
    #[rustfmt::skip]
    let expected = [
        0x01, 0x02, 0x03, 0x04,                                     // layer
        0, 0, 0, 0, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, // tree, 12 bytes
        0x0d, 0x0e, 0x0f, 0x10,                                     // type
        0x11, 0x12, 0x13, 0x14,                                     // key pair
        0x15, 0x16, 0x17, 0x18,                                     // chain
        0x19, 0x1a, 0x1b, 0x1c,                                     // hash
    ];
    assert_eq!(adrs.as_bytes(), &expected);
    assert_eq!(adrs.key_pair_address(), 0x1112_1314);
    assert_eq!(adrs.tree_index(), 0x191a_1b1c);

    // Tree height and index share the chain and hash words
    adrs.set_tree_height(7);
    adrs.set_tree_index(9);
    assert_eq!(adrs.as_bytes()[24..32], [0, 0, 0, 7, 0, 0, 0, 9]);

    // setTypeAndClear keeps the first 16 bytes and zeroes the last 12
    adrs.set_type_and_clear(TREE);
    assert_eq!(adrs.as_bytes()[..16], expected[..16]);
    assert_eq!(adrs.as_bytes()[16..20], [0, 0, 0, 2]);
    assert_eq!(adrs.as_bytes()[20..], [0; 12]);
}

#[test]
fn compressed_address_matches_section_11_2() {
    let mut adrs = Adrs::new();
    adrs.set_layer_address(0x0102_0304);
    adrs.set_tree_address(0x0506_0708_090a_0b0c);
    adrs.set_type_and_clear(0x0d0e_0f10);
    adrs.set_key_pair_address(0x1112_1314);
    adrs.set_chain_address(0x1516_1718);
    adrs.set_hash_address(0x191a_1b1c);
    // ADRSc = ADRS[3] ‖ ADRS[8:16] ‖ ADRS[19] ‖ ADRS[20:32]
    #[rustfmt::skip]
    let expected = [
        0x04,                                           // layer, 1 byte
        0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, // tree, 8 bytes
        0x10,                                           // type, 1 byte
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
    ];
    assert_eq!(adrs.compressed(), expected);
}

#[test]
fn to_int_reads_big_endian() {
    assert_eq!(to_int(&[]), 0);
    assert_eq!(to_int(&[0x12, 0x34]), 0x1234);
    assert_eq!(to_int(&[0xff; 8]), u64::MAX);
    assert_eq!(to_int(&[1, 2, 3, 4, 5, 6, 7]), 0x0001_0203_0405_0607);
}

#[test]
fn base_2b_matches_its_definition() {
    // Digit i is bits i·b to (i + 1)·b − 1 of X, most significant bit first
    let x: std::vec::Vec<u8> = (0..64u32).map(|i| (i * 37 + 11) as u8).collect();
    let bit = |index: usize| ((x[index / 8] >> (7 - index % 8)) & 1) as u32;
    for b in [4, 6, 8, 9, 12, 14] {
        let count = 8 * x.len() / b as usize;
        let mut digits = std::vec![0u32; count];
        base_2b(&x, b, &mut digits);
        for i in 0..count {
            let mut expected = 0;
            for j in 0..b as usize {
                expected = (expected << 1) | bit(i * b as usize + j);
            }
            assert_eq!(digits[i], expected, "b = {b}, digit {i}");
        }
    }
}
