//! Multiplication in GF(2^128) and the GCM length limits, checked against
//! SP 800-38D.

use crate::gcm::ghash::multiply;

/// Algorithm 1 exactly as written, with branches: a slow reference.
fn multiply_as_written(x: u128, y: u128) -> u128 {
    let r: u128 = 0xe1 << 120;
    let mut z = 0;
    let mut v = y;
    for i in 0..128 {
        if (x >> (127 - i)) & 1 == 1 {
            z ^= v;
        }
        if v & 1 == 0 {
            v >>= 1;
        } else {
            v = (v >> 1) ^ r;
        }
    }
    z
}

/// A repeatable pseudorandom block.
fn block(seed: u64) -> u128 {
    let mut state = seed;
    let mut next = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        state
    };
    (next() as u128) << 64 | next() as u128
}

#[test]
fn multiply_matches_algorithm_1() {
    let edges = [0, 1, 1 << 127, u128::MAX, 0xe1 << 120];
    for x in edges {
        for y in edges {
            assert_eq!(multiply(x, y), multiply_as_written(x, y), "{x:#x} • {y:#x}");
        }
    }
    for seed in 0..1000 {
        let (x, y) = (block(2 * seed), block(2 * seed + 1));
        assert_eq!(multiply(x, y), multiply_as_written(x, y), "seed {seed}");
    }
}

#[test]
fn multiplication_behaves_like_a_field() {
    // The block 1 ‖ 0^127 is the polynomial 1 (§6.3: x0 is the constant term)
    let one = 1u128 << 127;
    for seed in 0..100 {
        let (x, y, z) = (block(3 * seed), block(3 * seed + 1), block(3 * seed + 2));
        assert_eq!(multiply(x, one), x);
        assert_eq!(multiply(x, y), multiply(y, x));
        assert_eq!(multiply(x, y ^ z), multiply(x, y) ^ multiply(x, z));
        assert_eq!(multiply(multiply(x, y), z), multiply(x, multiply(y, z)));
    }
}

// The limits are larger than a 32-bit usize
#[cfg(target_pointer_width = "64")]
#[test]
fn length_limits_match_section_5_2_1_1() {
    use crate::gcm::aes_gcm::lengths_are_supported;

    // len(P) ≤ 2^39 − 256 bits and len(A) ≤ 2^64 − 1 bits, in whole bytes
    let max_text = (1 << 36) - 32;
    let max_aad = (1 << 61) - 1;
    assert!(lengths_are_supported(0, 0));
    assert!(lengths_are_supported(max_aad, max_text));
    assert!(!lengths_are_supported(0, max_text + 1));
    assert!(!lengths_are_supported(max_aad + 1, 0));
}
