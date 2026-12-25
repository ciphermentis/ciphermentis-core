//! Field, NTT, encoding and sampling, checked against their definitions.

use crate::math::encode::{byte_decode, byte_encode, compress, decompress, is_reduced_12};
use crate::math::field::{Q, add, divide_by_q, mul, reduce, sub};
use crate::math::ntt::{GAMMAS, ZETAS, multiply, ntt, ntt_inverse};
use crate::math::poly::{Poly, ZERO};
use crate::math::sample::{sample_ntt, sample_poly_cbd};

const Q32: u32 = Q as u32;

/// A repeatable pseudorandom polynomial with numbers below `bound`.
fn pseudorandom_poly(seed: u64, bound: u32) -> Poly {
    let mut state = seed;
    let mut f = ZERO;
    for i in 0..256 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        f[i] = ((state >> 33) as u32 % bound) as u16;
    }
    f
}

/// x^e mod q.
fn power_mod_q(x: u32, e: u32) -> u32 {
    let mut result = 1;
    for _ in 0..e {
        result = result * x % Q32;
    }
    result
}

/// The 7 bits of `i` in reverse order.
fn bit_reverse_7(i: u32) -> u32 {
    let mut reversed = 0;
    for bit in 0..7 {
        reversed |= ((i >> bit) & 1) << (6 - bit);
    }
    reversed
}

#[test]
fn reduce_and_divide_by_q_match_hardware_division() {
    // Every input below 2²⁴
    for x in 0..1u32 << 24 {
        assert_eq!(reduce(x) as u32, x % Q32, "reduce({x})");
        assert_eq!(divide_by_q(x), x / Q32, "divide_by_q({x})");
    }
    // The largest inputs
    for x in u32::MAX - 1_000_000..=u32::MAX {
        assert_eq!(reduce(x) as u32, x % Q32, "reduce({x})");
        assert_eq!(divide_by_q(x), x / Q32, "divide_by_q({x})");
    }
}

#[test]
fn add_sub_mul_match_their_definitions() {
    let mut a = 0;
    while a < Q {
        for b in 0..Q {
            let a32 = a as u32;
            let b32 = b as u32;
            assert_eq!(add(a, b) as u32, (a32 + b32) % Q32);
            assert_eq!(sub(a, b) as u32, (a32 + Q32 - b32) % Q32);
            assert_eq!(mul(a, b) as u32, a32 * b32 % Q32);
        }
        a += 7;
    }
}

#[test]
fn ntt_tables_match_their_definitions() {
    for i in 0..128 {
        let r = bit_reverse_7(i as u32);
        assert_eq!(ZETAS[i] as u32, power_mod_q(17, r), "ZETAS[{i}]");
        assert_eq!(GAMMAS[i] as u32, power_mod_q(17, 2 * r + 1), "GAMMAS[{i}]");
    }
}

#[test]
fn ntt_round_trips() {
    for seed in 0..50 {
        let f = pseudorandom_poly(seed, Q32);
        let mut g = f;
        ntt(&mut g);
        ntt_inverse(&mut g);
        assert_eq!(g, f);
    }
}

#[test]
fn ntt_multiplication_is_negacyclic_convolution() {
    for seed in 0..10 {
        let a = pseudorandom_poly(2 * seed, Q32);
        let b = pseudorandom_poly(2 * seed + 1, Q32);

        // Slow multiplication modulo X²⁵⁶ + 1
        let mut sums = [0i64; 256];
        for i in 0..256 {
            for j in 0..256 {
                let term = a[i] as i64 * b[j] as i64;
                if i + j < 256 {
                    sums[i + j] += term;
                } else {
                    sums[i + j - 256] -= term;
                }
            }
        }
        let mut expected = ZERO;
        for i in 0..256 {
            expected[i] = sums[i].rem_euclid(Q as i64) as u16;
        }

        // Fast multiplication with the NTT
        let mut a_hat = a;
        let mut b_hat = b;
        ntt(&mut a_hat);
        ntt(&mut b_hat);
        let mut product = multiply(&a_hat, &b_hat);
        ntt_inverse(&mut product);
        assert_eq!(product, expected);
    }
}

#[test]
fn compress_and_decompress_match_their_definitions() {
    for d in 1..=11 {
        for x in 0..Q32 {
            // round(2ᵈ·x / q) mod 2ᵈ
            let expected = ((x << (d + 1)) + Q32) / (2 * Q32) % (1 << d);
            assert_eq!(compress(d, x as u16) as u32, expected, "Compress_{d}({x})");
        }
        for y in 0..1u32 << d {
            // round(q·y / 2ᵈ)
            let expected = (2 * Q32 * y + (1 << d)) / (1 << (d + 1));
            assert_eq!(
                decompress(d, y as u16) as u32,
                expected,
                "Decompress_{d}({y})"
            );
        }
    }
}

#[test]
fn byte_encode_round_trips() {
    for d in 1..=12 {
        let bound = if d == 12 { Q32 } else { 1 << d };
        let f = pseudorandom_poly(d as u64, bound);
        let mut bytes = [0u8; 384];
        byte_encode(d, &f, &mut bytes[..32 * d]);
        let mut g = ZERO;
        byte_decode(d, &bytes[..32 * d], &mut g);
        assert_eq!(g, f, "d = {d}");
    }
}

#[test]
fn modulus_check_matches_its_definition() {
    // Valid exactly when decode-then-encode gives the same bytes
    for seed in 0..200u64 {
        // Random bytes
        let mut bytes = [0u8; 384];
        let mut state = seed;
        for i in 0..384 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            bytes[i] = (state >> 56) as u8;
        }
        // Half the time, start from valid bytes instead
        if seed % 2 == 0 {
            let f = pseudorandom_poly(seed, Q32);
            byte_encode(12, &f, &mut bytes);
            bytes[(seed as usize * 37) % 384] ^= (seed % 7) as u8;
        }
        let mut decoded = ZERO;
        byte_decode(12, &bytes, &mut decoded);
        let mut encoded_again = [0u8; 384];
        byte_encode(12, &decoded, &mut encoded_again);
        assert_eq!(is_reduced_12(&bytes), encoded_again == bytes, "seed {seed}");
    }
}

#[test]
fn modulus_check_is_exact_for_every_number() {
    // Every 12-bit number, in both halves of the first and the last pair
    for i in [0, 1, 254, 255] {
        for number in 0..4096 {
            let mut f = ZERO;
            f[i] = number;
            let mut bytes = [0u8; 384];
            byte_encode(12, &f, &mut bytes);
            assert_eq!(is_reduced_12(&bytes), number < Q, "f[{i}] = {number}");
        }
    }
}

#[test]
fn samplers_stay_in_range() {
    // SampleNTT: every number below q
    let rho = [7u8; 32];
    for i in 0..4 {
        for j in 0..4 {
            let a = sample_ntt(&rho, j, i);
            for coefficient in a {
                assert!(coefficient < Q);
            }
        }
    }
    // SamplePolyCBD: every number between −η and η (mod q)
    for eta in 2..=3 {
        let bytes = [0xa5u8; 64 * 3];
        let f = sample_poly_cbd(eta, &bytes[..64 * eta]);
        for coefficient in f {
            assert!(coefficient as usize <= eta || coefficient as usize >= Q as usize - eta);
        }
    }
}
