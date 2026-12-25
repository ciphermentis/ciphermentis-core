//! Field, NTT, packing, rounding and sampling, checked against their definitions.

use crate::dsa::params::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
use crate::math::field::{Q, add, centered_abs, mul, reduce, sub};
use crate::math::ntt::{ZETAS, multiply, ntt, ntt_inverse};
use crate::math::pack::{
    bit_length, bit_pack, bit_unpack, hint_bit_pack, hint_bit_unpack, simple_bit_pack,
    simple_bit_unpack,
};
use crate::math::poly::{Poly, ZERO, norm_at_least};
use crate::math::rounding::{decompose, high_bits, make_hint, power2round, use_hint};
use crate::math::sample::{
    coeff_from_half_byte, expand_mask, rej_bounded_poly, rej_ntt_poly, sample_in_ball,
};

/// The two values of γ₂.
const GAMMA2_VALUES: [u32; 2] = [(Q - 1) / 88, (Q - 1) / 32];

/// A repeatable pseudorandom number generator (a 64-bit LCG).
struct Numbers(u64);

impl Numbers {
    /// The next number below `bound`.
    fn below(&mut self, bound: u32) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 32) % bound as u64) as u32
    }
}

/// A repeatable pseudorandom polynomial with numbers below `bound`.
fn pseudorandom_poly(seed: u64, bound: u32) -> Poly {
    let mut numbers = Numbers(seed);
    let mut f = ZERO;
    for i in 0..256 {
        f[i] = numbers.below(bound);
    }
    f
}

/// x mod± m: the representative in (−m/2, m/2].
fn centered(x: i64, m: i64) -> i64 {
    let r = x.rem_euclid(m);
    if r > m / 2 { r - m } else { r }
}

/// x as a number mod q in [0, q).
fn to_field(x: i64) -> u32 {
    x.rem_euclid(Q as i64) as u32
}

/// x^e mod q.
fn power_mod_q(x: u64, e: u32) -> u64 {
    let mut result = 1;
    for _ in 0..e {
        result = result * x % Q as u64;
    }
    result
}

/// The 8 bits of i in reverse order.
fn bit_reverse_8(i: u32) -> u32 {
    (i as u8).reverse_bits() as u32
}

#[test]
fn reduce_matches_hardware_division() {
    let q = Q as u64;
    let edges = [
        0,
        1,
        q - 1,
        q,
        q + 1,
        2 * q - 1,
        2 * q,
        (q - 1) * (q - 1),
        u32::MAX as u64,
        u64::MAX - 1,
        u64::MAX,
    ];
    for x in edges {
        assert_eq!(reduce(x) as u64, x % q, "x = {x}");
    }
    let mut numbers = Numbers(1);
    for _ in 0..100_000 {
        let x = (numbers.below(u32::MAX) as u64) << 32 | numbers.below(u32::MAX) as u64;
        assert_eq!(reduce(x) as u64, x % q, "x = {x}");
    }
}

#[test]
fn add_sub_mul_and_size_match_their_definitions() {
    let q = Q as u64;
    let mut numbers = Numbers(2);
    let mut pairs = std::vec![(0, 0), (0, Q - 1), (Q - 1, 0), (Q - 1, Q - 1), (1, Q - 1)];
    for _ in 0..100_000 {
        pairs.push((numbers.below(Q), numbers.below(Q)));
    }
    for (a, b) in pairs {
        assert_eq!(add(a, b) as u64, (a as u64 + b as u64) % q, "{a} + {b}");
        assert_eq!(sub(a, b) as u64, (a as u64 + q - b as u64) % q, "{a} − {b}");
        assert_eq!(mul(a, b) as u64, a as u64 * b as u64 % q, "{a} · {b}");
        assert_eq!(
            centered_abs(a) as i64,
            centered(a as i64, Q as i64).abs(),
            "|{a}|"
        );
    }
}

#[test]
fn norm_check_matches_its_definition() {
    let bound = 1000;
    let mut polys = [ZERO; 2];
    assert_eq!(norm_at_least(&polys, bound), 0);
    polys[1][255] = bound - 1;
    assert_eq!(norm_at_least(&polys, bound), 0);
    polys[1][255] = Q - (bound - 1);
    assert_eq!(norm_at_least(&polys, bound), 0);
    polys[1][255] = bound;
    assert_eq!(norm_at_least(&polys, bound), 1);
    polys[1][255] = Q - bound;
    assert_eq!(norm_at_least(&polys, bound), 1);
}

#[test]
fn ntt_table_matches_its_definition() {
    for i in 0..256 {
        assert_eq!(
            ZETAS[i] as u64,
            power_mod_q(1753, bit_reverse_8(i as u32)),
            "ζ[{i}]"
        );
    }
}

#[test]
fn ntt_round_trips() {
    for seed in 0..10 {
        let f = pseudorandom_poly(seed, Q);
        let mut g = f;
        ntt(&mut g);
        assert_ne!(g, f);
        ntt_inverse(&mut g);
        assert_eq!(g, f, "seed {seed}");
    }
}

#[test]
fn ntt_multiplication_is_negacyclic_convolution() {
    for seed in 0..3 {
        let f = pseudorandom_poly(2 * seed, Q);
        let g = pseudorandom_poly(2 * seed + 1, Q);

        // Schoolbook product mod x²⁵⁶ + 1
        let mut expected = [0i64; 256];
        for i in 0..256 {
            for j in 0..256 {
                let term = f[i] as i64 * g[j] as i64 % Q as i64;
                if i + j < 256 {
                    expected[i + j] += term;
                } else {
                    expected[i + j - 256] -= term;
                }
            }
        }

        let mut f_hat = f;
        let mut g_hat = g;
        ntt(&mut f_hat);
        ntt(&mut g_hat);
        let mut product = multiply(&f_hat, &g_hat);
        ntt_inverse(&mut product);
        for i in 0..256 {
            assert_eq!(product[i], to_field(expected[i]), "seed {seed}, number {i}");
        }
    }
}

#[test]
fn power2round_matches_its_definition_for_every_number() {
    for r in 0..Q {
        let (r1, r0) = power2round(r);
        // r0 = r mod± 2¹³, r1 = (r − r0) / 2¹³
        let expected_r0 = centered(r as i64, 1 << 13);
        assert_eq!(r0, to_field(expected_r0), "r = {r}");
        assert_eq!(r1 as i64, (r as i64 - expected_r0) >> 13, "r = {r}");
    }
}

#[test]
fn decompose_matches_its_definition_for_every_number() {
    for gamma2 in GAMMA2_VALUES {
        let alpha = 2 * gamma2 as i64;
        for r in 0..Q {
            // Algorithm 36, step by step
            let mut r0 = centered(r as i64, alpha);
            let r1 = if r as i64 - r0 == Q as i64 - 1 {
                r0 -= 1;
                0
            } else {
                (r as i64 - r0) / alpha
            };
            assert_eq!(
                decompose(r, gamma2),
                (r1 as u32, to_field(r0)),
                "γ₂ = {gamma2}, r = {r}"
            );
        }
    }
}

#[test]
fn use_hint_matches_its_definition_for_every_number() {
    for gamma2 in GAMMA2_VALUES {
        let m = (Q - 1) / (2 * gamma2);
        for r in 0..Q {
            // Algorithm 40: a hint moves r1 up if r0 > 0, and down if r0 ≤ 0
            let (r1, r0) = decompose(r, gamma2);
            let moved = if centered(r0 as i64, Q as i64) > 0 {
                (r1 + 1) % m
            } else {
                (r1 + m - 1) % m
            };
            assert_eq!(use_hint(0, r, gamma2), r1, "γ₂ = {gamma2}, r = {r}");
            assert_eq!(use_hint(1, r, gamma2), moved, "γ₂ = {gamma2}, r = {r}");
        }
    }
}

#[test]
fn hints_recover_the_high_bits() {
    let mut numbers = Numbers(3);
    for gamma2 in GAMMA2_VALUES {
        for _ in 0..200_000 {
            // Any r, and z with |z| ≤ γ₂
            let r = numbers.below(Q);
            let z = to_field(numbers.below(2 * gamma2 + 1) as i64 - gamma2 as i64);
            let h = make_hint(z, r, gamma2);
            assert_eq!(
                use_hint(h, r, gamma2),
                high_bits(add(r, z), gamma2),
                "γ₂ = {gamma2}, r = {r}, z = {z}"
            );
        }
    }
}

#[test]
fn packing_round_trips() {
    // t1: 10 bits, every pattern valid
    let t1 = pseudorandom_poly(4, 1024);
    let mut bytes = [0u8; 320];
    simple_bit_pack(&t1, 1023, &mut bytes);
    let mut unpacked = ZERO;
    simple_bit_unpack(&bytes, 1023, &mut unpacked);
    assert_eq!(unpacked, t1);

    // s1 and s2 (η = 2, 4), t0, and z (γ₁ = 2¹⁷, 2¹⁹)
    let ranges = [
        (2, 2),
        (4, 4),
        (4095, 4096),
        ((1 << 17) - 1, 1 << 17),
        ((1 << 19) - 1, 1 << 19),
    ];
    for (a, b) in ranges {
        // Numbers in [−a, b]
        let mut w = pseudorandom_poly(5, a + b + 1);
        for i in 0..256 {
            w[i] = to_field(w[i] as i64 - a as i64);
        }
        w[0] = to_field(-(a as i64));
        w[1] = b;
        let mut bytes = [0u8; 640];
        let len = 32 * bit_length(a + b) as usize;
        bit_pack(&w, a, b, &mut bytes[..len]);
        let mut unpacked = ZERO;
        assert!(bit_unpack(&bytes[..len], a, b, &mut unpacked));
        assert_eq!(unpacked, w, "range [−{a}, {b}]");
    }
}

#[test]
fn unpacking_flags_numbers_out_of_range() {
    for eta in [2, 4] {
        let len = 32 * bit_length(2 * eta) as usize;
        let mut bytes = [0u8; 128];
        let mut w = ZERO;
        assert!(bit_unpack(&bytes[..len], eta, eta, &mut w));
        // A packed number of 2η + 1, the smallest that is too big
        bytes[0] = (2 * eta + 1) as u8;
        assert!(!bit_unpack(&bytes[..len], eta, eta, &mut w), "η = {eta}");
    }
}

#[test]
fn hint_packing_round_trips_and_rejects_malformed_input() {
    let omega = 80;
    let mut h = [ZERO; 4];
    h[0][3] = 1;
    h[0][200] = 1;
    h[2][0] = 1;
    h[3][255] = 1;
    let mut bytes = [0u8; 84];
    hint_bit_pack(&h, omega, &mut bytes);
    let mut unpacked = [ZERO; 4];
    assert!(hint_bit_unpack(&bytes, omega, &mut unpacked));
    assert_eq!(unpacked, h);

    // Positions out of order
    let mut bad = bytes;
    bad.swap(0, 1);
    assert!(!hint_bit_unpack(&bad, omega, &mut unpacked));
    // A position listed twice
    let mut bad = bytes;
    bad[1] = bad[0];
    assert!(!hint_bit_unpack(&bad, omega, &mut unpacked));
    // An end past ω
    let mut bad = bytes;
    bad[omega + 3] = omega as u8 + 1;
    assert!(!hint_bit_unpack(&bad, omega, &mut unpacked));
    // An end before the previous one
    let mut bad = bytes;
    bad[omega + 1] = 1;
    assert!(!hint_bit_unpack(&bad, omega, &mut unpacked));
    // A nonzero unused position
    let mut bad = bytes;
    bad[omega - 1] = 1;
    assert!(!hint_bit_unpack(&bad, omega, &mut unpacked));

    // An end past ω in a full hint. The last polynomial would then read the
    // first end, 77, as its second position, and no other rule rejects that
    let mut full = [0u8; 84];
    for i in 0..77 {
        full[i] = i as u8;
    }
    full[omega..].copy_from_slice(&[77, 78, 79, 80]);
    assert!(hint_bit_unpack(&full, omega, &mut unpacked));
    full[omega + 3] = 81;
    assert!(!hint_bit_unpack(&full, omega, &mut unpacked));
}

#[test]
fn half_byte_mapping_matches_its_definition() {
    for b in 0..15 {
        assert_eq!(
            coeff_from_half_byte(b, 2),
            to_field(2 - (b % 5) as i64),
            "η = 2, b = {b}"
        );
    }
    for b in 0..9 {
        assert_eq!(
            coeff_from_half_byte(b, 4),
            to_field(4 - b as i64),
            "η = 4, b = {b}"
        );
    }
}

#[test]
fn samplers_stay_in_range() {
    let seed = [7u8; 64];
    for p in [ML_DSA_44, ML_DSA_65, ML_DSA_87] {
        // c: exactly τ numbers are ±1
        let c = sample_in_ball(&seed[..p.c_tilde_len()], p.tau);
        let mut nonzero = 0;
        for i in 0..256 {
            assert!(c[i] == 0 || c[i] == 1 || c[i] == Q - 1);
            nonzero += (c[i] != 0) as usize;
        }
        assert_eq!(nonzero, p.tau);

        // s1 and s2: numbers in [−η, η], every value used
        let s = rej_bounded_poly(&seed, 0, p.eta);
        assert_eq!(norm_at_least(&[s], p.eta + 1), 0);
        assert_eq!(norm_at_least(&[s], p.eta), 1);

        // y: numbers in [−γ₁ + 1, γ₁]
        let mut y = [ZERO; 7];
        expand_mask(p, &seed, 0, &mut y);
        assert_eq!(norm_at_least(&y[..p.l], p.gamma1 + 1), 0);
        assert_ne!(y[p.l - 1], ZERO);
    }

    // Â: numbers below q. In the second case the SHAKE128 output has q itself
    // among its numbers, which must be skipped
    for (rho, s, r) in [([7u8; 32], 1, 2), ([207u8; 32], 6, 2)] {
        let a = rej_ntt_poly(&rho, s, r);
        for i in 0..256 {
            assert!(a[i] < Q);
        }
    }
}
