//! The NTT, for fast polynomial multiplication (FIPS 203 §4.3).

use crate::math::field;
use crate::math::poly::{Poly, ZERO};

/// 17^BitRev₇(i) mod q (FIPS 203 Appendix A, first table).
#[rustfmt::skip]
pub const ZETAS: [u16; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848,
    1062, 1919, 193, 797, 2786, 3260, 569, 1746,
    296, 2447, 1339, 1476, 3046, 56, 2240, 1333,
    1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
    289, 331, 3253, 1756, 1197, 2304, 2277, 2055,
    650, 1977, 2513, 632, 2865, 33, 1320, 1915,
    2319, 1435, 807, 452, 1438, 2868, 1534, 2402,
    2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
    17, 2761, 583, 2649, 1637, 723, 2288, 1100,
    1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847, 952, 1461, 2687,
    939, 2308, 2437, 2388, 733, 2337, 268, 641,
    1584, 2298, 2037, 3220, 375, 2549, 2090, 1645,
    1063, 319, 2773, 757, 2099, 561, 2466, 2594,
    2804, 1092, 403, 1026, 1143, 2150, 2775, 886,
    1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

/// 17^(2·BitRev₇(i)+1) mod q (FIPS 203 Appendix A, second table).
#[rustfmt::skip]
pub const GAMMAS: [u16; 128] = [
    17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229,
    1409, 1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279,
    1703, 1626, 1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642,
    939, 2390, 2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688,
    1584, 1745, 2298, 1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684,
    1063, 2266, 319, 3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735,
    2804, 525, 1092, 2237, 403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443,
    1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
];

/// 128⁻¹ mod q.
const INVERSE_OF_128: u16 = 3303;

/// Algorithm 9: converts `f` to NTT form.
pub fn ntt(f: &mut Poly) {
    let mut i = 1;
    let mut len = 128;
    while len >= 2 {
        let mut start = 0;
        while start < 256 {
            let zeta = ZETAS[i];
            i += 1;
            for j in start..start + len {
                let t = field::mul(zeta, f[j + len]);
                f[j + len] = field::sub(f[j], t);
                f[j] = field::add(f[j], t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

/// Algorithm 10: converts `f` back from NTT form.
pub fn ntt_inverse(f: &mut Poly) {
    let mut i = 127;
    let mut len = 2;
    while len <= 128 {
        let mut start = 0;
        while start < 256 {
            let zeta = ZETAS[i];
            i -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = field::add(t, f[j + len]);
                f[j + len] = field::mul(zeta, field::sub(f[j + len], t));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    // Divide by 128
    for j in 0..256 {
        f[j] = field::mul(f[j], INVERSE_OF_128);
    }
}

/// Algorithms 11–12: multiplies two polynomials in NTT form.
pub fn multiply(f: &Poly, g: &Poly) -> Poly {
    let mut h = ZERO;
    for i in 0..128 {
        let (a0, a1) = (f[2 * i], f[2 * i + 1]);
        let (b0, b1) = (g[2 * i], g[2 * i + 1]);
        h[2 * i] = field::add(
            field::mul(a0, b0),
            field::mul(field::mul(a1, b1), GAMMAS[i]),
        );
        h[2 * i + 1] = field::add(field::mul(a0, b1), field::mul(a1, b0));
    }
    h
}
