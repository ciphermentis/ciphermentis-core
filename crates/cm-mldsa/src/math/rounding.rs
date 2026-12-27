//! Splitting numbers into high and low parts, and hints (FIPS 204 §7.4).
//!
//! Numbers mod q are returned in [0, q); a negative low part −x is q − x.

use core::hint::black_box;

use crate::math::field::{self, Q};

/// Bits dropped from t (d).
pub const D: u32 = 13;

/// ⌊x / divisor⌋ for x below 2²⁴, without a `/` on x.
fn divide(x: u32, divisor: u32) -> u32 {
    // ⌊2⁴⁸ / divisor⌋; the divisor is public
    let reciprocal = (1u64 << 48) / divisor as u64;
    // ⌊x / divisor⌋, or one less
    let quotient = ((x as u64 * reciprocal) >> 48) as u32;
    let remainder = x - quotient * divisor;
    // Add 1 if the remainder is still ≥ divisor
    quotient + ((divisor - 1).wrapping_sub(remainder) >> 31)
}

/// Returns 1 if a equals b, otherwise 0.
fn is_equal(a: u32, b: u32) -> u32 {
    let difference = a ^ b;
    // Without black_box, some builds branch on the result
    1 - black_box((difference | difference.wrapping_neg()) >> 31)
}

/// Algorithm 35: splits r into r1·2ᵈ + r0, with r0 in [−2ᵈ⁻¹ + 1, 2ᵈ⁻¹].
pub fn power2round(r: u32) -> (u32, u32) {
    let r1 = (r + (1 << (D - 1)) - 1) >> D;
    let r0 = field::sub(r, r1 << D);
    (r1, r0)
}

/// Algorithm 36: splits r into r1·2γ₂ + r0, with r0 in [−γ₂, γ₂].
pub fn decompose(r: u32, gamma2: u32) -> (u32, u32) {
    let alpha = 2 * gamma2;
    // r1 = ⌊(r + γ₂ − 1) / 2γ₂⌋ gives r0 in [−γ₂ + 1, γ₂]
    let r1 = divide(r + gamma2 - 1, alpha);
    let r0 = field::sub(r, r1 * alpha);
    // Top case r − r0 = q − 1: r1 becomes 0 and r0 drops by 1
    let is_top = is_equal(r1, (Q - 1) / alpha);
    let r1 = r1 & is_top.wrapping_sub(1);
    let r0 = field::sub(r0, is_top);
    (r1, r0)
}

/// Algorithm 37: the high part of r.
pub fn high_bits(r: u32, gamma2: u32) -> u32 {
    decompose(r, gamma2).0
}

/// Algorithm 38: the low part of r.
pub fn low_bits(r: u32, gamma2: u32) -> u32 {
    decompose(r, gamma2).1
}

/// Algorithm 39: returns 1 if adding z changes the high part of r, otherwise 0.
pub fn make_hint(z: u32, r: u32, gamma2: u32) -> u32 {
    1 - is_equal(high_bits(r, gamma2), high_bits(field::add(r, z), gamma2))
}

/// Algorithm 40: uses hint h to recover the high part of r + z from r.
///
/// Only used when verifying, so it can branch: every input is public.
pub fn use_hint(h: u32, r: u32, gamma2: u32) -> u32 {
    let m = (Q - 1) / (2 * gamma2);
    let (r1, r0) = decompose(r, gamma2);
    if h == 0 {
        return r1;
    }
    // r0 > 0 means r0 is in [1, (q − 1) / 2]
    if r0 != 0 && r0 <= (Q - 1) / 2 {
        // (r1 + 1) mod m
        if r1 + 1 == m { 0 } else { r1 + 1 }
    } else {
        // (r1 − 1) mod m
        if r1 == 0 { m - 1 } else { r1 - 1 }
    }
}
