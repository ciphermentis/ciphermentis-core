//! Math modulo q = 3329, without `if`, `/` or `%` on secret numbers.

use core::hint::black_box;

/// The modulus q.
pub const Q: u16 = 3329;

/// ⌊2³² / q⌋, used to divide by q with a multiply and a shift.
const BARRETT: u64 = 1_290_167;

/// Keeps the compiler from turning a mask into a branch, as it does on chips
/// without a conditional move instruction, such as RISC-V and Cortex-M0.
fn hide_mask(mask: u32) -> u32 {
    if cfg!(any(target_arch = "aarch64", target_arch = "x86_64")) {
        // Not needed on these two, where it would only slow the math.
        // scripts/check-leaks.sh checks their compiled code
        mask
    } else {
        black_box(mask)
    }
}

/// ⌊x / q⌋, or one less.
fn estimate_quotient(x: u32) -> u32 {
    ((x as u64 * BARRETT) >> 32) as u32
}

/// r mod q, for r below 2q.
fn subtract_q_if_needed(r: u32) -> u16 {
    let q = Q as u32;
    let t = r.wrapping_sub(q);
    // All ones if r < q (the subtraction wrapped), else zero
    let mask = hide_mask(0u32.wrapping_sub(t >> 31));
    // Add q back if it wrapped
    t.wrapping_add(q & mask) as u16
}

/// ⌊x / q⌋.
pub fn divide_by_q(x: u32) -> u32 {
    let q = Q as u32;
    let quotient = estimate_quotient(x);
    let remainder = x - quotient * q;
    // Add 1 if the remainder is still ≥ q
    quotient + ((q - 1).wrapping_sub(remainder) >> 31)
}

/// x mod q.
pub fn reduce(x: u32) -> u16 {
    let quotient = estimate_quotient(x);
    subtract_q_if_needed(x - quotient * Q as u32)
}

/// (a + b) mod q.
pub fn add(a: u16, b: u16) -> u16 {
    subtract_q_if_needed(a as u32 + b as u32)
}

/// (a − b) mod q.
pub fn sub(a: u16, b: u16) -> u16 {
    subtract_q_if_needed(a as u32 + Q as u32 - b as u32)
}

/// (a · b) mod q.
pub fn mul(a: u16, b: u16) -> u16 {
    reduce(a as u32 * b as u32)
}
