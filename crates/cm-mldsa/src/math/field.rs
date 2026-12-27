//! Math modulo q = 8380417, without `if`, `/` or `%` on secret numbers.

use core::hint::black_box;

/// The modulus q.
pub const Q: u32 = 8_380_417;

/// ⌊2⁶⁴ / q⌋, used to divide by q with a multiply and a shift.
const BARRETT: u128 = 2_201_172_575_745;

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

/// r mod q, for r below 2q.
fn subtract_q_if_needed(r: u32) -> u32 {
    let t = r.wrapping_sub(Q);
    // All ones if r < q (the subtraction wrapped), else zero
    let mask = hide_mask(0u32.wrapping_sub(t >> 31));
    // Add q back if it wrapped
    t.wrapping_add(Q & mask)
}

/// x mod q.
pub fn reduce(x: u64) -> u32 {
    // ⌊x / q⌋, or one less
    let quotient = ((x as u128 * BARRETT) >> 64) as u64;
    subtract_q_if_needed((x - quotient * Q as u64) as u32)
}

/// (a + b) mod q.
pub fn add(a: u32, b: u32) -> u32 {
    subtract_q_if_needed(a + b)
}

/// (a − b) mod q.
pub fn sub(a: u32, b: u32) -> u32 {
    subtract_q_if_needed(a + Q - b)
}

/// (a · b) mod q.
pub fn mul(a: u32, b: u32) -> u32 {
    reduce(a as u64 * b as u64)
}

/// |x mod± q|: the distance from x to the nearest multiple of q.
pub fn centered_abs(x: u32) -> u32 {
    // 1 if x is above (q − 1) / 2, so it stands for a negative number
    let is_negative = ((Q - 1) / 2).wrapping_sub(x) >> 31;
    let mask = hide_mask(0u32.wrapping_sub(is_negative));
    (x & !mask) | ((Q - x) & mask)
}
