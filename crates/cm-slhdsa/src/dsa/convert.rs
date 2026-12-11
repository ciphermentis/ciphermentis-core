//! Byte strings to integers and to base-2^b digits (FIPS 205 §4.4).

/// Algorithm 2, toInt(X, n): the big-endian integer in `x` (at most 8 bytes).
pub fn to_int(x: &[u8]) -> u64 {
    debug_assert!(x.len() <= 8);
    let mut total = 0u64;
    for i in 0..x.len() {
        total = (total << 8) | x[i] as u64;
    }
    total
}

/// Algorithm 4, base_2b(X, b, out_len): the first `out.len()`·b bits of `x`,
/// read most significant bit first, as base-2^b digits.
pub fn base_2b(x: &[u8], b: u32, out: &mut [u32]) {
    let mut input = 0;
    let mut bits = 0;
    let mut total = 0u32;
    for digit in out.iter_mut() {
        while bits < b {
            total = (total << 8) | x[input] as u32;
            input += 1;
            bits += 8;
        }
        bits -= b;
        *digit = (total >> bits) & ((1 << b) - 1);
        // Keep only the bits not yet used, so `total` stays below 2^(b + 7)
        total &= (1 << bits) - 1;
    }
}
