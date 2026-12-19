//! Polynomials to bytes and back, and compression (FIPS 203 §4.2.1).

use crate::math::field::{self, Q};
use crate::math::poly::Poly;

/// Algorithm 5: packs `f` into bytes, `d` bits per number.
pub fn byte_encode(d: usize, f: &Poly, output: &mut [u8]) {
    debug_assert!(d >= 1 && d <= 12 && output.len() == 32 * d);
    let mask = (1u32 << d) - 1;
    let mut buffer = 0u32; // bits waiting to be written
    let mut buffered_bits = 0;
    let mut next_byte = 0;
    for i in 0..256 {
        buffer |= (f[i] as u32 & mask) << buffered_bits;
        buffered_bits += d;
        while buffered_bits >= 8 {
            output[next_byte] = buffer as u8;
            next_byte += 1;
            buffer >>= 8;
            buffered_bits -= 8;
        }
    }
}

/// Algorithm 6: unpacks bytes into `f`, `d` bits per number.
pub fn byte_decode(d: usize, bytes: &[u8], f: &mut Poly) {
    debug_assert!(d >= 1 && d <= 12 && bytes.len() == 32 * d);
    let mask = (1u32 << d) - 1;
    let mut buffer = 0u32; // bits read but not used yet
    let mut buffered_bits = 0;
    let mut next_byte = 0;
    for i in 0..256 {
        while buffered_bits < d {
            buffer |= (bytes[next_byte] as u32) << buffered_bits;
            next_byte += 1;
            buffered_bits += 8;
        }
        let value = buffer & mask;
        buffer >>= d;
        buffered_bits -= d;
        // 12-bit values can reach 4095, so reduce them mod q
        if d == 12 {
            f[i] = field::reduce(value);
        } else {
            f[i] = value as u16;
        }
    }
}

/// Whether every 12-bit number in `bytes` is below q. Scan every pair
/// because recovery also uses this check on the private coefficients.
pub fn is_reduced_12(bytes: &[u8]) -> bool {
    let mut valid = true;
    for bytes in bytes.chunks_exact(3) {
        // Three bytes hold two 12-bit numbers
        let first = bytes[0] as u16 | ((bytes[1] & 0x0f) as u16) << 8;
        let second = (bytes[1] >> 4) as u16 | (bytes[2] as u16) << 4;
        valid &= (first < Q) & (second < Q);
    }
    valid
}

/// Compress_d: shrinks x to d bits, round(2ᵈ·x / q).
pub fn compress(d: usize, x: u16) -> u16 {
    let rounded = field::divide_by_q(((x as u32) << d) + (Q as u32 - 1) / 2);
    (rounded & ((1 << d) - 1)) as u16
}

/// Decompress_d: expands y from d bits, round(q·y / 2ᵈ).
pub fn decompress(d: usize, y: u16) -> u16 {
    ((y as u32 * Q as u32 + (1 << (d - 1))) >> d) as u16
}

/// Compresses every number in `f`.
pub fn compress_poly(d: usize, f: &mut Poly) {
    for i in 0..256 {
        f[i] = compress(d, f[i]);
    }
}

/// Decompresses every number in `f`.
pub fn decompress_poly(d: usize, f: &mut Poly) {
    for i in 0..256 {
        f[i] = decompress(d, f[i]);
    }
}
