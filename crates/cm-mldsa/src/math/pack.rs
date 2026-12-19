//! Packing polynomials into bytes and back (FIPS 204 §7.1).
//!
//! Numbers are stored with the lowest bit first, as in FIPS 204.

use crate::math::field;
use crate::math::poly::{Poly, ZERO};

/// The number of bits needed to write `x`.
pub fn bit_length(x: u32) -> u32 {
    32 - x.leading_zeros()
}

/// Writes each number of `values` in `bits` bits. `out` must be 32·bits bytes.
fn pack_bits(values: impl Iterator<Item = u32>, bits: u32, out: &mut [u8]) {
    let mut buffer: u64 = 0;
    let mut buffered = 0;
    let mut index = 0;
    for value in values {
        buffer |= (value as u64) << buffered;
        buffered += bits;
        // Write out full bytes
        while buffered >= 8 {
            out[index] = buffer as u8;
            index += 1;
            buffer >>= 8;
            buffered -= 8;
        }
    }
}

/// Reads 256 numbers of `bits` bits each from `bytes`.
fn unpack_bits(bytes: &[u8], bits: u32, values: &mut Poly) {
    let mask = (1u64 << bits) - 1;
    let mut buffer: u64 = 0;
    let mut buffered = 0;
    let mut index = 0;
    for i in 0..256 {
        // Read in bytes until one number is ready
        while buffered < bits {
            buffer |= (bytes[index] as u64) << buffered;
            index += 1;
            buffered += 8;
        }
        values[i] = (buffer & mask) as u32;
        buffer >>= bits;
        buffered -= bits;
    }
}

/// Algorithm 16: packs numbers in [0, b].
pub fn simple_bit_pack(w: &Poly, b: u32, out: &mut [u8]) {
    pack_bits(w.iter().copied(), bit_length(b), out);
}

/// Algorithm 17: packs numbers in [−a, b], stored as b − w.
pub fn bit_pack(w: &Poly, a: u32, b: u32, out: &mut [u8]) {
    // Encode one coefficient at a time to avoid another copy of a secret polynomial.
    let shifted = w.iter().map(|&value| field::sub(b, value));
    pack_bits(shifted, bit_length(a + b), out);
}

/// Algorithm 18: unpacks numbers in [0, b]. `b + 1` must be a power of two.
pub fn simple_bit_unpack(bytes: &[u8], b: u32, w: &mut Poly) {
    unpack_bits(bytes, bit_length(b), w);
}

/// Algorithm 19: unpacks numbers in [−a, b].
///
/// Returns false if a packed number is above a + b (the input is malformed).
pub fn bit_unpack(bytes: &[u8], a: u32, b: u32, w: &mut Poly) -> bool {
    unpack_bits(bytes, bit_length(a + b), w);
    let mut too_big = 0;
    for i in 0..256 {
        // 1 if the packed number is above a + b
        too_big |= (a + b).wrapping_sub(w[i]) >> 31;
        w[i] = field::sub(b, w[i]);
    }
    too_big == 0
}

/// Algorithm 20: packs the positions of the 1s in `h`. `out` must be ω + k bytes.
pub fn hint_bit_pack(h: &[Poly], omega: usize, out: &mut [u8]) {
    for i in 0..out.len() {
        out[i] = 0;
    }
    let mut index = 0;
    for i in 0..h.len() {
        for j in 0..256 {
            if h[i][j] != 0 {
                out[index] = j as u8;
                index += 1;
            }
        }
        // Where polynomial i's positions end
        out[omega + i] = index as u8;
    }
}

/// Algorithm 21: unpacks a hint. Returns false if `bytes` is malformed.
pub fn hint_bit_unpack(bytes: &[u8], omega: usize, h: &mut [Poly]) -> bool {
    let mut index = 0;
    for i in 0..h.len() {
        h[i] = ZERO;
        let end = bytes[omega + i] as usize;
        // Ends must not go backwards or past ω
        if end < index || end > omega {
            return false;
        }
        let first = index;
        while index < end {
            // Positions must be strictly increasing
            if index > first && bytes[index - 1] >= bytes[index] {
                return false;
            }
            h[i][bytes[index] as usize] = 1;
            index += 1;
        }
    }
    // Unused positions must be zero
    for i in index..omega {
        if bytes[i] != 0 {
            return false;
        }
    }
    true
}
