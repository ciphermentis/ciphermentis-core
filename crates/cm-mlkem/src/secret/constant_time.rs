//! Compare fixed-length inputs and select without branching on the result.

use core::hint::black_box;
use core::ptr::read_volatile;

use crate::secret::wipe::wipe_bytes;

/// Returns 0x00 for equal inputs, or 0xFF for different inputs.
#[allow(unsafe_code)]
fn difference_mask(a: &[u8], b: &[u8]) -> u8 {
    debug_assert_eq!(a.len(), b.len());

    let mut comparison = [0u8; 1];
    for i in 0..a.len() {
        comparison[0] |= a[i] ^ b[i];
    }

    // Preserve the complete XOR reduction before converting it to a mask.
    // SAFETY: `comparison` contains one initialized byte and is live here.
    let value = unsafe { read_volatile(comparison.as_ptr()) } as u32;
    let is_different = (value | value.wrapping_neg()) >> 31;
    // Without black_box, Cortex-M0 builds branch on the result.
    comparison[0] = 0u8.wrapping_sub(black_box(is_different) as u8);

    // Read the mask from the same buffer so selection uses an opaque byte.
    // SAFETY: the buffer still contains one initialized byte.
    let mask = unsafe { read_volatile(comparison.as_ptr()) };
    wipe_bytes(&mut comparison);
    mask
}

/// Returns 1 if `a` equals `b`, otherwise 0. Both must have the same length.
pub fn equal(a: &[u8], b: &[u8]) -> u8 {
    1 - (difference_mask(a, b) & 1)
}

/// Copies `source` into `destination` when the equal-length inputs differ.
pub fn replace_if_different(destination: &mut [u8; 32], source: &[u8; 32], a: &[u8], b: &[u8]) {
    let mask = difference_mask(a, b);
    for i in 0..32 {
        destination[i] ^= mask & (destination[i] ^ source[i]);
    }
}
