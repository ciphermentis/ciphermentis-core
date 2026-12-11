//! GHASH (SP 800-38D §§6.3–6.4): multiplication in GF(2^128), and the hash
//! built on it.
//!
//! A block is held as a big-endian `u128`, so the leftmost bit x0 of the
//! standard is the most significant bit.

use crate::secret::wipe::{wipe_bytes, wipe_u128s};

/// R = 11100001 ‖ 0^120 (§6.3).
const R: u128 = 0xe1 << 120;

/// Algorithm 1, X • Y. Every bit of X is processed the same way, with masks
/// instead of branches, so the time does not depend on the values.
pub fn multiply(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        // If bit x_i is 1, Z ⊕= V
        let bit = (x >> (127 - i)) & 1;
        z ^= v & 0u128.wrapping_sub(bit);
        // V >> 1, then ⊕ R if the bit shifted out was 1
        let lsb = v & 1;
        v = (v >> 1) ^ (R & 0u128.wrapping_sub(lsb));
    }
    z
}

/// GHASH in progress (Algorithm 2): Y_i = (Y_{i−1} ⊕ X_i) • H. Wiped when dropped.
pub struct Ghash {
    h: u128, // the hash subkey H
    y: u128, // Y_i so far
}

impl Ghash {
    /// Starts GHASH under the hash subkey `h`, from the zero block.
    pub fn new(h: &[u8; 16]) -> Ghash {
        Ghash {
            h: u128::from_be_bytes(*h),
            y: 0,
        }
    }

    /// Hashes `data`, zero-padding its last block: the A ‖ 0^v and C ‖ 0^u of
    /// Algorithm 4, step 5.
    pub fn update_padded(&mut self, data: &[u8]) {
        let mut block = [0u8; 16];
        for chunk in data.chunks(16) {
            block.fill(0);
            block[..chunk.len()].copy_from_slice(chunk);
            self.y = multiply(self.y ^ u128::from_be_bytes(block), self.h);
        }
        wipe_bytes(&mut block);
    }

    /// Hashes the last block, [len(A)]₆₄ ‖ [len(C)]₆₄ in bits, and returns S.
    pub fn finish(mut self, aad_len: usize, text_len: usize) -> [u8; 16] {
        let lengths = ((aad_len as u128 * 8) << 64) | (text_len as u128 * 8);
        self.y = multiply(self.y ^ lengths, self.h);
        self.y.to_be_bytes()
    }
}

// Wipe when dropped
impl Drop for Ghash {
    fn drop(&mut self) {
        wipe_u128s(core::slice::from_mut(&mut self.h));
        wipe_u128s(core::slice::from_mut(&mut self.y));
    }
}
