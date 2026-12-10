//! The sponge: turns Keccak into SHA3-256, SHA3-512, SHAKE128 and SHAKE256.

use crate::secret::wipe::wipe_words;
use crate::sha3::keccak::keccak_f1600;

/// A hash in progress: absorb input, then squeeze output. Wiped when dropped.
pub struct Sponge {
    state: [u64; 25],
    rate: usize,     // bytes per block
    suffix: u8,      // marks which function this is, plus the first padding bit
    position: usize, // next byte in the block
    squeezing: bool, // true once output has started
}

impl Sponge {
    /// SHA3-256.
    pub fn sha3_256() -> Sponge {
        Sponge::new(136, 0x06)
    }

    /// SHA3-512.
    pub fn sha3_512() -> Sponge {
        Sponge::new(72, 0x06)
    }

    /// SHAKE128.
    pub fn shake128() -> Sponge {
        Sponge::new(168, 0x1f)
    }

    /// SHAKE256.
    pub fn shake256() -> Sponge {
        Sponge::new(136, 0x1f)
    }

    /// An empty sponge.
    fn new(rate: usize, suffix: u8) -> Sponge {
        Sponge {
            state: [0; 25],
            rate,
            suffix,
            position: 0,
            squeezing: false,
        }
    }

    /// XORs a byte into the state.
    fn xor_byte(&mut self, index: usize, byte: u8) {
        self.state[index / 8] ^= (byte as u64) << (8 * (index % 8));
    }

    /// Reads a byte of the state.
    fn read_byte(&self, index: usize) -> u8 {
        (self.state[index / 8] >> (8 * (index % 8))) as u8
    }

    /// Adds input.
    pub fn absorb(&mut self, data: &[u8]) {
        debug_assert!(!self.squeezing, "absorb called after squeeze");
        for i in 0..data.len() {
            self.xor_byte(self.position, data[i]);
            self.position += 1;
            // Block full: scramble
            if self.position == self.rate {
                keccak_f1600(&mut self.state);
                self.position = 0;
            }
        }
    }

    /// Reads output.
    pub fn squeeze(&mut self, output: &mut [u8]) {
        // First call: pad the input and scramble
        if !self.squeezing {
            self.xor_byte(self.position, self.suffix);
            self.xor_byte(self.rate - 1, 0x80);
            keccak_f1600(&mut self.state);
            self.position = 0;
            self.squeezing = true;
        }
        for i in 0..output.len() {
            // Block used up: scramble for more
            if self.position == self.rate {
                keccak_f1600(&mut self.state);
                self.position = 0;
            }
            output[i] = self.read_byte(self.position);
            self.position += 1;
        }
    }
}

// Wipe when dropped
impl Drop for Sponge {
    fn drop(&mut self) {
        wipe_words(&mut self.state);
    }
}
