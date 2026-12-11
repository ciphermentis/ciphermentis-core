//! The three AES key sizes (FIPS 197 §5, Table 3).

/// One key size. The block is always 4 words (Nb = 4).
#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub nk: usize, // key length in 32-bit words
    pub nr: usize, // number of rounds
}

/// AES-128.
pub const AES_128: Params = Params { nk: 4, nr: 10 };

/// AES-192.
pub const AES_192: Params = Params { nk: 6, nr: 12 };

/// AES-256.
pub const AES_256: Params = Params { nk: 8, nr: 14 };

/// Largest number of rounds. Round-key arrays have room for this many.
pub const MAX_NR: usize = 14;

impl Params {
    /// Key length in bytes.
    pub const fn key_len(self) -> usize {
        4 * self.nk
    }
}
