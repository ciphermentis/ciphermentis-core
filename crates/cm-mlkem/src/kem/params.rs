//! The three parameter sets (FIPS 203 §8).

/// One parameter set.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub k: usize,    // size of the matrix and vectors
    pub eta1: usize, // noise size of s, e and y
    pub eta2: usize, // noise size of e₁ and e₂
    pub du: usize,   // bits per number in ciphertext part u
    pub dv: usize,   // bits per number in ciphertext part v
}

/// ML-KEM-512.
pub const ML_KEM_512: Params = Params {
    k: 2,
    eta1: 3,
    eta2: 2,
    du: 10,
    dv: 4,
};

/// ML-KEM-768.
pub const ML_KEM_768: Params = Params {
    k: 3,
    eta1: 2,
    eta2: 2,
    du: 10,
    dv: 4,
};

/// ML-KEM-1024.
pub const ML_KEM_1024: Params = Params {
    k: 4,
    eta1: 2,
    eta2: 2,
    du: 11,
    dv: 5,
};

/// Largest k. Vector arrays have this size; only the first k are used.
pub const MAX_K: usize = 4;

/// Largest ciphertext length.
pub const MAX_CIPHERTEXT_LEN: usize = 1568;

impl Params {
    /// Encapsulation key length in bytes.
    pub fn encapsulation_key_len(self) -> usize {
        384 * self.k + 32
    }

    /// Decapsulation key length in bytes.
    pub fn decapsulation_key_len(self) -> usize {
        768 * self.k + 96
    }

    /// Ciphertext length in bytes.
    pub fn ciphertext_len(self) -> usize {
        32 * (self.du * self.k + self.dv)
    }
}
