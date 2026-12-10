//! The three parameter sets (FIPS 204 §4, Table 1).

use crate::math::field::Q;
use crate::math::pack::bit_length;

/// One parameter set.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub k: usize,      // rows of the matrix A
    pub l: usize,      // columns of the matrix A
    pub eta: u32,      // size of the secret numbers in s1 and s2
    pub tau: usize,    // number of ±1s in the challenge c
    pub lambda: usize, // collision strength of c̃, in bits
    pub gamma1: u32,   // size of the mask numbers in y
    pub gamma2: u32,   // low-order rounding range
    pub omega: usize,  // most 1s allowed in the hint h
}

/// ML-DSA-44.
pub const ML_DSA_44: Params = Params {
    k: 4,
    l: 4,
    eta: 2,
    tau: 39,
    lambda: 128,
    gamma1: 1 << 17,
    gamma2: (Q - 1) / 88,
    omega: 80,
};

/// ML-DSA-65.
pub const ML_DSA_65: Params = Params {
    k: 6,
    l: 5,
    eta: 4,
    tau: 49,
    lambda: 192,
    gamma1: 1 << 19,
    gamma2: (Q - 1) / 32,
    omega: 55,
};

/// ML-DSA-87.
pub const ML_DSA_87: Params = Params {
    k: 8,
    l: 7,
    eta: 2,
    tau: 60,
    lambda: 256,
    gamma1: 1 << 19,
    gamma2: (Q - 1) / 32,
    omega: 75,
};

/// Largest k. Vector arrays have this size; only the first k are used.
pub const MAX_K: usize = 8;

/// Largest l.
pub const MAX_L: usize = 7;

/// Largest verifying key length.
pub const MAX_VERIFYING_KEY_LEN: usize = 2592;

/// Largest signing key length.
pub const MAX_SIGNING_KEY_LEN: usize = 4896;

/// Largest packed w1 length (k · 32 · bits).
pub const MAX_W1_LEN: usize = 1024;

impl Params {
    /// β = τ·η.
    pub fn beta(self) -> u32 {
        self.tau as u32 * self.eta
    }

    /// Length of the commitment hash c̃ in bytes (λ / 4).
    pub fn c_tilde_len(self) -> usize {
        self.lambda / 4
    }

    /// Bytes per packed s1 or s2 polynomial.
    pub fn eta_poly_len(self) -> usize {
        32 * bit_length(2 * self.eta) as usize
    }

    /// Bytes per packed z polynomial.
    pub fn z_poly_len(self) -> usize {
        32 * (1 + bit_length(self.gamma1 - 1)) as usize
    }

    /// Bytes per packed w1 polynomial.
    pub fn w1_poly_len(self) -> usize {
        32 * bit_length((Q - 1) / (2 * self.gamma2) - 1) as usize
    }

    /// Verifying key length in bytes.
    pub fn verifying_key_len(self) -> usize {
        32 + 320 * self.k
    }

    /// Signing key length in bytes.
    pub fn signing_key_len(self) -> usize {
        128 + (self.k + self.l) * self.eta_poly_len() + 416 * self.k
    }

    /// Signature length in bytes.
    pub fn signature_len(self) -> usize {
        self.c_tilde_len() + self.l * self.z_poly_len() + self.omega + self.k
    }
}
