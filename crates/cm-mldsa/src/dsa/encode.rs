//! Key and signature byte formats (FIPS 204 §7.2).

use crate::dsa::params::{MAX_K, MAX_L, Params};
use crate::math::field::Q;
use crate::math::pack::{
    bit_pack, bit_unpack, hint_bit_pack, hint_bit_unpack, simple_bit_pack, simple_bit_unpack,
};
use crate::math::poly::{Poly, ZERO};
use crate::math::rounding::D;
use crate::secret::wipe::{wipe_bytes, wipe_polys};

/// Largest number in t1: 2^(bitlen(q − 1) − d) − 1.
const T1_MAX: u32 = (1 << (23 - D)) - 1;

/// Bytes per packed t1 polynomial (10 bits per number).
const T1_POLY_LEN: usize = 320;

/// Bytes per packed t0 polynomial (13 bits per number).
const T0_POLY_LEN: usize = 416;

/// Range of t0: [−2ᵈ⁻¹ + 1, 2ᵈ⁻¹].
const T0_LOW: u32 = (1 << (D - 1)) - 1;
const T0_HIGH: u32 = 1 << (D - 1);

/// The pieces of a signing key. Wiped from memory when dropped.
pub struct SigningKeyParts {
    pub rho: [u8; 32],     // public seed for A
    pub key: [u8; 32],     // private seed K for signing
    pub tr: [u8; 64],      // hash of the verifying key
    pub s1: [Poly; MAX_L], // secret vector, l polynomials
    pub s2: [Poly; MAX_K], // secret vector, k polynomials
    pub t0: [Poly; MAX_K], // low bits of t, k polynomials
}

impl SigningKeyParts {
    /// All zero.
    pub fn empty() -> SigningKeyParts {
        SigningKeyParts {
            rho: [0; 32],
            key: [0; 32],
            tr: [0; 64],
            s1: [ZERO; MAX_L],
            s2: [ZERO; MAX_K],
            t0: [ZERO; MAX_K],
        }
    }
}

// Wipe when dropped
impl Drop for SigningKeyParts {
    fn drop(&mut self) {
        wipe_bytes(&mut self.key);
        wipe_bytes(&mut self.tr);
        wipe_polys(&mut self.s1);
        wipe_polys(&mut self.s2);
        wipe_polys(&mut self.t0);
    }
}

/// Algorithm 22: pk = ρ ‖ t1.
pub fn pk_encode(p: Params, rho: &[u8], t1: &[Poly], pk: &mut [u8]) {
    pk[..32].copy_from_slice(rho);
    for i in 0..p.k {
        let start = 32 + T1_POLY_LEN * i;
        simple_bit_pack(&t1[i], T1_MAX, &mut pk[start..start + T1_POLY_LEN]);
    }
}

/// Algorithm 23: reads t1 from pk. ρ is the first 32 bytes of pk.
pub fn pk_decode(p: Params, pk: &[u8], t1: &mut [Poly]) {
    for i in 0..p.k {
        let start = 32 + T1_POLY_LEN * i;
        simple_bit_unpack(&pk[start..start + T1_POLY_LEN], T1_MAX, &mut t1[i]);
    }
}

/// Algorithm 24: sk = ρ ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0.
pub fn sk_encode(p: Params, parts: &SigningKeyParts, sk: &mut [u8]) {
    let eta = p.eta;
    let eta_len = p.eta_poly_len();
    sk[..32].copy_from_slice(&parts.rho);
    sk[32..64].copy_from_slice(&parts.key);
    sk[64..128].copy_from_slice(&parts.tr);
    for i in 0..p.l {
        let start = 128 + eta_len * i;
        bit_pack(&parts.s1[i], eta, eta, &mut sk[start..start + eta_len]);
    }
    for i in 0..p.k {
        let start = 128 + eta_len * (p.l + i);
        bit_pack(&parts.s2[i], eta, eta, &mut sk[start..start + eta_len]);
    }
    for i in 0..p.k {
        let start = 128 + eta_len * (p.l + p.k) + T0_POLY_LEN * i;
        bit_pack(
            &parts.t0[i],
            T0_LOW,
            T0_HIGH,
            &mut sk[start..start + T0_POLY_LEN],
        );
    }
}

/// Algorithm 25: splits sk into its pieces.
///
/// Returns false if a number in s1 or s2 is outside [−η, η].
pub fn sk_decode(p: Params, sk: &[u8], parts: &mut SigningKeyParts) -> bool {
    let eta = p.eta;
    let eta_len = p.eta_poly_len();
    parts.rho.copy_from_slice(&sk[..32]);
    parts.key.copy_from_slice(&sk[32..64]);
    parts.tr.copy_from_slice(&sk[64..128]);
    let mut in_range = true;
    for i in 0..p.l {
        let start = 128 + eta_len * i;
        in_range &= bit_unpack(&sk[start..start + eta_len], eta, eta, &mut parts.s1[i]);
    }
    for i in 0..p.k {
        let start = 128 + eta_len * (p.l + i);
        in_range &= bit_unpack(&sk[start..start + eta_len], eta, eta, &mut parts.s2[i]);
    }
    for i in 0..p.k {
        // Every 13-bit pattern is a valid t0 number
        let start = 128 + eta_len * (p.l + p.k) + T0_POLY_LEN * i;
        bit_unpack(
            &sk[start..start + T0_POLY_LEN],
            T0_LOW,
            T0_HIGH,
            &mut parts.t0[i],
        );
    }
    in_range
}

/// Algorithm 26: σ = c̃ ‖ z ‖ h.
pub fn sig_encode(p: Params, c_tilde: &[u8], z: &[Poly], h: &[Poly], sig: &mut [u8]) {
    let c_tilde_len = p.c_tilde_len();
    let z_len = p.z_poly_len();
    sig[..c_tilde_len].copy_from_slice(c_tilde);
    for i in 0..p.l {
        let start = c_tilde_len + z_len * i;
        bit_pack(
            &z[i],
            p.gamma1 - 1,
            p.gamma1,
            &mut sig[start..start + z_len],
        );
    }
    let hint_start = c_tilde_len + z_len * p.l;
    hint_bit_pack(&h[..p.k], p.omega, &mut sig[hint_start..]);
}

/// Algorithm 27: reads z and h from σ. c̃ is the first λ/4 bytes of σ.
///
/// Returns false if the hint is malformed.
pub fn sig_decode(p: Params, sig: &[u8], z: &mut [Poly], h: &mut [Poly]) -> bool {
    let c_tilde_len = p.c_tilde_len();
    let z_len = p.z_poly_len();
    for i in 0..p.l {
        // Every packed z number is in range, since a + b = 2γ₁ − 1
        let start = c_tilde_len + z_len * i;
        bit_unpack(
            &sig[start..start + z_len],
            p.gamma1 - 1,
            p.gamma1,
            &mut z[i],
        );
    }
    let hint_start = c_tilde_len + z_len * p.l;
    hint_bit_unpack(&sig[hint_start..], p.omega, &mut h[..p.k])
}

/// Algorithm 28: packs w1. `out` must be k · w1_poly_len bytes.
pub fn w1_encode(p: Params, w1: &[Poly], out: &mut [u8]) {
    let w1_max = (Q - 1) / (2 * p.gamma2) - 1;
    let w1_len = p.w1_poly_len();
    for i in 0..p.k {
        simple_bit_pack(&w1[i], w1_max, &mut out[w1_len * i..w1_len * (i + 1)]);
    }
}
