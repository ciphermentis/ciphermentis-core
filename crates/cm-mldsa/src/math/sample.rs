//! Turning seeds into polynomials (FIPS 204 §7.3).

use core::hint::black_box;

use crate::dsa::params::{MAX_K, MAX_L, Params};
use crate::math::field::Q;
use crate::math::pack::{bit_length, bit_unpack};
use crate::math::poly::{Poly, ZERO};
use crate::secret::wipe::wipe_bytes;
use crate::sha3::sponge::Sponge;

/// Algorithm 29: a polynomial with τ numbers set to ±1, the rest 0.
pub fn sample_in_ball(seed: &[u8], tau: usize) -> Poly {
    let mut c = ZERO;
    let mut sponge = Sponge::shake256();
    sponge.absorb(seed);

    // First 8 bytes: the signs
    let mut sign_bytes = [0u8; 8];
    sponge.squeeze(&mut sign_bytes);
    let signs = u64::from_le_bytes(sign_bytes);

    let mut byte = [0u8; 1];
    for i in 256 - tau..256 {
        // Random position j in [0, i]
        sponge.squeeze(&mut byte);
        while byte[0] as usize > i {
            sponge.squeeze(&mut byte);
        }
        let j = byte[0] as usize;
        c[i] = c[j];
        // 1, or −1 (q − 1) if the sign bit is set
        let sign = ((signs >> (i + tau - 256)) & 1) as u32;
        c[j] = 1 + sign * (Q - 2);
    }
    c
}

/// Algorithm 30: a uniform polynomial in NTT form, from ρ and two index bytes.
pub fn rej_ntt_poly(rho: &[u8], s: u8, r: u8) -> Poly {
    let mut a = ZERO;
    let mut sponge = Sponge::shake128();
    sponge.absorb(rho);
    sponge.absorb(&[s, r]);

    // One SHAKE128 block holds 56 three-byte groups
    let mut block = [0u8; 168];
    let mut j = 0;
    while j < 256 {
        sponge.squeeze(&mut block);
        let mut i = 0;
        while i < 168 && j < 256 {
            // Algorithm 14: 23 bits, kept if below q
            let z =
                block[i] as u32 | (block[i + 1] as u32) << 8 | ((block[i + 2] & 0x7f) as u32) << 16;
            if z < Q {
                a[j] = z;
                j += 1;
            }
            i += 3;
        }
    }
    a
}

/// Algorithm 15: maps a half-byte to [−η, η], stored mod q. Only call with b < 15 (η = 2) or b < 9 (η = 4).
pub fn coeff_from_half_byte(b: u32, eta: u32) -> u32 {
    // For η = 2, b mod 5 = b − 5·⌊b·205 / 1024⌋
    let b = if eta == 2 {
        b - 5 * ((b * 205) >> 10)
    } else {
        b
    };
    let t = eta.wrapping_sub(b);
    // Add q if t is negative. Without black_box, x86-64 builds branch on the secret
    let mask = black_box(0u32.wrapping_sub(t >> 31));
    t.wrapping_add(Q & mask)
}

/// Algorithm 31: a polynomial with numbers in [−η, η], from a 64-byte seed and a counter.
pub fn rej_bounded_poly(seed: &[u8], counter: u16, eta: u32) -> Poly {
    let mut a = ZERO;
    let mut sponge = Sponge::shake256();
    sponge.absorb(seed);
    sponge.absorb(&counter.to_le_bytes());

    // Half-bytes at or above the limit are skipped
    let limit = if eta == 2 { 15 } else { 9 };
    let mut block = [0u8; 136];
    let mut j = 0;
    while j < 256 {
        sponge.squeeze(&mut block);
        let mut i = 0;
        while i < 136 && j < 256 {
            // Low half first, then high half
            let low = (block[i] & 0x0f) as u32;
            let high = (block[i] >> 4) as u32;
            if low < limit {
                a[j] = coeff_from_half_byte(low, eta);
                j += 1;
            }
            if high < limit && j < 256 {
                a[j] = coeff_from_half_byte(high, eta);
                j += 1;
            }
            i += 1;
        }
    }
    wipe_bytes(&mut block);
    a
}

/// Algorithm 32: the k × l matrix Â, in NTT form.
pub fn expand_a(p: Params, rho: &[u8]) -> [[Poly; MAX_L]; MAX_K] {
    let mut a_hat = [[ZERO; MAX_L]; MAX_K];
    for r in 0..p.k {
        for s in 0..p.l {
            a_hat[r][s] = rej_ntt_poly(rho, s as u8, r as u8);
        }
    }
    a_hat
}

/// Algorithm 33: the secret vectors s1 (l polynomials) and s2 (k polynomials).
pub fn expand_s(p: Params, rho_prime: &[u8], s1: &mut [Poly], s2: &mut [Poly]) {
    for r in 0..p.l {
        s1[r] = rej_bounded_poly(rho_prime, r as u16, p.eta);
    }
    for r in 0..p.k {
        s2[r] = rej_bounded_poly(rho_prime, (r + p.l) as u16, p.eta);
    }
}

/// Algorithm 34: the mask vector y (l polynomials), numbers in [−γ₁ + 1, γ₁].
pub fn expand_mask(p: Params, rho: &[u8], kappa: u32, y: &mut [Poly]) {
    // 32·c bytes per polynomial, c = 1 + bitlen(γ₁ − 1)
    let poly_len = 32 * (1 + bit_length(p.gamma1 - 1)) as usize;
    let mut v = [0u8; 640];
    for r in 0..p.l {
        let mut sponge = Sponge::shake256();
        sponge.absorb(rho);
        // IntegerToBytes(κ + r, 2) keeps the low 16 bits
        sponge.absorb(&((kappa + r as u32) as u16).to_le_bytes());
        sponge.squeeze(&mut v[..poly_len]);
        // Every packed number is in range, since a + b = 2γ₁ − 1
        bit_unpack(&v[..poly_len], p.gamma1 - 1, p.gamma1, &mut y[r]);
    }
    wipe_bytes(&mut v);
}
