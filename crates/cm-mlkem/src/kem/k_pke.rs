//! K-PKE: the encryption scheme inside ML-KEM (FIPS 203 §5).

use crate::kem::hash;
use crate::kem::params::{MAX_K, Params};
use crate::math::encode::{byte_decode, byte_encode, compress_poly, decompress_poly};
use crate::math::ntt::{multiply, ntt, ntt_inverse};
use crate::math::poly;
use crate::math::poly::{Poly, ZERO};
use crate::math::sample::{sample_ntt, sample_poly_cbd};
use crate::secret::wipe::{wipe_bytes, wipe_poly, wipe_polys};

/// Where polynomial `i` sits in encoded bytes, `d` bits per number.
fn poly_bytes(d: usize, i: usize) -> core::ops::Range<usize> {
    32 * d * i..32 * d * (i + 1)
}

/// The matrix A, made from the seed ρ.
fn generate_matrix(p: Params, rho: &[u8; 32]) -> [[Poly; MAX_K]; MAX_K] {
    let mut a = [[ZERO; MAX_K]; MAX_K];
    for i in 0..p.k {
        for j in 0..p.k {
            a[i][j] = sample_ntt(rho, j as u8, i as u8);
        }
    }
    a
}

/// A noise polynomial from `seed` and `counter`.
fn sample_noise(eta: usize, seed: &[u8; 32], counter: u8) -> Poly {
    let mut bytes = [0u8; 64 * 3];
    hash::prf(eta, seed, counter, &mut bytes[..64 * eta]);
    let noise = sample_poly_cbd(eta, &bytes[..64 * eta]);
    wipe_bytes(&mut bytes);
    noise
}

/// Algorithm 13: makes the encryption key `ek` and decryption key `dk` from seed `d`.
pub fn generate_keys(p: Params, d: &[u8; 32], ek: &mut [u8], dk: &mut [u8]) {
    let k = p.k;

    // Split the seed into ρ (public) and σ (secret)
    let (rho, mut sigma) = hash::g(d, &[k as u8]);

    // Matrix A
    let a = generate_matrix(p, &rho);

    // Secret s and noise e
    let mut s = [ZERO; MAX_K];
    let mut e = [ZERO; MAX_K];
    for i in 0..k {
        s[i] = sample_noise(p.eta1, &sigma, i as u8);
        e[i] = sample_noise(p.eta1, &sigma, (k + i) as u8);
    }

    // To NTT form
    for i in 0..k {
        ntt(&mut s[i]);
        ntt(&mut e[i]);
    }

    // t = A·s + e; ek = t ‖ ρ; dk = s
    for i in 0..k {
        let mut t = e[i];
        for j in 0..k {
            t = poly::add(&t, &multiply(&a[i][j], &s[j]));
        }
        byte_encode(12, &t, &mut ek[poly_bytes(12, i)]);
        byte_encode(12, &s[i], &mut dk[poly_bytes(12, i)]);
    }
    ek[384 * k..384 * k + 32].copy_from_slice(&rho);

    // Wipe secrets
    wipe_bytes(&mut sigma);
    wipe_polys(&mut s);
    wipe_polys(&mut e);
}

/// Algorithm 14: encrypts the 32-byte message `m` into `c`, using randomness `r`.
pub fn encrypt(p: Params, ek: &[u8], m: &[u8; 32], r: &[u8; 32], c: &mut [u8]) {
    let k = p.k;

    // Read t and ρ from ek
    let mut t = [ZERO; MAX_K];
    for i in 0..k {
        byte_decode(12, &ek[poly_bytes(12, i)], &mut t[i]);
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[384 * k..384 * k + 32]);

    // Matrix A
    let a = generate_matrix(p, &rho);

    // Random y, and noise e₁ and e₂
    let mut y = [ZERO; MAX_K];
    let mut e1 = [ZERO; MAX_K];
    for i in 0..k {
        y[i] = sample_noise(p.eta1, r, i as u8);
        e1[i] = sample_noise(p.eta2, r, (k + i) as u8);
    }
    let mut e2 = sample_noise(p.eta2, r, (2 * k) as u8);

    // y to NTT form
    for i in 0..k {
        ntt(&mut y[i]);
    }

    // u = Aᵀ·y + e₁, compressed into the first part of c
    let mut u = ZERO;
    for i in 0..k {
        u = ZERO;
        for j in 0..k {
            u = poly::add(&u, &multiply(&a[j][i], &y[j]));
        }
        ntt_inverse(&mut u);
        u = poly::add(&u, &e1[i]);
        compress_poly(p.du, &mut u);
        byte_encode(p.du, &u, &mut c[poly_bytes(p.du, i)]);
    }

    // The message as a polynomial μ
    let mut mu = ZERO;
    byte_decode(1, m, &mut mu);
    decompress_poly(1, &mut mu);

    // v = tᵀ·y + e₂ + μ, compressed into the second part of c
    let mut v = ZERO;
    for j in 0..k {
        v = poly::add(&v, &multiply(&t[j], &y[j]));
    }
    ntt_inverse(&mut v);
    v = poly::add(&v, &e2);
    v = poly::add(&v, &mu);
    compress_poly(p.dv, &mut v);
    let c2_start = 32 * p.du * k;
    byte_encode(p.dv, &v, &mut c[c2_start..c2_start + 32 * p.dv]);

    // Wipe secrets
    wipe_polys(&mut y);
    wipe_polys(&mut e1);
    wipe_poly(&mut e2);
    wipe_poly(&mut mu);
    wipe_poly(&mut u);
    wipe_poly(&mut v);
}

/// Algorithm 15: decrypts `c` and returns the 32-byte message.
pub fn decrypt(p: Params, dk: &[u8], c: &[u8]) -> [u8; 32] {
    let k = p.k;

    // Read u from c, in NTT form
    let mut u = [ZERO; MAX_K];
    for i in 0..k {
        byte_decode(p.du, &c[poly_bytes(p.du, i)], &mut u[i]);
        decompress_poly(p.du, &mut u[i]);
        ntt(&mut u[i]);
    }

    // Read v from c
    let c2_start = 32 * p.du * k;
    let mut v = ZERO;
    byte_decode(p.dv, &c[c2_start..c2_start + 32 * p.dv], &mut v);
    decompress_poly(p.dv, &mut v);

    // Read s from dk
    let mut s = [ZERO; MAX_K];
    for i in 0..k {
        byte_decode(12, &dk[poly_bytes(12, i)], &mut s[i]);
    }

    // w = v − sᵀ·u
    let mut w = ZERO;
    for j in 0..k {
        w = poly::add(&w, &multiply(&s[j], &u[j]));
    }
    ntt_inverse(&mut w);
    w = poly::sub(&v, &w);

    // The message from w
    compress_poly(1, &mut w);
    let mut m = [0u8; 32];
    byte_encode(1, &w, &mut m);

    // Wipe secrets
    wipe_polys(&mut s);
    wipe_poly(&mut w);
    m
}
