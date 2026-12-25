//! The verifier's limit on z (FIPS 204 Algorithm 8, line 13). NIST's files have
//! no signature that only this limit rejects.

use std::vec::Vec;

use crate::dsa::encode::{pk_encode, sig_encode, w1_encode};
use crate::dsa::ml_dsa::verify_with_mu;
use crate::dsa::params::{MAX_K, MAX_L, ML_DSA_44, ML_DSA_65, ML_DSA_87, Params};
use crate::math::field::Q;
use crate::math::ntt::{multiply, ntt, ntt_inverse};
use crate::math::poly::{Poly, ZERO, add};
use crate::math::rounding::high_bits;
use crate::math::sample::expand_a;
use crate::sha3::sponge::Sponge;

/// A·v, for the matrix A that comes from ρ.
pub fn matrix_times(p: Params, rho: &[u8], v: &[Poly]) -> [Poly; MAX_K] {
    let a_hat = expand_a(p, rho);
    let mut product = [ZERO; MAX_K];
    for i in 0..p.k {
        for j in 0..p.l {
            let mut v_hat = v[j];
            ntt(&mut v_hat);
            product[i] = add(&product[i], &multiply(&a_hat[i][j], &v_hat));
        }
        ntt_inverse(&mut product[i]);
    }
    product
}

/// A verifying key with t1 = 0, and a signature on `mu` that holds the given z.
///
/// With t1 = 0 the challenge drops out of w′ = A·z − c·t1·2ᵈ, so every z gives
/// a signature that is right in all but, possibly, the size of z.
fn key_and_signature(p: Params, mu: &[u8; 64], z: &[Poly]) -> (Vec<u8>, Vec<u8>) {
    let rho = [7u8; 32];
    let mut pk = std::vec![0u8; p.verifying_key_len()];
    pk_encode(p, &rho, &[ZERO; MAX_K], &mut pk);

    // w1 = HighBits(A·z)
    let mut w1 = matrix_times(p, &rho, z);
    for i in 0..p.k {
        for j in 0..256 {
            w1[i][j] = high_bits(w1[i][j], p.gamma2);
        }
    }

    // σ = H(μ ‖ w1Encode(w1), λ/4) ‖ z ‖ h, with no hints
    let mut w1_bytes = std::vec![0u8; p.k * p.w1_poly_len()];
    w1_encode(p, &w1, &mut w1_bytes);
    let mut c_tilde = std::vec![0u8; p.c_tilde_len()];
    let mut sponge = Sponge::shake256();
    sponge.absorb(mu);
    sponge.absorb(&w1_bytes);
    sponge.squeeze(&mut c_tilde);
    let mut sig = std::vec![0u8; p.signature_len()];
    sig_encode(p, &c_tilde, z, &[ZERO; MAX_K], &mut sig);
    (pk, sig)
}

/// ‖z‖∞ must be below γ₁ − β: one less passes, and γ₁ − β itself fails.
#[test]
fn verification_enforces_the_limit_on_z() {
    let mu = [9u8; 64];
    for p in [ML_DSA_44, ML_DSA_65, ML_DSA_87] {
        let limit = p.gamma1 - p.beta();
        // The first and the last number in z, with either sign
        for (i, j) in [(0, 0), (p.l - 1, 255)] {
            for (number, is_valid) in [
                (limit - 1, true),
                (Q - (limit - 1), true),
                (limit, false),
                (Q - limit, false),
            ] {
                let mut z = [ZERO; MAX_L];
                z[i][j] = number;
                let (pk, sig) = key_and_signature(p, &mu, &z);
                assert_eq!(
                    verify_with_mu(p, &pk, &mu, &sig),
                    is_valid,
                    "k = {}, z[{i}][{j}] = {number}",
                    p.k
                );
            }
        }
    }
}
