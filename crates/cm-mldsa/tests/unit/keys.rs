//! The range check on s1 and s2 in an imported signing key (FIPS 204 Algorithm 25).

use std::vec::Vec;

use crate::dsa::encode::{SigningKeyParts, pk_encode, sk_encode};
use crate::dsa::ml_dsa::{hash_public_key, signing_key_is_valid};
use crate::dsa::params::{MAX_K, ML_DSA_44, ML_DSA_65, ML_DSA_87, Params};
use crate::math::field::Q;
use crate::math::poly::{ZERO, add};
use crate::math::rounding::power2round;
use crate::tests::verify::matrix_times;

/// The signing key that holds the s1 and s2 in `parts`, with the t0 and tr that match them.
fn signing_key(p: Params, parts: &mut SigningKeyParts) -> Vec<u8> {
    // t = A·s1 + s2, split into t1 and t0
    let product = matrix_times(p, &parts.rho, &parts.s1);
    let mut t1 = [ZERO; MAX_K];
    for i in 0..p.k {
        let t = add(&product[i], &parts.s2[i]);
        for j in 0..256 {
            (t1[i][j], parts.t0[i][j]) = power2round(t[j]);
        }
    }

    let mut pk = std::vec![0u8; p.verifying_key_len()];
    pk_encode(p, &parts.rho, &t1, &mut pk);
    parts.tr = hash_public_key(&pk);
    let mut sk = std::vec![0u8; p.signing_key_len()];
    sk_encode(p, parts, &mut sk);
    sk
}

/// In every polynomial of s1 and s2, −η passes and −η − 1 fails, although t0
/// and tr match. The encoding cannot hold a number above η.
#[test]
fn signing_key_import_enforces_the_range_of_s1_and_s2() {
    for p in [ML_DSA_44, ML_DSA_65, ML_DSA_87] {
        for i in 0..p.l + p.k {
            for (number, is_valid) in [(Q - p.eta, true), (Q - p.eta - 1, false)] {
                let mut parts = SigningKeyParts::empty();
                if i < p.l {
                    parts.s1[i][255] = number;
                } else {
                    parts.s2[i - p.l][255] = number;
                }
                let sk = signing_key(p, &mut parts);
                assert_eq!(
                    signing_key_is_valid(p, &sk),
                    is_valid,
                    "k = {}, polynomial {i} of s1 ‖ s2, number {number}",
                    p.k
                );
            }
        }
    }
}
