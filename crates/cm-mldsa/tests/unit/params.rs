//! Sizes, checked against FIPS 204 Tables 1 and 2.

use crate::dsa::params::{
    MAX_K, MAX_L, MAX_SIGNING_KEY_LEN, MAX_VERIFYING_KEY_LEN, MAX_W1_LEN, ML_DSA_44, ML_DSA_65,
    ML_DSA_87,
};
use crate::{ml_dsa_44, ml_dsa_65, ml_dsa_87};

#[test]
fn sizes_match_fips_204_table_2() {
    assert_eq!(ML_DSA_44.verifying_key_len(), 1312);
    assert_eq!(ML_DSA_44.signing_key_len(), 2560);
    assert_eq!(ML_DSA_44.signature_len(), 2420);

    assert_eq!(ML_DSA_65.verifying_key_len(), 1952);
    assert_eq!(ML_DSA_65.signing_key_len(), 4032);
    assert_eq!(ML_DSA_65.signature_len(), 3309);

    assert_eq!(ML_DSA_87.verifying_key_len(), 2592);
    assert_eq!(ML_DSA_87.signing_key_len(), 4896);
    assert_eq!(ML_DSA_87.signature_len(), 4627);
}

#[test]
fn beta_matches_fips_204_table_1() {
    assert_eq!(ML_DSA_44.beta(), 78);
    assert_eq!(ML_DSA_65.beta(), 196);
    assert_eq!(ML_DSA_87.beta(), 120);
    assert_eq!(ML_DSA_44.gamma2, 95_232);
    assert_eq!(ML_DSA_65.gamma2, 261_888);
}

#[test]
fn module_constants_match_their_parameter_sets() {
    assert_eq!(ml_dsa_44::VERIFYING_KEY_LEN, ML_DSA_44.verifying_key_len());
    assert_eq!(ml_dsa_44::SIGNING_KEY_LEN, ML_DSA_44.signing_key_len());
    assert_eq!(ml_dsa_44::SIGNATURE_LEN, ML_DSA_44.signature_len());

    assert_eq!(ml_dsa_65::VERIFYING_KEY_LEN, ML_DSA_65.verifying_key_len());
    assert_eq!(ml_dsa_65::SIGNING_KEY_LEN, ML_DSA_65.signing_key_len());
    assert_eq!(ml_dsa_65::SIGNATURE_LEN, ML_DSA_65.signature_len());

    assert_eq!(ml_dsa_87::VERIFYING_KEY_LEN, ML_DSA_87.verifying_key_len());
    assert_eq!(ml_dsa_87::SIGNING_KEY_LEN, ML_DSA_87.signing_key_len());
    assert_eq!(ml_dsa_87::SIGNATURE_LEN, ML_DSA_87.signature_len());
}

#[test]
fn buffers_are_big_enough_for_every_set() {
    for p in [ML_DSA_44, ML_DSA_65, ML_DSA_87] {
        assert!(p.k <= MAX_K && p.l <= MAX_L);
        assert!(p.verifying_key_len() <= MAX_VERIFYING_KEY_LEN);
        assert!(p.signing_key_len() <= MAX_SIGNING_KEY_LEN);
        assert!(p.k * p.w1_poly_len() <= MAX_W1_LEN);
        // expand_mask's buffer, and the c̃ buffers
        assert!(p.z_poly_len() <= 640);
        assert!(p.c_tilde_len() <= 64);
        // The hint fits in a byte per position
        assert!(p.omega + p.k <= 255);
        // rej_bounded_poly handles η = 2 and η = 4
        assert!(p.eta == 2 || p.eta == 4);
    }
}
