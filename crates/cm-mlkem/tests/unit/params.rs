//! Sizes, checked against FIPS 203 Table 3.

use crate::kem::params::{MAX_CIPHERTEXT_LEN, MAX_K, ML_KEM_512, ML_KEM_768, ML_KEM_1024};
use crate::{ml_kem_512, ml_kem_768, ml_kem_1024};

#[test]
fn sizes_match_fips_203_table_3() {
    assert_eq!(ML_KEM_512.encapsulation_key_len(), 800);
    assert_eq!(ML_KEM_512.decapsulation_key_len(), 1632);
    assert_eq!(ML_KEM_512.ciphertext_len(), 768);

    assert_eq!(ML_KEM_768.encapsulation_key_len(), 1184);
    assert_eq!(ML_KEM_768.decapsulation_key_len(), 2400);
    assert_eq!(ML_KEM_768.ciphertext_len(), 1088);

    assert_eq!(ML_KEM_1024.encapsulation_key_len(), 1568);
    assert_eq!(ML_KEM_1024.decapsulation_key_len(), 3168);
    assert_eq!(ML_KEM_1024.ciphertext_len(), 1568);
}

#[test]
fn module_constants_match_their_parameter_sets() {
    assert_eq!(
        ml_kem_512::ENCAPSULATION_KEY_LEN,
        ML_KEM_512.encapsulation_key_len()
    );
    assert_eq!(
        ml_kem_512::DECAPSULATION_KEY_LEN,
        ML_KEM_512.decapsulation_key_len()
    );
    assert_eq!(ml_kem_512::CIPHERTEXT_LEN, ML_KEM_512.ciphertext_len());

    assert_eq!(
        ml_kem_768::ENCAPSULATION_KEY_LEN,
        ML_KEM_768.encapsulation_key_len()
    );
    assert_eq!(
        ml_kem_768::DECAPSULATION_KEY_LEN,
        ML_KEM_768.decapsulation_key_len()
    );
    assert_eq!(ml_kem_768::CIPHERTEXT_LEN, ML_KEM_768.ciphertext_len());

    assert_eq!(
        ml_kem_1024::ENCAPSULATION_KEY_LEN,
        ML_KEM_1024.encapsulation_key_len()
    );
    assert_eq!(
        ml_kem_1024::DECAPSULATION_KEY_LEN,
        ML_KEM_1024.decapsulation_key_len()
    );
    assert_eq!(ml_kem_1024::CIPHERTEXT_LEN, ML_KEM_1024.ciphertext_len());
}

#[test]
fn buffers_are_big_enough_for_every_set() {
    for p in [ML_KEM_512, ML_KEM_768, ML_KEM_1024] {
        assert!(p.k <= MAX_K);
        assert!(p.ciphertext_len() <= MAX_CIPHERTEXT_LEN);
        // sample_noise has room for η up to 3
        assert!(p.eta1 <= 3 && p.eta2 <= 3);
    }
}
