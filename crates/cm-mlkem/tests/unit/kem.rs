//! A decapsulation key check that NIST's files don't cover.

use crate::kem::hash;
use crate::kem::ml_kem::{
    decapsulation_key_hash_is_valid, decapsulation_key_is_valid, generate_from_seed,
};
use crate::kem::params::{ML_KEM_512, ML_KEM_768, ML_KEM_1024};

#[test]
fn decapsulation_key_with_an_invalid_stored_encapsulation_key_is_rejected() {
    for p in [ML_KEM_512, ML_KEM_768, ML_KEM_1024] {
        let k = p.k;

        // A valid key
        let mut ek = std::vec![0u8; p.encapsulation_key_len()];
        let mut dk = std::vec![0u8; p.decapsulation_key_len()];
        generate_from_seed(p, &[1; 32], &[2; 32], &mut ek, &mut dk);
        assert!(decapsulation_key_is_valid(p, &dk));

        // Break the stored encapsulation key, then fix the hash to match
        dk[384 * k] = 0xff;
        dk[384 * k + 1] |= 0x0f;
        let new_hash = hash::h(&dk[384 * k..768 * k + 32]);
        dk[768 * k + 32..768 * k + 64].copy_from_slice(&new_hash);

        // The hash passes, but the full check catches it
        assert!(decapsulation_key_hash_is_valid(p, &dk));
        assert!(!decapsulation_key_is_valid(p, &dk));
    }
}
