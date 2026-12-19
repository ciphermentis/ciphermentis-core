//! The signing loop's attempt limit (FIPS 204 §6.2, footnote 10, and Appendix C).

use crate::dsa::ml_dsa::{MAX_SIGNING_ATTEMPTS, generate_from_seed, sign_with_mu, verify_with_mu};
use crate::dsa::params::ML_DSA_65;

/// A limit one short of what a μ needs gives up and writes nothing; a limit
/// just big enough gives the same signature as the full limit.
#[test]
fn signing_stops_exactly_at_the_attempt_limit() {
    let p = ML_DSA_65;
    let mut pk = std::vec![0u8; p.verifying_key_len()];
    let mut sk = std::vec![0u8; p.signing_key_len()];
    generate_from_seed(p, &[7u8; 32], &mut pk, &mut sk);
    let rnd = [0u8; 32];

    let mut checked_a_failure = false;
    for i in 0..8u8 {
        let mu = [i; 64];
        let mut full = std::vec![0u8; p.signature_len()];
        assert!(sign_with_mu(
            p,
            &sk,
            &mu,
            &rnd,
            &mut full,
            MAX_SIGNING_ATTEMPTS
        ));
        assert!(verify_with_mu(p, &pk, &mu, &full));

        // The fewest attempts this μ needs
        let mut limited = std::vec![0u8; p.signature_len()];
        let needed = (1..=MAX_SIGNING_ATTEMPTS)
            .find(|&n| sign_with_mu(p, &sk, &mu, &rnd, &mut limited, n))
            .unwrap();
        assert_eq!(limited, full, "μ = [{i}; 64], limit {needed}: signature");

        // One fewer gives up, and leaves the signature buffer untouched
        if needed > 1 {
            let original = std::vec![0xa5u8; p.signature_len()];
            let mut failed = original.clone();
            assert!(!sign_with_mu(p, &sk, &mu, &rnd, &mut failed, needed - 1));
            assert_eq!(
                failed,
                original,
                "μ = [{i}; 64], limit {}: output after giving up",
                needed - 1
            );
            checked_a_failure = true;
        }
    }
    assert!(checked_a_failure, "every μ signed at its first attempt");
}
