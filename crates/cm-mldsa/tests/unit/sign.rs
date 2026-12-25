//! The signing loop's attempt limit (FIPS 204 §6.2, footnote 10, and Appendix C)
//! and its check on the size of c·t0 (Algorithm 7).

use crate::dsa::ml_dsa::{
    MAX_SIGNING_ATTEMPTS, generate_from_seed, hash_public_key, sign_with_mu, verify_with_mu,
};
use crate::dsa::params::{ML_DSA_44, ML_DSA_65};
use crate::sha3::sponge::Sponge;
use crate::tests::hex;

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

/// NIST's cases in which one attempt passes every check but the one on c·t0:
/// the seed ξ, the message M′, and the signature's c̃. ML-DSA-44 almost never
/// fails that check, and the larger sets cannot.
///
/// They are the ML-DSA-44 rows of Table 1 in
/// <https://pages.nist.gov/ACVP/draft-celi-acvp-ml-dsa.html>. That table gives
/// each signature as its SHA-256; c̃ is from the signature with that hash.
const LARGE_CT0_CASES: [[&str; 3]; 5] = [
    [
        "5c624fcc1862452452d0c665840d8237f43108e5499edcdc108fbc49d596e4b7",
        "951fdf5473a4cba6d9e5b5db7e79fb8173921ba5b13e9271401b8f907b8b7d5b",
        "2132897f7c439d945eafd0ceba89cf4f69504ccc943b0ae46f7dcab1c86f1b9c",
    ],
    [
        "836eabedb4d2cd9be6a4d957cf5ee6bf489304136864c55c2c5f01da5047d18b",
        "199a0ab735e9004163dd02d319a61cfe81638e3bf47bb1e90e90d6e3ea545247",
        "0ac52c012d047f495f3c643fabc8157c0a1f0fd85a9aeca68fc2c191c3e86407",
    ],
    [
        "ca5a01e1ea6552cb5c9803462b94c2f1dc9d13bb17a6ace510d157056a2c6114",
        "8c8caca88fff52b9330510537b3701b3993f3726136a650f48f8604551550832",
        "2fd545a4af8a39ab4854b4c3ebcc3ee1e88a5358e715d413c446e6b9283dc296",
    ],
    [
        "9c005f1550b4f31855c6b92f978736733f37791cb39dd182d7ba5732bdc2483e",
        "b744343f30f7fee088998ba574e799f1bf3939c06c29bf9ac10f3588a57e21e2",
        "b35a56c889da381390725e77ed131cd334b5155bb8576c871af91b882422ede0",
    ],
    [
        "4fab5485b009399e8ae6fc3d3eefbfe8e09796e4477aabd5eb1cc908fa734de3",
        "7cab0fdcf4bea5f039137478aa45c9c48ef96d906fc49f6e2f138111bf1b4a4e",
        "c62c04dcd75736b5d0e724b9eae87d2f66d72bd1ffaec12d4b5eeabf49b6fc49",
    ],
];

/// An attempt with ‖c·t0‖∞ ≥ γ₂ is rejected. Without that check, c̃ would be
/// the one from that attempt.
#[test]
fn signing_rejects_a_large_ct0() {
    let p = ML_DSA_44;
    for [seed, message, c_tilde] in LARGE_CT0_CASES {
        let mut pk = std::vec![0u8; p.verifying_key_len()];
        let mut sk = std::vec![0u8; p.signing_key_len()];
        generate_from_seed(p, &hex(seed).try_into().unwrap(), &mut pk, &mut sk);

        // μ = H(tr ‖ M′, 64)
        let mut mu = [0u8; 64];
        let mut sponge = Sponge::shake256();
        sponge.absorb(&hash_public_key(&pk));
        sponge.absorb(&hex(message));
        sponge.squeeze(&mut mu);

        let mut sig = std::vec![0u8; p.signature_len()];
        assert!(sign_with_mu(
            p,
            &sk,
            &mu,
            &[0u8; 32],
            &mut sig,
            MAX_SIGNING_ATTEMPTS
        ));
        assert_eq!(sig[..p.c_tilde_len()], hex(c_tilde), "ξ = {seed}");
    }
}
