//! NIST's internal-interface vectors (M′ or μ given directly), which the public API does not reach.

// Compile the private algorithms here so the repository can exercise
// internal ACVP entry points without exporting them from the library.
#[allow(dead_code)]
#[path = "../src/common/mod.rs"]
mod common;
#[path = "common/data.rs"]
mod data;
#[allow(dead_code)]
#[path = "../src/dsa/mod.rs"]
mod dsa;
#[allow(dead_code)]
#[path = "common/json.rs"]
mod json;
#[allow(dead_code)]
#[path = "../src/math/mod.rs"]
mod math;
#[allow(dead_code)]
#[path = "../src/secret/mod.rs"]
mod secret;
#[allow(dead_code)]
#[path = "../src/sha3/mod.rs"]
mod sha3;

use crate::dsa::ml_dsa::{
    MAX_SIGNING_ATTEMPTS, generate_from_seed, hash_public_key, sign_with_mu, signing_key_is_valid,
    verify_with_mu,
};
use crate::dsa::params::{ML_DSA_44, ML_DSA_65, ML_DSA_87, Params};
use crate::sha3::sponge::Sponge;
use data::{hex, read_test_file};
use json::Json;

/// The parameter set with this name.
fn params_for(name: &str) -> Params {
    match name {
        "ML-DSA-44" => ML_DSA_44,
        "ML-DSA-65" => ML_DSA_65,
        "ML-DSA-87" => ML_DSA_87,
        _ => panic!("unknown parameter set {name}"),
    }
}

/// μ for a test: given directly, or H(tr ‖ M′, 64) with M′ given.
fn mu_for(test: &Json, external_mu: bool, pk: &[u8]) -> [u8; 64] {
    let mut mu = [0u8; 64];
    if external_mu {
        mu.copy_from_slice(&hex(test.get("mu").text()));
    } else {
        let mut sponge = Sponge::shake256();
        sponge.absorb(&hash_public_key(pk));
        sponge.absorb(&hex(test.get("message").text()));
        sponge.squeeze(&mut mu);
    }
    mu
}

/// Signs every internal-interface test in a sigGen file and checks the signature.
fn check_internal_signing(file: &str, expected_count: usize) {
    let tests = Json::parse(&read_test_file(file));
    let mut count = 0;
    for group in tests.get("testGroups").items() {
        if group.get("signatureInterface").text() != "internal" {
            continue;
        }
        let p = params_for(group.get("parameterSet").text());
        let external_mu = group.get("externalMu").boolean();
        let deterministic = group.get("deterministic").boolean();
        for test in group.get("tests").items() {
            let id = test.get("tcId").number();
            let pk = hex(test.get("pk").text());
            let sk = hex(test.get("sk").text());

            // FIPS204-tr1 also gives the seed: it must make the same keys
            if test.has("seed") {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&hex(test.get("seed").text()));
                let mut pk_from_seed = std::vec![0u8; p.verifying_key_len()];
                let mut sk_from_seed = std::vec![0u8; p.signing_key_len()];
                generate_from_seed(p, &seed, &mut pk_from_seed, &mut sk_from_seed);
                assert_eq!(
                    pk_from_seed, pk,
                    "{file} test {id}: verifying key from seed"
                );
                assert_eq!(sk_from_seed, sk, "{file} test {id}: signing key from seed");
            }
            assert!(
                signing_key_is_valid(p, &sk),
                "{file} test {id}: signing key check"
            );

            // rnd is 32 zero bytes when deterministic
            let mut rnd = [0u8; 32];
            if !deterministic {
                rnd.copy_from_slice(&hex(test.get("rnd").text()));
            }
            let mu = mu_for(test, external_mu, &pk);
            let mut signature = std::vec![0u8; p.signature_len()];
            assert!(
                sign_with_mu(p, &sk, &mu, &rnd, &mut signature, MAX_SIGNING_ATTEMPTS),
                "{file} test {id}: signing gave up"
            );
            assert_eq!(
                signature,
                hex(test.get("signature").text()),
                "{file} test {id}: signature"
            );
            assert!(
                verify_with_mu(p, &pk, &mu, &signature),
                "{file} test {id}: verification"
            );
            count += 1;
        }
    }
    assert_eq!(count, expected_count, "{file}: number of internal tests");
}

#[test]
fn internal_signing_matches_nist() {
    check_internal_signing("ML-DSA-sigGen-FIPS204.json", 180);
}

#[test]
fn internal_signing_matches_nist_tr1() {
    check_internal_signing("ML-DSA-sigGen-FIPS204-tr1.json", 360);
}

#[test]
fn internal_verification_matches_nist() {
    let tests = Json::parse(&read_test_file("ML-DSA-sigVer-FIPS204.json"));
    let mut count = 0;
    let mut rejections = 0;
    for group in tests.get("testGroups").items() {
        if group.get("signatureInterface").text() != "internal" {
            continue;
        }
        let p = params_for(group.get("parameterSet").text());
        let external_mu = group.get("externalMu").boolean();
        for test in group.get("tests").items() {
            let id = test.get("tcId").number();
            let pk = hex(test.get("pk").text());
            let mu = mu_for(test, external_mu, &pk);
            let signature = hex(test.get("signature").text());
            let passed = test.get("testPassed").boolean();
            let reason = test.get("reason").text();
            assert_eq!(
                verify_with_mu(p, &pk, &mu, &signature),
                passed,
                "test {id} ({reason})"
            );
            count += 1;
            rejections += !passed as usize;
        }
    }
    assert_eq!(count, 90);
    assert!(rejections > 0);
}
