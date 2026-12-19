//! NIST's internal-interface vectors (M′ given directly), which the public API
//! does not reach.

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
#[path = "../src/secret/mod.rs"]
mod secret;
#[allow(dead_code)]
#[path = "../src/sha2/mod.rs"]
mod sha2;
#[allow(dead_code)]
#[path = "../src/sha3/mod.rs"]
mod sha3;

use std::sync::OnceLock;

use crate::dsa::params::*;
use crate::dsa::slh_dsa::{sign_internal, verify_internal};
use data::{hex, read_test_file};
use json::Json;

/// NIST's signing file, parsed once for all the tests.
fn signature_generation_file() -> &'static Json {
    static FILE: OnceLock<Json> = OnceLock::new();
    FILE.get_or_init(|| Json::parse(&read_test_file("SLH-DSA-sigGen-FIPS205.json")))
}

/// NIST's verification file, parsed once for all the tests.
fn signature_verification_file() -> &'static Json {
    static FILE: OnceLock<Json> = OnceLock::new();
    FILE.get_or_init(|| Json::parse(&read_test_file("SLH-DSA-sigVer-FIPS205.json")))
}

/// The internal-interface groups for one parameter set in a file.
fn internal_groups<'a>(file: &'a Json, set: &str) -> std::vec::Vec<&'a Json> {
    let mut groups = std::vec::Vec::new();
    for group in file.get("testGroups").items() {
        if group.get("parameterSet").text() == set
            && group.get("signatureInterface").text() == "internal"
        {
            groups.push(group);
        }
    }
    groups
}

/// Signs every internal-interface test for `set` and checks the signature:
/// deterministic signing uses PK.seed as opt_rand (FIPS 205 §9.2).
fn check_internal_signing(p: Params, set: &str) {
    let n = p.n;
    let mut count = 0;
    for group in internal_groups(signature_generation_file(), set) {
        let deterministic = group.get("deterministic").boolean();
        for test in group.get("tests").items() {
            let id = test.get("tcId").number();
            let sk = hex(test.get("sk").text());
            let pk = hex(test.get("pk").text());
            let message = hex(test.get("message").text());
            let opt_rand = if deterministic {
                sk[2 * n..3 * n].to_vec()
            } else {
                hex(test.get("additionalRandomness").text())
            };
            let mut signature = std::vec![0u8; p.signature_len()];
            sign_internal(p, &sk, &[&message], &opt_rand, &mut signature);
            assert_eq!(
                signature,
                hex(test.get("signature").text()),
                "{set} test {id}"
            );
            assert!(
                verify_internal(p, &pk, &[&message], &signature),
                "{set} test {id}"
            );
            count += 1;
        }
    }
    // 7 deterministic and 7 hedged
    assert_eq!(count, 14, "{set}");
}

/// Verifies every internal-interface test for `set`, signatures of the wrong
/// length included (Algorithm 20, line 1).
fn check_internal_verification(p: Params, set: &str) {
    let mut count = 0;
    let mut rejections = 0;
    for group in internal_groups(signature_verification_file(), set) {
        for test in group.get("tests").items() {
            let id = test.get("tcId").number();
            let reason = test.get("reason").text();
            let passed = test.get("testPassed").boolean();
            let pk = hex(test.get("pk").text());
            let message = hex(test.get("message").text());
            let signature = hex(test.get("signature").text());
            assert_eq!(
                verify_internal(p, &pk, &[&message], &signature),
                passed,
                "{set} test {id} ({reason})"
            );
            count += 1;
            rejections += !passed as usize;
        }
    }
    assert_eq!(count, 14, "{set}");
    assert_eq!(rejections, 12, "{set}");
}

/// Every parameter set, with its name in NIST's files.
const SETS: [(Params, &str); 12] = [
    (SLH_DSA_SHA2_128S, "SLH-DSA-SHA2-128s"),
    (SLH_DSA_SHAKE_128S, "SLH-DSA-SHAKE-128s"),
    (SLH_DSA_SHA2_128F, "SLH-DSA-SHA2-128f"),
    (SLH_DSA_SHAKE_128F, "SLH-DSA-SHAKE-128f"),
    (SLH_DSA_SHA2_192S, "SLH-DSA-SHA2-192s"),
    (SLH_DSA_SHAKE_192S, "SLH-DSA-SHAKE-192s"),
    (SLH_DSA_SHA2_192F, "SLH-DSA-SHA2-192f"),
    (SLH_DSA_SHAKE_192F, "SLH-DSA-SHAKE-192f"),
    (SLH_DSA_SHA2_256S, "SLH-DSA-SHA2-256s"),
    (SLH_DSA_SHAKE_256S, "SLH-DSA-SHAKE-256s"),
    (SLH_DSA_SHA2_256F, "SLH-DSA-SHA2-256f"),
    (SLH_DSA_SHAKE_256F, "SLH-DSA-SHAKE-256f"),
];

#[test]
fn internal_verification_matches_nist() {
    for (p, set) in SETS {
        check_internal_verification(p, set);
    }
}

// Signing takes up to a second with the `s` sets, so each set has its own
// test, and the tests run in parallel.

#[test]
fn internal_signing_matches_nist_sha2_128s() {
    check_internal_signing(SLH_DSA_SHA2_128S, "SLH-DSA-SHA2-128s");
}

#[test]
fn internal_signing_matches_nist_shake_128s() {
    check_internal_signing(SLH_DSA_SHAKE_128S, "SLH-DSA-SHAKE-128s");
}

#[test]
fn internal_signing_matches_nist_sha2_128f() {
    check_internal_signing(SLH_DSA_SHA2_128F, "SLH-DSA-SHA2-128f");
}

#[test]
fn internal_signing_matches_nist_shake_128f() {
    check_internal_signing(SLH_DSA_SHAKE_128F, "SLH-DSA-SHAKE-128f");
}

#[test]
fn internal_signing_matches_nist_sha2_192s() {
    check_internal_signing(SLH_DSA_SHA2_192S, "SLH-DSA-SHA2-192s");
}

#[test]
fn internal_signing_matches_nist_shake_192s() {
    check_internal_signing(SLH_DSA_SHAKE_192S, "SLH-DSA-SHAKE-192s");
}

#[test]
fn internal_signing_matches_nist_sha2_192f() {
    check_internal_signing(SLH_DSA_SHA2_192F, "SLH-DSA-SHA2-192f");
}

#[test]
fn internal_signing_matches_nist_shake_192f() {
    check_internal_signing(SLH_DSA_SHAKE_192F, "SLH-DSA-SHAKE-192f");
}

#[test]
fn internal_signing_matches_nist_sha2_256s() {
    check_internal_signing(SLH_DSA_SHA2_256S, "SLH-DSA-SHA2-256s");
}

#[test]
fn internal_signing_matches_nist_shake_256s() {
    check_internal_signing(SLH_DSA_SHAKE_256S, "SLH-DSA-SHAKE-256s");
}

#[test]
fn internal_signing_matches_nist_sha2_256f() {
    check_internal_signing(SLH_DSA_SHA2_256F, "SLH-DSA-SHA2-256f");
}

#[test]
fn internal_signing_matches_nist_shake_256f() {
    check_internal_signing(SLH_DSA_SHAKE_256F, "SLH-DSA-SHAKE-256f");
}
