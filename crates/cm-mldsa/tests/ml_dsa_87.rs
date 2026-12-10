//! ML-DSA-87 tests: NIST's test files, answers from OpenSSL, then behaviour.

mod common;

use cm_mldsa::Error;
use cm_mldsa::ml_dsa_87::{
    SIGNATURE_LEN, SIGNING_KEY_LEN, Signature, SigningKey, VERIFYING_KEY_LEN, VerifyingKey,
    generate,
};
use common::json::Json;
use common::{FailingRng, FailsLaterRng, ReplayRng, TestRng, hex, is_pure_external, test_groups};

// This parameter set's name in NIST's files
const SET: &str = "ML-DSA-87";

/// The bytes of a hex field in a NIST test.
fn field(test: &Json, name: &str) -> Vec<u8> {
    hex(test.get(name).text())
}

/// A key pair from a fixed test seed.
fn test_keys(seed: u64) -> (VerifyingKey, SigningKey) {
    generate(&mut TestRng::new(seed)).unwrap()
}

// NIST test files -------------------------------------------------------------

#[test]
fn acvp_key_generation() {
    let mut count = 0;
    for group in test_groups(common::KEY_GENERATION_TESTS, SET) {
        for test in group.get("tests").items() {
            let id = test.get("tcId").number();

            // Feed NIST's seed ξ as the "random" bytes
            let mut rng = ReplayRng::new(field(test, "seed"));
            let (verifying_key, signing_key) = generate(&mut rng).unwrap();
            assert!(rng.is_used_up());
            assert_eq!(
                verifying_key.as_bytes()[..],
                field(test, "pk")[..],
                "test {id}: verifying key"
            );
            assert_eq!(
                signing_key.as_bytes()[..],
                field(test, "sk")[..],
                "test {id}: signing key"
            );

            // The signing key imports, and gives back the verifying key
            let imported = SigningKey::from_bytes(signing_key.as_bytes()).unwrap();
            assert_eq!(imported.verifying_key(), verifying_key, "test {id}");
            count += 1;
        }
    }
    assert_eq!(count, 25);
}

#[test]
fn acvp_signing() {
    let mut count = 0;
    for file in common::SIGNATURE_GENERATION_TESTS {
        for group in test_groups(file, SET) {
            if !is_pure_external(&group) {
                continue;
            }
            let deterministic = group.get("deterministic").boolean();
            for test in group.get("tests").items() {
                let id = test.get("tcId").number();
                let signing_key = SigningKey::from_bytes(&field(test, "sk")).unwrap();
                let verifying_key = VerifyingKey::from_bytes(&field(test, "pk")).unwrap();
                assert_eq!(
                    signing_key.verifying_key(),
                    verifying_key,
                    "{file} test {id}"
                );

                // FIPS204-tr1 also gives the seed: it must make the same keys
                if test.has("seed") {
                    let (from_seed_verifying, from_seed_signing) =
                        generate(&mut ReplayRng::new(field(test, "seed"))).unwrap();
                    assert_eq!(from_seed_verifying, verifying_key, "{file} test {id}: seed");
                    assert_eq!(
                        from_seed_signing.as_bytes(),
                        signing_key.as_bytes(),
                        "{file} test {id}: seed"
                    );
                }

                let message = field(test, "message");
                let context = field(test, "context");
                let signature = if deterministic {
                    signing_key.sign_deterministic(&message, &context).unwrap()
                } else {
                    // Feed NIST's rnd as the "random" bytes
                    let mut rng = ReplayRng::new(field(test, "rnd"));
                    let signature = signing_key.sign(&mut rng, &message, &context).unwrap();
                    assert!(rng.is_used_up());
                    signature
                };
                assert_eq!(
                    signature.as_bytes()[..],
                    field(test, "signature")[..],
                    "{file} test {id}"
                );
                verifying_key
                    .verify(&message, &context, &signature)
                    .unwrap();
                count += 1;
            }
        }
    }
    // 30 from FIPS204, 60 from FIPS204-tr1
    assert_eq!(count, 90);
}

#[test]
fn acvp_verification() {
    let mut count = 0;
    let mut rejections = 0;
    for group in test_groups(common::SIGNATURE_VERIFICATION_TESTS, SET) {
        if !is_pure_external(&group) {
            continue;
        }
        for test in group.get("tests").items() {
            let id = test.get("tcId").number();
            let reason = test.get("reason").text();
            let passed = test.get("testPassed").boolean();
            let verifying_key = VerifyingKey::from_bytes(&field(test, "pk")).unwrap();
            let signature = Signature::from_bytes(&field(test, "signature")).unwrap();
            let result =
                verifying_key.verify(&field(test, "message"), &field(test, "context"), &signature);
            if passed {
                assert_eq!(result, Ok(()), "test {id} ({reason})");
            } else {
                assert_eq!(result, Err(Error::InvalidSignature), "test {id} ({reason})");
                rejections += 1;
            }
            count += 1;
        }
    }
    assert_eq!(count, 15);
    assert!(rejections > 0);
}

// Answers from OpenSSL --------------------------------------------------------

#[test]
fn empty_message_signatures_match_openssl() {
    let mut count = 0;
    for group in test_groups(common::EMPTY_MESSAGE_TESTS, SET) {
        for test in group.get("tests").items() {
            let id = test.get("tcId").number();
            let message = field(test, "message");
            assert!(message.is_empty(), "test {id}");
            let context = field(test, "context");
            let (verifying_key, signing_key) =
                generate(&mut ReplayRng::new(field(test, "seed"))).unwrap();
            let signature = if test.get("deterministic").boolean() {
                signing_key.sign_deterministic(&message, &context).unwrap()
            } else {
                let mut rng = ReplayRng::new(field(test, "rnd"));
                let signature = signing_key.sign(&mut rng, &message, &context).unwrap();
                assert!(rng.is_used_up());
                signature
            };
            assert_eq!(
                signature.as_bytes()[..],
                field(test, "signature")[..],
                "test {id}"
            );
            assert_eq!(
                verifying_key.verify(&message, &context, &signature),
                Ok(()),
                "test {id}"
            );
            count += 1;
        }
    }
    // Deterministic with an empty context; hedged with a 255-byte context
    assert_eq!(count, 2);
}

// Behaviour -------------------------------------------------------------------

#[test]
fn signatures_verify() {
    let (verifying_key, signing_key) = test_keys(1);
    let mut rng = TestRng::new(2);
    for context in [&b""[..], b"app v1", &[7u8; 255]] {
        let signature = signing_key.sign(&mut rng, b"message", context).unwrap();
        assert_eq!(
            verifying_key.verify(b"message", context, &signature),
            Ok(())
        );
        let signature = signing_key.sign_deterministic(b"", context).unwrap();
        assert_eq!(verifying_key.verify(b"", context, &signature), Ok(()));
    }
}

#[test]
fn deterministic_signatures_repeat_and_hedged_ones_do_not() {
    let (verifying_key, signing_key) = test_keys(3);
    let first = signing_key.sign_deterministic(b"message", b"").unwrap();
    let second = signing_key.sign_deterministic(b"message", b"").unwrap();
    assert_eq!(first, second);

    let mut rng = TestRng::new(4);
    let hedged_first = signing_key.sign(&mut rng, b"message", b"").unwrap();
    let hedged_second = signing_key.sign(&mut rng, b"message", b"").unwrap();
    assert_ne!(hedged_first, hedged_second);
    assert_ne!(hedged_first, first);
    assert_eq!(
        verifying_key.verify(b"message", b"", &hedged_second),
        Ok(())
    );
}

#[test]
fn wrong_message_context_or_key_is_rejected() {
    let (verifying_key, signing_key) = test_keys(5);
    let (other_verifying_key, _) = test_keys(6);
    let signature = signing_key
        .sign_deterministic(b"message", b"context")
        .unwrap();
    let rejected = Err(Error::InvalidSignature);
    assert_eq!(
        verifying_key.verify(b"messagE", b"context", &signature),
        rejected
    );
    assert_eq!(verifying_key.verify(b"message", b"", &signature), rejected);
    assert_eq!(
        verifying_key.verify(b"message", b"contexT", &signature),
        rejected
    );
    assert_eq!(
        other_verifying_key.verify(b"message", b"context", &signature),
        rejected
    );
}

#[test]
fn modified_signatures_are_rejected() {
    let (verifying_key, signing_key) = test_keys(7);
    let signature = signing_key.sign_deterministic(b"message", b"").unwrap();
    // A bit in c̃, in z, and in the hint; then a hint end past ω
    for (index, change) in [
        (0, 0x01),
        (100, 0x10),
        (SIGNATURE_LEN - 10, 0x01),
        (SIGNATURE_LEN - 1, 0xff),
    ] {
        let mut bytes = *signature.as_bytes();
        bytes[index] ^= change;
        let modified = Signature::from_bytes(&bytes).unwrap();
        assert_eq!(
            verifying_key.verify(b"message", b"", &modified),
            Err(Error::InvalidSignature),
            "byte {index}"
        );
    }
}

#[test]
fn contexts_over_255_bytes_are_rejected() {
    let (verifying_key, signing_key) = test_keys(8);
    let long_context = [0u8; 256];
    let signature = signing_key.sign_deterministic(b"message", b"").unwrap();
    assert_eq!(
        signing_key.sign(&mut TestRng::new(9), b"message", &long_context),
        Err(Error::ContextTooLong)
    );
    assert_eq!(
        signing_key.sign_deterministic(b"message", &long_context),
        Err(Error::ContextTooLong)
    );
    // Verification just fails, as the FIPS 204 errata asks
    assert_eq!(
        verifying_key.verify(b"message", &long_context, &signature),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn keys_and_signatures_survive_conversion_to_bytes() {
    let (verifying_key, signing_key) = test_keys(10);
    let signature = signing_key.sign_deterministic(b"message", b"").unwrap();

    let verifying_key_again = VerifyingKey::from_bytes(verifying_key.as_bytes()).unwrap();
    let signing_key_again = SigningKey::from_bytes(signing_key.as_bytes()).unwrap();
    let signature_again = Signature::from_bytes(signature.as_bytes()).unwrap();

    assert_eq!(verifying_key_again, verifying_key);
    assert_eq!(signing_key_again.as_bytes(), signing_key.as_bytes());
    assert_eq!(signature_again, signature);
    assert_eq!(signing_key.verifying_key(), verifying_key);
    assert_eq!(
        verifying_key_again.verify(b"message", b"", &signature_again),
        Ok(())
    );
}

#[test]
fn wrong_lengths_are_rejected() {
    for len in [VERIFYING_KEY_LEN - 1, VERIFYING_KEY_LEN + 1] {
        assert_eq!(
            VerifyingKey::from_bytes(&vec![0; len]),
            Err(Error::InvalidLength)
        );
    }
    for len in [SIGNING_KEY_LEN - 1, SIGNING_KEY_LEN + 1] {
        assert_eq!(
            SigningKey::from_bytes(&vec![0; len]).unwrap_err(),
            Error::InvalidLength
        );
    }
    for len in [SIGNATURE_LEN - 1, SIGNATURE_LEN + 1] {
        assert_eq!(
            Signature::from_bytes(&vec![0; len]),
            Err(Error::InvalidLength)
        );
    }
}

#[test]
fn inconsistent_signing_keys_are_rejected() {
    let (_, signing_key) = test_keys(11);
    // A bit in ρ (byte 0), tr (byte 64), or t0 (last byte)
    for index in [0, 64, SIGNING_KEY_LEN - 1] {
        let mut bytes = *signing_key.as_bytes();
        bytes[index] ^= 0x01;
        assert_eq!(
            SigningKey::from_bytes(&bytes).unwrap_err(),
            Error::InvalidSigningKey,
            "byte {index}"
        );
    }

    // The first s1 number packed as all ones: above 2η for both η = 2 and η = 4
    let mut bytes = *signing_key.as_bytes();
    bytes[128] = 0xff;
    assert_eq!(
        SigningKey::from_bytes(&bytes).unwrap_err(),
        Error::InvalidSigningKey
    );
}

#[test]
fn generator_failure_is_reported() {
    assert_eq!(
        generate(&mut FailingRng).unwrap_err(),
        Error::RandomGeneration
    );

    // Key generation takes one draw; signing fails on the next
    let mut rng = FailsLaterRng::new(1);
    let (_, signing_key) = generate(&mut rng).unwrap();
    assert_eq!(
        signing_key.sign(&mut rng, b"message", b""),
        Err(Error::RandomGeneration)
    );
}

#[test]
fn debug_output_hides_secrets_and_long_values() {
    let (verifying_key, signing_key) = test_keys(12);
    let signature = signing_key.sign_deterministic(b"message", b"").unwrap();
    assert_eq!(format!("{verifying_key:?}"), "VerifyingKey(..)");
    assert_eq!(format!("{signing_key:?}"), "SigningKey(..)");
    assert_eq!(format!("{signature:?}"), "Signature(..)");
}
