//! SLH-DSA-SHAKE-192f tests: NIST's test files, then behaviour.

mod common;

use cm_slhdsa::Error;
use cm_slhdsa::slh_dsa_shake_192f::{SIGNATURE_LEN, SIGNING_KEY_LEN, Signature, SigningKey};
use cm_slhdsa::slh_dsa_shake_192f::{VERIFYING_KEY_LEN, VerifyingKey, generate};
use common::{FailingRng, FailsLaterRng, ReplayRng, TestRng, field, interface_groups};
use common::{key_generation_files, signature_generation_file, signature_verification_file};

// This parameter set's name in NIST's files
const SET: &str = "SLH-DSA-SHAKE-192f";

// n, the bytes in each hash value: a quarter of the signing key
const N: usize = SIGNING_KEY_LEN / 4;

/// A key pair from a fixed test seed.
fn test_keys(seed: u64) -> (VerifyingKey, SigningKey) {
    generate(&mut TestRng::new(seed)).unwrap()
}

// NIST test files -------------------------------------------------------------

#[test]
fn acvp_key_generation() {
    let mut count = 0;
    for file in key_generation_files() {
        for group in common::test_groups(file, SET) {
            for test in group.get("tests").items() {
                let id = test.get("tcId").number();

                // Feed SK.seed, SK.prf and PK.seed as the "random" bytes
                let mut seeds = field(test, "skSeed");
                seeds.extend(field(test, "skPrf"));
                seeds.extend(field(test, "pkSeed"));
                let mut rng = ReplayRng::new(seeds);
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

                // The key passes the import check and holds the verifying key
                let imported = SigningKey::from_bytes(signing_key.as_bytes()).unwrap();
                assert_eq!(imported.verifying_key(), verifying_key, "test {id}");
                count += 1;
            }
        }
    }
    // 10 in each revision
    assert_eq!(count, 20);
}

#[test]
fn acvp_signing() {
    let mut count = 0;
    for group in interface_groups(signature_generation_file(), SET, "external") {
        let deterministic = group.get("deterministic").boolean();
        for test in group.get("tests").items() {
            let id = test.get("tcId").number();
            let signing_key = SigningKey::from_bytes(&field(test, "sk")).unwrap();
            let verifying_key = VerifyingKey::from_bytes(&field(test, "pk")).unwrap();
            assert_eq!(signing_key.verifying_key(), verifying_key, "test {id}");

            let message = field(test, "message");
            let context = field(test, "context");
            let signature = if deterministic {
                signing_key.sign_deterministic(&message, &context).unwrap()
            } else {
                // Feed NIST's additional randomness as the "random" bytes
                let mut rng = ReplayRng::new(field(test, "additionalRandomness"));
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
    // 7 deterministic and 7 hedged
    assert_eq!(count, 14);
}

#[test]
fn acvp_verification() {
    let mut count = 0;
    let mut rejections = 0;
    for group in interface_groups(signature_verification_file(), SET, "external") {
        for test in group.get("tests").items() {
            let id = test.get("tcId").number();
            let reason = test.get("reason").text();
            let verifying_key = VerifyingKey::from_bytes(&field(test, "pk")).unwrap();
            // A signature of the wrong length is refused when read, as FIPS 205
            // Algorithm 20 refuses it
            let result = match Signature::from_bytes(&field(test, "signature")) {
                Ok(signature) => verifying_key.verify(
                    &field(test, "message"),
                    &field(test, "context"),
                    &signature,
                ),
                Err(error) => {
                    assert_eq!(error, Error::InvalidLength, "test {id}");
                    Err(Error::InvalidSignature)
                }
            };
            if test.get("testPassed").boolean() {
                assert_eq!(result, Ok(()), "test {id} ({reason})");
            } else {
                assert_eq!(result, Err(Error::InvalidSignature), "test {id} ({reason})");
                rejections += 1;
            }
            count += 1;
        }
    }
    // 2 valid signatures; changed R, SIG_FORS, SIG_HT and message, and
    // signatures one byte too short and too long, 2 of each
    assert_eq!(count, 14);
    assert_eq!(rejections, 12);
}

// Behaviour -------------------------------------------------------------------

#[test]
fn signatures_verify_only_for_their_message_context_and_key() {
    let (verifying_key, signing_key) = test_keys(1);
    let mut rng = TestRng::new(2);
    let context = b"app v1";
    let hedged = signing_key.sign(&mut rng, b"message", context).unwrap();
    assert_eq!(verifying_key.verify(b"message", context, &hedged), Ok(()));

    // Hedged signing gives a new signature each time
    let hedged_again = signing_key.sign(&mut rng, b"message", context).unwrap();
    assert_ne!(hedged_again, hedged);
    assert_eq!(
        verifying_key.verify(b"message", context, &hedged_again),
        Ok(())
    );

    // Deterministic signing repeats; here an empty message and the longest context
    let long_context = [7u8; 255];
    let deterministic = signing_key.sign_deterministic(b"", &long_context).unwrap();
    assert_eq!(
        signing_key.sign_deterministic(b"", &long_context).unwrap(),
        deterministic
    );
    assert_eq!(
        verifying_key.verify(b"", &long_context, &deterministic),
        Ok(())
    );

    // Another message, context or key
    let rejected = Err(Error::InvalidSignature);
    let (other_verifying_key, _) = test_keys(3);
    assert_eq!(verifying_key.verify(b"messagE", context, &hedged), rejected);
    assert_eq!(verifying_key.verify(b"message", b"", &hedged), rejected);
    assert_eq!(
        verifying_key.verify(b"message", b"app v2", &hedged),
        rejected
    );
    assert_eq!(
        other_verifying_key.verify(b"message", context, &hedged),
        rejected
    );

    // A bit flipped in R, in SIG_FORS, in SIG_HT, and in the last byte
    for index in [0, N, SIGNATURE_LEN / 2, SIGNATURE_LEN - 1] {
        let mut bytes = hedged.as_bytes().to_vec();
        bytes[index] ^= 0x01;
        let changed = Signature::from_bytes(&bytes).unwrap();
        assert_eq!(
            verifying_key.verify(b"message", context, &changed),
            rejected,
            "byte {index}"
        );
    }
}

#[test]
fn contexts_over_255_bytes_are_rejected() {
    let (verifying_key, signing_key) = test_keys(4);
    let long_context = [0u8; 256];
    assert_eq!(
        signing_key.sign(&mut TestRng::new(5), b"message", &long_context),
        Err(Error::ContextTooLong)
    );
    assert_eq!(
        signing_key.sign_deterministic(b"message", &long_context),
        Err(Error::ContextTooLong)
    );
    // Verification just fails, as FIPS 205 Algorithm 24 does
    let any_signature = Signature::from_bytes(&vec![0u8; SIGNATURE_LEN]).unwrap();
    assert_eq!(
        verifying_key.verify(b"message", &long_context, &any_signature),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn keys_survive_conversion_to_bytes() {
    let (verifying_key, signing_key) = test_keys(6);
    let verifying_key_again = VerifyingKey::from_bytes(verifying_key.as_bytes()).unwrap();
    let signing_key_again = SigningKey::from_bytes(signing_key.as_bytes()).unwrap();
    assert_eq!(verifying_key_again, verifying_key);
    assert_eq!(signing_key_again.as_bytes(), signing_key.as_bytes());
    assert_eq!(signing_key.verifying_key(), verifying_key);
    let signature = Signature::from_bytes(&vec![5u8; SIGNATURE_LEN]).unwrap();
    assert_eq!(signature.as_bytes()[..], vec![5u8; SIGNATURE_LEN][..]);
}

#[test]
fn wrong_lengths_are_rejected() {
    for len in [0, VERIFYING_KEY_LEN - 1, VERIFYING_KEY_LEN + 1] {
        assert_eq!(
            VerifyingKey::from_bytes(&vec![0; len]),
            Err(Error::InvalidLength)
        );
    }
    for len in [0, SIGNING_KEY_LEN - 1, SIGNING_KEY_LEN + 1] {
        assert_eq!(
            SigningKey::from_bytes(&vec![0; len]).unwrap_err(),
            Error::InvalidLength
        );
    }
    for len in [0, SIGNATURE_LEN - 1, SIGNATURE_LEN + 1] {
        assert_eq!(
            Signature::from_bytes(&vec![0; len]),
            Err(Error::InvalidLength)
        );
    }
}

#[test]
fn signing_keys_whose_root_does_not_match_are_rejected() {
    let (_, signing_key) = test_keys(7);
    // A bit in SK.seed, PK.seed or PK.root changes the rebuilt root
    for index in [0, 2 * N, SIGNING_KEY_LEN - 1] {
        let mut bytes = *signing_key.as_bytes();
        bytes[index] ^= 0x01;
        assert_eq!(
            SigningKey::from_bytes(&bytes).unwrap_err(),
            Error::InvalidSigningKey,
            "byte {index}"
        );
    }
    // SK.prf does not enter the root, so the FIPS 205 check cannot see it
    let mut bytes = *signing_key.as_bytes();
    bytes[N] ^= 0x01;
    assert!(SigningKey::from_bytes(&bytes).is_ok());
}

#[test]
fn generator_failure_is_reported() {
    // Key generation draws three seeds; fail on each in turn
    for successes in 0..3 {
        assert_eq!(
            generate(&mut FailsLaterRng::new(successes)).unwrap_err(),
            Error::RandomGeneration,
            "after {successes} draws"
        );
    }
    // Signing fails on the draw after key generation's three
    let mut rng = FailsLaterRng::new(3);
    let (_, signing_key) = generate(&mut rng).unwrap();
    assert_eq!(
        signing_key.sign(&mut rng, b"message", b""),
        Err(Error::RandomGeneration)
    );
    assert_eq!(
        signing_key.sign(&mut FailingRng, b"message", b""),
        Err(Error::RandomGeneration)
    );
}

#[test]
fn debug_output_hides_secrets_and_long_values() {
    let (verifying_key, signing_key) = test_keys(8);
    let signature = Signature::from_bytes(&vec![0u8; SIGNATURE_LEN]).unwrap();
    assert_eq!(format!("{verifying_key:?}"), "VerifyingKey(..)");
    assert_eq!(format!("{signing_key:?}"), "SigningKey(..)");
    assert_eq!(format!("{signature:?}"), "Signature(..)");
}
