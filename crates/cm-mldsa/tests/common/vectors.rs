use crate::common::{self, ReplayRng, data::hex, is_pure_external, json::Json, test_groups};
use cm_mldsa::Error;

/// The bytes of a hex field in a NIST test.
fn field(test: &Json, name: &str) -> Vec<u8> {
    hex(test.get(name).text())
}

#[test]
fn acvp_key_generation() {
    let mut count = 0;
    for group in test_groups(common::KEY_GENERATION_TESTS, SET) {
        for test in group.get("tests").items() {
            let id = test.get("tcId").number();

            // Feed NIST's seed ξ as the "random" bytes
            let seeds = field(test, "seed");
            let mut rng = ReplayRng::new(seeds.clone());
            let (verifying_key, signing_key) = generate(&mut rng).unwrap();
            assert!(rng.is_used_up());
            let seed = Seed::from_bytes(&seeds).unwrap();
            let (restored_public, restored_secret) = seed.expand();
            assert_eq!(restored_public, verifying_key, "test {id}");
            assert_eq!(
                restored_secret.as_bytes(),
                signing_key.as_bytes(),
                "test {id}"
            );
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
