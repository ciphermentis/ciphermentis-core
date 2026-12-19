use crate::common::{
    self, ReplayRng, field, interface_groups, key_generation_files, signature_generation_file,
    signature_verification_file,
};
use cm_slhdsa::Error;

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
