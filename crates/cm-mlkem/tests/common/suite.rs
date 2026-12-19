//! Public API tests shared by all parameter sets.

use crate::scheme::*;
use crate::{SET, common};
use cm_mlkem::Error;
use common::json::Json;
use common::{FailingRng, FailsLaterRng, ReplayRng, TestRng, hex};

/// The bytes of a hex field in a NIST test.
fn field(test: &Json, name: &str) -> Vec<u8> {
    hex(test.get(name).text())
}

#[test]
fn acvp_key_generation() {
    let file = Json::parse(common::KEY_GENERATION_TESTS);
    let mut count = 0;
    for group in file.get("testGroups").items() {
        if group.get("parameterSet").text() != SET {
            continue;
        }
        for test in group.get("tests").items() {
            let id = test.get("tcId").number();

            // Feed NIST's seeds d and z as the "random" bytes
            let mut seeds = field(test, "d");
            seeds.extend(field(test, "z"));
            let mut rng = ReplayRng::new(seeds.clone());
            let (encapsulation_key, decapsulation_key) = generate(&mut rng).unwrap();
            assert!(rng.is_used_up());
            let seed = Seed::from_bytes(&seeds).unwrap();
            let (restored_public, restored_secret) = seed.expand();
            assert_eq!(restored_public, encapsulation_key, "test {id}");
            assert_eq!(
                restored_secret.as_bytes(),
                decapsulation_key.as_bytes(),
                "test {id}"
            );

            assert_eq!(
                field(test, "ek"),
                encapsulation_key.as_bytes(),
                "tcId {id}: ek"
            );
            assert_eq!(
                field(test, "dk"),
                decapsulation_key.as_bytes(),
                "tcId {id}: dk"
            );
            assert_eq!(decapsulation_key.encapsulation_key(), encapsulation_key);
            count += 1;
        }
    }
    assert_eq!(count, 25);
}

#[test]
fn acvp_encapsulation() {
    let mut count = 0;
    for group in common::encapsulation_decapsulation_groups(SET, "encapsulation") {
        for test in group.get("tests").items() {
            let id = test.get("tcId").number();

            // Feed NIST's message m as the "random" bytes
            let encapsulation_key = EncapsulationKey::from_bytes(&field(test, "ek")).unwrap();
            let mut rng = ReplayRng::new(field(test, "m"));
            let (ciphertext, shared_secret) = encapsulation_key.encapsulate(&mut rng).unwrap();
            assert!(rng.is_used_up());

            assert_eq!(field(test, "c"), ciphertext.as_bytes(), "tcId {id}: c");
            assert_eq!(field(test, "k"), shared_secret.as_bytes(), "tcId {id}: k");

            // The receiver gets the same secret
            let decapsulation_key = DecapsulationKey::from_bytes(&field(test, "dk")).unwrap();
            assert_eq!(decapsulation_key.decapsulate(&ciphertext), shared_secret);
            count += 1;
        }
    }
    // 25 in each file
    assert_eq!(count, 50);
}

#[test]
fn acvp_decapsulation() {
    let mut count = 0;
    for group in common::encapsulation_decapsulation_groups(SET, "decapsulation") {
        // The newer file gives some keys as the seeds d and z
        let from_seeds = group.has("keyFormat") && group.get("keyFormat").text() == "seed";
        for test in group.get("tests").items() {
            let id = test.get("tcId").number();
            let decapsulation_key = if from_seeds {
                // Make the key from d and z, as key generation does
                let mut seeds = field(test, "d");
                seeds.extend(field(test, "z"));
                let (_, decapsulation_key) = generate(&mut ReplayRng::new(seeds)).unwrap();
                assert_eq!(field(test, "dk"), decapsulation_key.as_bytes(), "tcId {id}");
                decapsulation_key
            } else {
                DecapsulationKey::from_bytes(&field(test, "dk")).unwrap()
            };
            let ciphertext = Ciphertext::from_bytes(&field(test, "c")).unwrap();

            // Includes modified ciphertexts, which expect the rejection secret
            let shared_secret = decapsulation_key.decapsulate(&ciphertext);
            assert_eq!(field(test, "k"), shared_secret.as_bytes(), "tcId {id}");
            count += 1;
        }
    }
    // 10 in the first file; 15 from seeds and 27 from expanded keys in the newer one
    assert_eq!(count, 52);
}

#[test]
fn acvp_encapsulation_key_check() {
    let mut count = 0;
    for group in common::encapsulation_decapsulation_groups(SET, "encapsulationKeyCheck") {
        for test in group.get("tests").items() {
            let id = test.get("tcId").number();
            let reason = test.get("reason").text();
            let accepted = EncapsulationKey::from_bytes(&field(test, "ek")).is_ok();
            assert_eq!(
                accepted,
                test.get("testPassed").boolean(),
                "tcId {id}: {reason}"
            );
            count += 1;
        }
    }
    // 10 in each file
    assert_eq!(count, 20);
}

#[test]
fn acvp_decapsulation_key_check() {
    let mut count = 0;
    for group in common::encapsulation_decapsulation_groups(SET, "decapsulationKeyCheck") {
        for test in group.get("tests").items() {
            let id = test.get("tcId").number();
            let reason = test.get("reason").text();
            let accepted = DecapsulationKey::from_bytes(&field(test, "dk")).is_ok();
            assert_eq!(
                accepted,
                test.get("testPassed").boolean(),
                "tcId {id}: {reason}"
            );
            count += 1;
        }
    }
    // 10 in each file
    assert_eq!(count, 20);
}

#[test]
fn both_sides_get_the_same_secret() {
    let mut rng = TestRng::new(1);
    for _ in 0..20 {
        let (encapsulation_key, decapsulation_key) = generate(&mut rng).unwrap();
        let (ciphertext, sender_secret) = encapsulation_key.encapsulate(&mut rng).unwrap();
        assert_eq!(decapsulation_key.decapsulate(&ciphertext), sender_secret);
    }
}

#[test]
fn keys_and_ciphertexts_survive_conversion_to_bytes() {
    let mut rng = TestRng::new(2);
    let (encapsulation_key, decapsulation_key) = generate(&mut rng).unwrap();
    let (ciphertext, sender_secret) = encapsulation_key.encapsulate(&mut rng).unwrap();

    // To bytes and back
    let encapsulation_key_again =
        EncapsulationKey::from_bytes(encapsulation_key.as_bytes()).unwrap();
    let decapsulation_key_again =
        DecapsulationKey::from_bytes(decapsulation_key.as_bytes()).unwrap();
    let ciphertext_again = Ciphertext::from_bytes(ciphertext.as_bytes()).unwrap();

    assert_eq!(encapsulation_key_again, encapsulation_key);
    assert_eq!(
        decapsulation_key_again.as_bytes(),
        decapsulation_key.as_bytes()
    );
    assert_eq!(ciphertext_again, ciphertext);
    assert_eq!(
        decapsulation_key_again.decapsulate(&ciphertext_again),
        sender_secret
    );
}

#[test]
fn wrong_lengths_are_rejected() {
    for len in [0, ENCAPSULATION_KEY_LEN - 1, ENCAPSULATION_KEY_LEN + 1] {
        let result = EncapsulationKey::from_bytes(&vec![0u8; len]);
        assert_eq!(result.err(), Some(Error::InvalidLength));
    }
    for len in [0, DECAPSULATION_KEY_LEN - 1, DECAPSULATION_KEY_LEN + 1] {
        let result = DecapsulationKey::from_bytes(&vec![0u8; len]);
        assert_eq!(result.err(), Some(Error::InvalidLength));
    }
    for len in [0, CIPHERTEXT_LEN - 1, CIPHERTEXT_LEN + 1] {
        let result = Ciphertext::from_bytes(&vec![0u8; len]);
        assert_eq!(result.err(), Some(Error::InvalidLength));
    }
}

#[test]
fn encapsulation_key_with_a_coefficient_above_q_is_rejected() {
    let (encapsulation_key, _) = generate(&mut TestRng::new(3)).unwrap();
    let mut bytes = encapsulation_key.as_bytes().to_vec();
    // First number becomes 4095, above q = 3329
    bytes[0] = 0xff;
    bytes[1] |= 0x0f;
    let result = EncapsulationKey::from_bytes(&bytes);
    assert_eq!(result.err(), Some(Error::InvalidEncapsulationKey));
}

#[test]
fn decapsulation_key_with_a_wrong_hash_is_rejected() {
    let (_, decapsulation_key) = generate(&mut TestRng::new(4)).unwrap();
    let mut bytes = decapsulation_key.as_bytes().to_vec();
    // Change the stored hash (64 bytes from the end)
    bytes[DECAPSULATION_KEY_LEN - 64] ^= 1;
    let result = DecapsulationKey::from_bytes(&bytes);
    assert_eq!(result.err(), Some(Error::InvalidDecapsulationKey));
}

#[test]
fn modified_ciphertext_gives_an_unrelated_secret() {
    let mut rng = TestRng::new(5);
    let (encapsulation_key, decapsulation_key) = generate(&mut rng).unwrap();
    let (ciphertext, sender_secret) = encapsulation_key.encapsulate(&mut rng).unwrap();

    // Flip one bit
    let mut bytes = ciphertext.as_bytes().to_vec();
    bytes[0] ^= 1;
    let modified = Ciphertext::from_bytes(&bytes).unwrap();

    let rejection_secret = decapsulation_key.decapsulate(&modified);
    assert_ne!(rejection_secret, sender_secret);
    // Same ciphertext, same secret
    assert_eq!(decapsulation_key.decapsulate(&modified), rejection_secret);
}

#[test]
fn generator_failure_is_reported() {
    assert_eq!(
        generate(&mut FailingRng).err(),
        Some(Error::RandomGeneration)
    );
    // Fails on the second request (for z)
    assert_eq!(
        generate(&mut FailsLaterRng::new(1)).err(),
        Some(Error::RandomGeneration)
    );

    let (encapsulation_key, _) = generate(&mut TestRng::new(6)).unwrap();
    let result = encapsulation_key.encapsulate(&mut FailingRng);
    assert_eq!(result.err(), Some(Error::RandomGeneration));
}

#[test]
fn debug_output_hides_secrets_and_long_values() {
    let mut rng = TestRng::new(7);
    let (encapsulation_key, decapsulation_key) = generate(&mut rng).unwrap();
    let (ciphertext, shared_secret) = encapsulation_key.encapsulate(&mut rng).unwrap();

    assert_eq!(format!("{decapsulation_key:?}"), "DecapsulationKey(..)");
    assert_eq!(format!("{shared_secret:?}"), "SharedSecret(..)");
    assert_eq!(format!("{encapsulation_key:?}"), "EncapsulationKey(..)");
    assert_eq!(format!("{ciphertext:?}"), "Ciphertext(..)");
}

#[test]
fn checked_recovery_requires_the_expected_working_pair() {
    let mut rng = TestRng::new(19);
    let (expected, private) = generate(&mut rng).unwrap();
    let (other, other_private) = generate(&mut rng).unwrap();
    let bytes = private.as_bytes();
    let restored = DecapsulationKey::from_bytes_checked(bytes, &expected, &mut rng).unwrap();
    assert_eq!(restored.as_bytes(), bytes);

    // These errors are determined before a random challenge is needed.
    for (input, public, error) in [
        (&bytes[..1], &expected, Error::InvalidLength),
        (&bytes[..], &other, Error::InvalidDecapsulationKey),
        (&bytes[..], &expected, Error::RandomGeneration),
    ] {
        assert_eq!(
            DecapsulationKey::from_bytes_checked(input, public, &mut FailingRng).unwrap_err(),
            error
        );
    }

    // Replace only dk_PKE. The embedded public key and H(ek) still match.
    let mut mixed = *bytes;
    let end = ENCAPSULATION_KEY_LEN - 32;
    mixed[..end].copy_from_slice(&other_private.as_bytes()[..end]);
    assert_eq!(
        DecapsulationKey::from_bytes(&mixed)
            .unwrap()
            .encapsulation_key(),
        expected
    );
    assert_eq!(
        DecapsulationKey::from_bytes_checked(&mixed, &expected, &mut rng).unwrap_err(),
        Error::InvalidDecapsulationKey
    );
}

#[test]
fn recovery_rejects_an_equivalent_noncanonical_private_encoding() {
    let mut rng = TestRng::new(20);
    let (expected, private) = generate(&mut rng).unwrap();
    let mut bytes = *private.as_bytes();
    // Add q to one coefficient where the sum still fits in 12 bits.
    let pair = bytes[..ENCAPSULATION_KEY_LEN - 32]
        .chunks_exact_mut(3)
        .find(|pair| u16::from_le_bytes([pair[0], pair[1] & 15]) + 3329 < 4096)
        .unwrap();
    let value = u16::from_le_bytes([pair[0], pair[1] & 15]) + 3329;
    pair[0] = value as u8;
    pair[1] = (pair[1] & 0xf0) | (value >> 8) as u8;

    // The original decoder reduces modulo q, so a trial exchange alone passes.
    let raw = DecapsulationKey::from_bytes(&bytes).unwrap();
    let (ciphertext, secret) = expected.encapsulate(&mut rng).unwrap();
    assert_eq!(raw.decapsulate(&ciphertext), secret);
    assert_eq!(
        DecapsulationKey::from_bytes_checked(&bytes, &expected, &mut FailingRng).unwrap_err(),
        Error::InvalidDecapsulationKey
    );
}

#[test]
fn seed_round_trip_and_errors() {
    let seed = Seed::generate(&mut TestRng::new(23)).unwrap();
    assert_eq!(format!("{seed:?}"), "Seed(..)");
    assert_eq!(seed.as_bytes().len(), 64);
    let restored = Seed::from_bytes(seed.as_bytes()).unwrap();
    let (public, secret) = restored.expand();
    let (expected, expanded) = generate(&mut TestRng::new(23)).unwrap();
    assert_eq!(public, expected);
    assert_eq!(secret.as_bytes(), expanded.as_bytes());
    let checked = restored.expand_checked(&expected).unwrap();
    assert_eq!(checked.as_bytes(), secret.as_bytes());
    let (other, _) = generate(&mut TestRng::new(24)).unwrap();
    assert_eq!(
        restored.expand_checked(&other).unwrap_err(),
        Error::InvalidDecapsulationKey
    );
    for len in [0, SEED_LEN - 1, SEED_LEN + 1] {
        assert_eq!(
            Seed::from_bytes(&vec![0; len]).unwrap_err(),
            Error::InvalidLength
        );
    }
    assert_eq!(
        Seed::generate(&mut FailingRng).unwrap_err(),
        Error::RandomGeneration
    );
    assert_eq!(
        Seed::generate(&mut FailsLaterRng::new(1)).unwrap_err(),
        Error::RandomGeneration
    );
}

#[test]
fn both_recovery_formats_decapsulate_historical_messages_after_rotation() {
    let mut rng = TestRng::new(31);
    let seed = Seed::generate(&mut rng).unwrap();
    let (registered, original) = seed.expand();
    let (ct, expected) = registered.encapsulate(&mut rng).unwrap();
    let saved = *ct.as_bytes();
    let (new_public, new_private) = generate(&mut rng).unwrap();
    let compact = Seed::from_bytes(seed.as_bytes()).unwrap();
    let expanded =
        DecapsulationKey::from_bytes_checked(original.as_bytes(), &registered, &mut rng).unwrap();
    drop(original);
    let restored = compact.expand_checked(&registered).unwrap();
    let received = Ciphertext::from_bytes(&saved).unwrap();
    assert_eq!(restored.decapsulate(&received), expected);
    assert_eq!(expanded.decapsulate(&received), expected);
    assert_ne!(new_private.decapsulate(&received), expected);
    assert_eq!(
        compact.expand_checked(&new_public).unwrap_err(),
        Error::InvalidDecapsulationKey
    );
    // Include the rejection seed in the comparison by exercising invalid input.
    let mut changed = saved;
    changed[CIPHERTEXT_LEN - 1] ^= 1;
    let altered = Ciphertext::from_bytes(&changed).unwrap();
    assert_eq!(
        restored.decapsulate(&altered),
        expanded.decapsulate(&altered)
    );
    assert_ne!(restored.decapsulate(&altered), expected);
}
