//! Public API tests shared by all parameter sets.

use crate::common::{FailingRng, FailsLaterRng, TestRng};
use crate::scheme::*;
use cm_mldsa::Error;

/// A key pair from a fixed test seed.
fn test_keys(seed: u64) -> (VerifyingKey, SigningKey) {
    generate(&mut TestRng::new(seed)).unwrap()
}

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
    // M′ holds the context's length in one byte, where 256 would read as 0. This
    // signature, on context ‖ message with an empty context, would then pass
    let joined = [&long_context[..], b"message"].concat();
    let signature = signing_key.sign_deterministic(&joined, b"").unwrap();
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

#[test]
fn the_public_key_cannot_authenticate_the_private_signing_seed() {
    let (public, private) = test_keys(13);
    let mut bytes = *private.as_bytes();
    bytes[32] ^= 1; // K follows the 32-byte public seed.
    assert_eq!(
        SigningKey::from_bytes(&bytes).unwrap().verifying_key(),
        public
    );
}

#[test]
fn seed_round_trip_and_errors() {
    let seed = Seed::generate(&mut TestRng::new(23)).unwrap();
    assert_eq!(format!("{seed:?}"), "Seed(..)");
    assert_eq!(seed.as_bytes().len(), 32);
    let restored = Seed::from_bytes(seed.as_bytes()).unwrap();
    let (public, secret) = restored.expand();
    let (expected, expanded) = test_keys(23);
    assert_eq!(public, expected);
    assert_eq!(secret.as_bytes(), expanded.as_bytes());
    let checked = restored.expand_checked(&expected).unwrap();
    assert_eq!(checked.as_bytes(), secret.as_bytes());
    let (other, _) = generate(&mut TestRng::new(24)).unwrap();
    assert_eq!(
        restored.expand_checked(&other).unwrap_err(),
        Error::InvalidSigningKey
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
}

#[test]
fn checked_signing_requires_the_expected_key() {
    let (public, secret) = test_keys(41);
    let (other, deterministic) = test_keys(42);
    let mut rng = TestRng::new(43);
    let sig = secret
        .sign_checked(&mut rng, b"release", b"app", &public)
        .unwrap();
    public.verify(b"release", b"app", &sig).unwrap();
    assert_eq!(
        secret.sign_checked(&mut rng, b"release", b"app", &other),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        secret.sign_checked(&mut FailingRng, b"release", b"app", &public),
        Err(Error::RandomGeneration)
    );
    let sig = deterministic
        .sign_deterministic_checked(b"release", b"app", &other)
        .unwrap();
    other.verify(b"release", b"app", &sig).unwrap();
    assert_eq!(
        deterministic.sign_deterministic_checked(b"release", b"app", &public),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn checked_signing_enforces_the_context_limit_before_randomness() {
    let (public, secret) = test_keys(44);
    let context = [0xff; 256];
    assert_eq!(
        secret.sign_checked(&mut FailingRng, b"", &context, &public),
        Err(Error::ContextTooLong)
    );
    assert_eq!(
        secret.sign_deterministic_checked(b"", &context, &public),
        Err(Error::ContextTooLong)
    );

    // A valid retry at the boundary must survive serialization.
    let mut rng = TestRng::new(45);
    let sig = secret
        .sign_checked(&mut rng, b"", &context[..255], &public)
        .unwrap();
    let received = Signature::from_bytes(sig.as_bytes()).unwrap();
    let verifier = VerifyingKey::from_bytes(public.as_bytes()).unwrap();
    verifier.verify(b"", &context[..255], &received).unwrap();
    assert_eq!(
        verifier.verify(b"", &context[..254], &received),
        Err(Error::InvalidSignature)
    );
}
