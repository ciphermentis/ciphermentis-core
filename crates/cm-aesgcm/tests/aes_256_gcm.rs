//! AES-256-GCM tests: NIST's test files, then behaviour.

mod common;

use cm_aesgcm::Error;
use cm_aesgcm::aes_256_gcm::{KEY_LEN, Key, NONCE_LEN, Nonce, TAG_LEN, Tag, generate};
use common::{FailingRng, TestRng, gcm_cases, read_test_file};

// NIST's test files for this key size, and how many decryptions must fail
const ENCRYPTION_TESTS: &str = "gcmEncryptExtIV256.rsp";
const DECRYPTION_TESTS: &str = "gcmDecrypt256.rsp";
const DECRYPTION_FAILURES: usize = 191;

/// A key and a nonce from fixed test seeds.
fn test_key_and_nonce(seed: u64) -> (Key, Nonce) {
    let mut rng = TestRng::new(seed);
    (
        generate(&mut rng).unwrap(),
        Nonce::generate(&mut rng).unwrap(),
    )
}

// NIST test files -------------------------------------------------------------

#[test]
fn cavp_encryption() {
    let cases = gcm_cases(&read_test_file(ENCRYPTION_TESTS));
    for case in &cases {
        let key = Key::from_bytes(&case.key).unwrap();
        let nonce = Nonce::from_bytes(&case.iv).unwrap();
        let plaintext = case.plaintext.as_ref().unwrap();
        let mut buffer = plaintext.clone();
        let tag = key.encrypt(&nonce, &case.aad, &mut buffer).unwrap();
        assert_eq!(buffer, case.ciphertext, "{}: ciphertext", case.name);
        assert_eq!(tag.as_bytes()[..], case.tag[..], "{}: tag", case.name);

        // And back
        key.decrypt(&nonce, &case.aad, &mut buffer, &tag).unwrap();
        assert_eq!(&buffer, plaintext, "{}: decrypted", case.name);
    }
    // 5 plaintext lengths × 5 associated-data lengths × 15 cases
    assert_eq!(cases.len(), 375);
}

#[test]
fn cavp_decryption() {
    let cases = gcm_cases(&read_test_file(DECRYPTION_TESTS));
    let mut failures = 0;
    for case in &cases {
        let key = Key::from_bytes(&case.key).unwrap();
        let nonce = Nonce::from_bytes(&case.iv).unwrap();
        let tag = Tag::from_bytes(&case.tag).unwrap();
        let mut buffer = case.ciphertext.clone();
        let result = key.decrypt(&nonce, &case.aad, &mut buffer, &tag);
        match &case.plaintext {
            Some(plaintext) => {
                assert_eq!(result, Ok(()), "{}", case.name);
                assert_eq!(&buffer, plaintext, "{}: plaintext", case.name);
            }
            None => {
                assert_eq!(result, Err(Error::AuthenticationFailed), "{}", case.name);
                // Nothing decrypted
                assert_eq!(buffer, case.ciphertext, "{}: buffer", case.name);
                failures += 1;
            }
        }
    }
    assert_eq!(cases.len(), 375);
    assert_eq!(failures, DECRYPTION_FAILURES);
}

// Behaviour -------------------------------------------------------------------

#[test]
fn messages_survive_encryption_and_decryption() {
    let (key, nonce) = test_key_and_nonce(1);
    // Lengths around the 16-byte block, and a longer message
    for len in [0, 1, 15, 16, 17, 31, 32, 33, 1000] {
        for aad_len in [0, 1, 16, 33] {
            let message: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let aad = vec![0xa5u8; aad_len];
            let mut buffer = message.clone();
            let tag = key.encrypt(&nonce, &aad, &mut buffer).unwrap();
            if len > 0 {
                assert_ne!(buffer, message, "{len} bytes");
            }
            key.decrypt(&nonce, &aad, &mut buffer, &tag).unwrap();
            assert_eq!(
                buffer, message,
                "{len} bytes, {aad_len} bytes of associated data"
            );
        }
    }
}

#[test]
fn changes_are_detected_and_nothing_is_decrypted() {
    let (key, nonce) = test_key_and_nonce(2);
    let mut ciphertext = *b"a message of thirty-three bytes!!";
    let tag = key.encrypt(&nonce, b"header", &mut ciphertext).unwrap();
    let failed = Err(Error::AuthenticationFailed);

    // A bit flipped in the ciphertext: refused, and the buffer left as it was
    let mut buffer = ciphertext;
    buffer[32] ^= 0x01;
    let changed = buffer;
    assert_eq!(key.decrypt(&nonce, b"header", &mut buffer, &tag), failed);
    assert_eq!(buffer, changed);

    // Another header, tag, nonce or key
    let mut buffer = ciphertext;
    assert_eq!(key.decrypt(&nonce, b"headeR", &mut buffer, &tag), failed);
    assert_eq!(key.decrypt(&nonce, b"", &mut buffer, &tag), failed);
    let mut other_tag = *tag.as_bytes();
    other_tag[0] ^= 0x80;
    let other_tag = Tag::from_bytes(&other_tag).unwrap();
    assert_eq!(
        key.decrypt(&nonce, b"header", &mut buffer, &other_tag),
        failed
    );
    let (other_key, other_nonce) = test_key_and_nonce(3);
    assert_eq!(
        key.decrypt(&other_nonce, b"header", &mut buffer, &tag),
        failed
    );
    assert_eq!(
        other_key.decrypt(&nonce, b"header", &mut buffer, &tag),
        failed
    );
    // A shorter ciphertext
    assert_eq!(
        key.decrypt(&nonce, b"header", &mut buffer[..32], &tag),
        failed
    );
    assert_eq!(buffer, ciphertext);
}

#[test]
fn the_nonce_decides_the_ciphertext() {
    let (key, nonce) = test_key_and_nonce(4);
    let mut first = [7u8; 40];
    let mut second = [7u8; 40];
    let first_tag = key.encrypt(&nonce, b"", &mut first).unwrap();
    let second_tag = key.encrypt(&nonce, b"", &mut second).unwrap();
    // The same key, nonce and message give the same ciphertext and tag
    assert_eq!((first, first_tag), (second, second_tag));

    // A fresh random nonce gives a different one
    let other_nonce = Nonce::generate(&mut TestRng::new(5)).unwrap();
    assert_ne!(other_nonce, nonce);
    let mut third = [7u8; 40];
    let third_tag = key.encrypt(&other_nonce, b"", &mut third).unwrap();
    assert_ne!(third, first);
    assert_ne!(third_tag, first_tag);
}

#[test]
fn keys_nonces_and_tags_survive_conversion_to_bytes() {
    let (key, nonce) = test_key_and_nonce(6);
    let key_again = Key::from_bytes(key.as_bytes()).unwrap();
    assert_eq!(key_again.as_bytes(), key.as_bytes());
    assert_eq!(Nonce::from_bytes(nonce.as_bytes()), Ok(nonce));

    let mut buffer = [1u8; 20];
    let tag = key.encrypt(&nonce, b"", &mut buffer).unwrap();
    assert_eq!(Tag::from_bytes(tag.as_bytes()), Ok(tag));
    key_again.decrypt(&nonce, b"", &mut buffer, &tag).unwrap();
    assert_eq!(buffer, [1u8; 20]);
}

#[test]
fn wrong_lengths_are_rejected() {
    for len in [0, KEY_LEN - 1, KEY_LEN + 1] {
        assert_eq!(
            Key::from_bytes(&vec![0; len]).unwrap_err(),
            Error::InvalidLength
        );
    }
    for len in [0, NONCE_LEN - 1, NONCE_LEN + 1] {
        assert_eq!(Nonce::from_bytes(&vec![0; len]), Err(Error::InvalidLength));
    }
    for len in [0, TAG_LEN - 1, TAG_LEN + 1] {
        assert_eq!(Tag::from_bytes(&vec![0; len]), Err(Error::InvalidLength));
    }
}

#[test]
fn generator_failure_is_reported() {
    assert_eq!(
        generate(&mut FailingRng).unwrap_err(),
        Error::RandomGeneration
    );
    assert_eq!(
        Nonce::generate(&mut FailingRng),
        Err(Error::RandomGeneration)
    );
}

#[test]
fn debug_output_hides_the_key() {
    let (key, _) = test_key_and_nonce(7);
    assert_eq!(format!("{key:?}"), "Key(..)");
}
