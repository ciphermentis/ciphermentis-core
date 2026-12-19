//! Public API tests shared by all parameter sets.

use crate::common::{FailingRng, TestRng, hex};
use crate::scheme::*;
use cm_aesgcm::Error;

/// A key and a nonce from fixed test seeds.
fn test_key_and_nonce(seed: u64) -> (Key, Nonce) {
    let mut rng = TestRng::new(seed);
    (
        generate(&mut rng).unwrap(),
        Nonce::generate(&mut rng).unwrap(),
    )
}

#[test]
fn messages_survive_encryption_and_decryption() {
    let mut rng = TestRng::new(1);
    let key = generate(&mut rng).unwrap();
    // Lengths around the 16-byte block, and a longer message
    for len in [0, 1, 15, 16, 17, 31, 32, 33, 1000] {
        for aad_len in [0, 1, 16, 33] {
            let nonce = Nonce::generate(&mut rng).unwrap();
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

// Reference tags from Apple CryptoKit AES.GCM.seal. Payload blocks start
// at counter 2, so the next byte after each boundary needs a carry.
#[test]
fn counter_carries_match_cryptokit() {
    let key = Key::from_bytes(&[0x36; KEY_LEN]).unwrap();
    for &(len, tag_hex) in &crate::CARRY_TAGS {
        let mut iv = [0; NONCE_LEN];
        iv[8..].copy_from_slice(&(len as u32).to_be_bytes());
        let nonce = Nonce::from_bytes(&iv).unwrap();
        let mut message: Vec<_> = (0..len).map(|i| i as u8).collect();
        let tag = key
            .encrypt(&nonce, b"check counter carry", &mut message)
            .unwrap();
        assert_eq!(tag.as_bytes().as_slice(), hex(tag_hex), "{len} bytes");
    }
}

#[test]
fn each_tag_bit_is_required_and_retries_keep_the_ciphertext() {
    let (key, nonce) = test_key_and_nonce(12);
    let mut buffer = [0x7b; 17];
    let tag = key.encrypt(&nonce, b"v1", &mut buffer).unwrap();
    let ciphertext = buffer;
    for bit in 0..TAG_LEN * 8 {
        let mut bytes = *tag.as_bytes();
        bytes[bit / 8] ^= 1 << (bit % 8);
        let altered = Tag::from_bytes(&bytes).unwrap();
        assert_eq!(
            key.decrypt(&nonce, b"v1", &mut buffer, &altered),
            Err(Error::AuthenticationFailed),
            "bit {bit}"
        );
        assert_eq!(buffer, ciphertext);
    }
    key.decrypt(&nonce, b"v1", &mut buffer, &tag).unwrap();
    assert_eq!(buffer, [0x7b; 17]);
}

#[test]
fn binary_records_across_block_boundaries_preserve_neighboring_bytes() {
    use cm_aesgcm::CryptoRng;
    let mut rng = TestRng::new(13);
    let key = generate(&mut rng).unwrap();
    let mut aad = [0; 65];
    rng.try_fill_bytes(&mut aad).unwrap();
    for len in 0..=65 {
        let nonce = Nonce::generate(&mut rng).unwrap();
        let mut record = [0xa5; 67];
        rng.try_fill_bytes(&mut record[1..1 + len]).unwrap();
        let original = record;
        let tag = key
            .encrypt(&nonce, &aad[len..], &mut record[1..1 + len])
            .unwrap();
        assert_eq!(record[0], original[0]);
        assert_eq!(record[1 + len..], original[1 + len..]);
        key.decrypt(&nonce, &aad[len..], &mut record[1..1 + len], &tag)
            .unwrap();
        assert_eq!(record, original);
    }
}
