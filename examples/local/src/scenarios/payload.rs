//! In-memory test of the README's ordered record format. One trusted pair of
//! key IDs per fixture. The size cap and replay state belong to this test only.

use crate::{SystemRandom, aes, kem, ml};
use std::sync::atomic::{AtomicU64, Ordering};

const CONTEXT: &[u8] = b"ciphermentis/payload/v1";
const CHANNEL: &[u8; 17] = b"\x01sender01recv0001";
const HEADER: usize = 25;
const NONCE: usize = HEADER + kem::CIPHERTEXT_LEN;
const BODY: usize = NONCE + aes::NONCE_LEN;
const OVERHEAD: usize = BODY + aes::TAG_LEN + ml::SIGNATURE_LEN;
const MAX_BODY: usize = 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
enum Reject {
    Length,
    Signature,
    Channel,
    Replay,
    Authentication,
}

struct Pair {
    signer: ml::SigningKey,
    trusted: ml::VerifyingKey,
    recipient: kem::DecapsulationKey,
}

impl Pair {
    fn new() -> Self {
        let mut rng = SystemRandom::open().unwrap();
        let (trusted, signer) = ml::generate(&mut rng).unwrap();
        let (_, recipient) = kem::generate(&mut rng).unwrap();
        Self {
            signer,
            trusted,
            recipient,
        }
    }

    fn seal(&self, sequence: u64, data: &[u8]) -> Vec<u8> {
        let mut rng = SystemRandom::open().unwrap();
        let (encapsulation, secret) = self
            .recipient
            .encapsulation_key()
            .encapsulate(&mut rng)
            .unwrap();
        let key = aes::Key::from_bytes(secret.as_bytes()).unwrap();
        let nonce = aes::Nonce::generate(&mut rng).unwrap();
        let mut bytes = Vec::with_capacity(OVERHEAD + data.len());
        bytes.extend_from_slice(CHANNEL);
        bytes.extend_from_slice(&sequence.to_be_bytes());
        bytes.extend_from_slice(encapsulation.as_bytes());
        bytes.extend_from_slice(nonce.as_bytes());
        bytes.extend_from_slice(data);
        let (prefix, payload) = bytes.split_at_mut(BODY);
        let tag = key.encrypt(&nonce, &prefix[..HEADER], payload).unwrap();
        bytes.extend_from_slice(tag.as_bytes());
        let signature = self
            .signer
            .sign_checked(&mut rng, &bytes, CONTEXT, &self.trusted)
            .unwrap();
        bytes.extend_from_slice(signature.as_bytes());
        bytes
    }

    // The fixture owns the signing key, so it can also supply signed records
    // with inconsistent inner fields and exercise each later check separately.
    fn sign_again(&self, bytes: &mut [u8], context: &[u8]) {
        let (signed, signature) = bytes.split_at_mut(bytes.len() - ml::SIGNATURE_LEN);
        let sig = self
            .signer
            .sign(&mut SystemRandom::open().unwrap(), signed, context)
            .unwrap();
        signature.copy_from_slice(sig.as_bytes());
    }

    fn open(&self, bytes: &[u8], last: &AtomicU64) -> Result<Vec<u8>, Reject> {
        if !(OVERHEAD..=OVERHEAD + MAX_BODY).contains(&bytes.len()) {
            return Err(Reject::Length);
        }
        let (signed, signature) = bytes.split_at(bytes.len() - ml::SIGNATURE_LEN);
        let signature = ml::Signature::from_bytes(signature).map_err(|_| Reject::Length)?;
        self.trusted
            .verify(signed, CONTEXT, &signature)
            .map_err(|_| Reject::Signature)?;
        if &signed[..CHANNEL.len()] != CHANNEL {
            return Err(Reject::Channel);
        }
        let sequence = u64::from_be_bytes(signed[CHANNEL.len()..HEADER].try_into().unwrap());
        if sequence <= last.load(Ordering::SeqCst) {
            return Err(Reject::Replay);
        }
        let ct = kem::Ciphertext::from_bytes(&signed[HEADER..NONCE]).map_err(|_| Reject::Length)?;
        let nonce = aes::Nonce::from_bytes(&signed[NONCE..BODY]).map_err(|_| Reject::Length)?;
        let (record, tag) = signed.split_at(signed.len() - aes::TAG_LEN);
        let tag = aes::Tag::from_bytes(tag).map_err(|_| Reject::Length)?;
        let secret = self.recipient.decapsulate(&ct);
        let key = aes::Key::from_bytes(secret.as_bytes()).unwrap();
        let mut plain = record[BODY..].to_vec();
        key.decrypt(&nonce, &record[..HEADER], &mut plain, &tag)
            .map_err(|_| Reject::Authentication)?;
        // A second receiver may have accepted the same record during decryption.
        last.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |previous| {
            (sequence > previous).then_some(sequence)
        })
        .map_err(|_| Reject::Replay)?;
        Ok(plain)
    }
}

#[test]
fn wire_layout_and_payload_limits() {
    assert_eq!((HEADER, NONCE, BODY, OVERHEAD), (25, 1113, 1125, 4450));
    let pair = Pair::new();
    let last = AtomicU64::new(0);
    for (i, len) in [0, 1, 15, 16, 17, 255, 256, 257, 4096, 65537, MAX_BODY]
        .into_iter()
        .enumerate()
    {
        let seq = 0x0102_0304_0506_0708 + i as u64;
        let data: Vec<_> = (0..len).map(|n| n as u8).collect();
        let bytes = pair.seal(seq, &data);
        assert_eq!(bytes.len(), 4450 + len);
        assert_eq!(&bytes[..17], CHANNEL);
        assert_eq!(&bytes[17..25], &seq.to_be_bytes());
        assert_eq!(pair.open(&bytes, &last), Ok(data));
        assert_eq!(last.load(Ordering::SeqCst), seq);
    }
}

#[test]
fn malformed_lengths_and_trailing_data_do_not_advance_the_channel() {
    let pair = Pair::new();
    let last = AtomicU64::new(0);
    let bytes = pair.seal(1, b"binary\0record");
    for len in [0, 1, HEADER - 1, HEADER, NONCE, BODY, OVERHEAD - 1] {
        assert_eq!(pair.open(&bytes[..len], &last), Err(Reject::Length));
    }
    assert_eq!(
        pair.open(&vec![0; MAX_BODY + OVERHEAD + 1], &last),
        Err(Reject::Length)
    );
    assert_eq!(
        pair.open(&bytes[..bytes.len() - 1], &last),
        Err(Reject::Signature)
    );
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(pair.open(&longer, &last), Err(Reject::Signature));
    assert_eq!(pair.open(&bytes, &last).unwrap(), b"binary\0record");
}

#[test]
fn every_wire_field_is_signed_and_inner_checks_survive_a_valid_signature() {
    let pair = Pair::new();
    let last = AtomicU64::new(0);
    let bytes = pair.seal(1, b"data");
    let signature = bytes.len() - ml::SIGNATURE_LEN;
    let tag = signature - aes::TAG_LEN;
    for pos in [
        0,
        1,
        9,
        17,
        HEADER,
        NONCE,
        BODY,
        tag,
        signature,
        bytes.len() - 1,
    ] {
        let mut changed = bytes.clone();
        changed[pos] ^= 1;
        assert_eq!(
            pair.open(&changed, &last),
            Err(Reject::Signature),
            "offset {pos}"
        );
        if pos < signature {
            pair.sign_again(&mut changed, CONTEXT);
            let reason = if pos < CHANNEL.len() {
                Reject::Channel
            } else {
                Reject::Authentication
            };
            assert_eq!(pair.open(&changed, &last), Err(reason), "offset {pos}");
        }
        assert_eq!(last.load(Ordering::SeqCst), 0);
    }
    let mut misplaced = bytes.clone();
    pair.sign_again(&mut misplaced, b"ciphermentis/login/v1");
    assert_eq!(pair.open(&misplaced, &last), Err(Reject::Signature));
    assert_eq!(pair.open(&bytes, &last).unwrap(), b"data");
}

#[test]
fn wrong_sender_or_recipient_and_rotation_require_the_registered_keys() {
    let mut pair = Pair::new();
    let mut other = Pair::new();
    let last = AtomicU64::new(0);
    let bytes = pair.seal(1, b"key rotation");
    assert_eq!(other.open(&bytes, &last), Err(Reject::Signature));
    std::mem::swap(&mut pair.recipient, &mut other.recipient);
    assert_eq!(pair.open(&bytes, &last), Err(Reject::Authentication));
    std::mem::swap(&mut pair.recipient, &mut other.recipient);
    assert_eq!(pair.open(&bytes, &last).unwrap(), b"key rotation");
}

#[test]
fn replay_order_and_exhaustion_with_restored_high_water_mark() {
    let pair = Pair::new();
    let last = AtomicU64::new(0);
    let one = pair.seal(1, b"one");
    let two = pair.seal(2, b"two");
    assert_eq!(pair.open(&pair.seal(0, b""), &last), Err(Reject::Replay));
    assert_eq!(pair.open(&two, &last).unwrap(), b"two");
    let saved = last.load(Ordering::SeqCst).to_be_bytes();
    let restored = AtomicU64::new(u64::from_be_bytes(saved));
    for stale in [&one, &two] {
        assert_eq!(pair.open(stale, &restored), Err(Reject::Replay));
    }
    let end = pair.seal(u64::MAX, b"last");
    assert_eq!(pair.open(&end, &restored).unwrap(), b"last");
    assert_eq!(pair.open(&end, &restored), Err(Reject::Replay));
    assert_eq!(pair.open(&one, &restored), Err(Reject::Replay));
}

#[test]
fn duplicate_delivery_race_releases_one_plaintext() {
    let pair = Pair::new();
    let last = AtomicU64::new(0);
    let bytes = pair.seal(1, b"only once");
    let start = std::sync::Barrier::new(4);
    let accepted = std::thread::scope(|scope| {
        let jobs: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    pair.open(&bytes, &last)
                })
            })
            .collect();
        jobs.into_iter()
            .map(|job| match job.join().unwrap() {
                Ok(data) => {
                    assert_eq!(data, b"only once");
                    1
                }
                Err(Reject::Replay) => 0,
                Err(error) => panic!("unexpected rejection {error:?}"),
            })
            .sum::<usize>()
    });
    assert_eq!(accepted, 1);
}
