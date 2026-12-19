use crate::{SystemRandom, aes, kem, ml};
use cm_mldsa::CryptoRng;
use std::sync::atomic::{AtomicBool, Ordering};

const LOGIN: &[u8] = b"ciphermentis/login/v1";

struct Challenge {
    random: [u8; 32],
    expires: u64,
    consumed: AtomicBool,
}

impl Challenge {
    fn issue(rng: &mut SystemRandom) -> Self {
        let mut random = [0; 32];
        rng.try_fill_bytes(&mut random).unwrap();
        Self {
            random,
            expires: 300,
            consumed: AtomicBool::new(false),
        }
    }

    fn message(&self, account: u64, service: u64) -> Vec<u8> {
        let mut bytes = self.random.to_vec();
        for value in [account, service, self.expires] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        bytes
    }

    fn accept(&self, now: u64, trusted: &ml::VerifyingKey, signature: &ml::Signature) -> bool {
        now < self.expires
            && trusted
                .verify(&self.message(1, 2), LOGIN, signature)
                .is_ok()
            && self
                .consumed
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
    }
}

#[test]
fn login_is_bound_to_account_service_attempt_expiry_and_key() {
    let mut rng = SystemRandom::open().unwrap();
    let (public, private) = ml::generate(&mut rng).unwrap();
    let (rotated, _) = ml::generate(&mut rng).unwrap();
    let attempt = Challenge::issue(&mut rng);
    let another = Challenge::issue(&mut rng);
    for message in [
        attempt.message(9, 2),
        attempt.message(1, 9),
        another.message(1, 2),
    ] {
        let wrong = private.sign(&mut rng, &message, LOGIN).unwrap();
        assert!(!attempt.accept(299, &public, &wrong));
    }
    let message = attempt.message(1, 2);
    let misplaced = private
        .sign(&mut rng, &message, b"ciphermentis/payload/v1")
        .unwrap();
    assert!(!attempt.accept(299, &public, &misplaced));
    let signature = private
        .sign_checked(&mut rng, &message, LOGIN, &public)
        .unwrap();
    assert!(!attempt.accept(299, &rotated, &signature));
    assert!(!attempt.consumed.load(Ordering::SeqCst));
    assert!(!attempt.accept(300, &public, &signature));
    assert!(!attempt.accept(301, &public, &signature));
}

#[test]
fn concurrent_login_consumes_one_challenge_once() {
    let mut rng = SystemRandom::open().unwrap();
    let (public, private) = ml::generate(&mut rng).unwrap();
    let attempt = Challenge::issue(&mut rng);
    let signature = private
        .sign(&mut rng, &attempt.message(1, 2), LOGIN)
        .unwrap();
    let start = std::sync::Barrier::new(4);
    let accepted = std::thread::scope(|scope| {
        let attempts: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    attempt.accept(299, &public, &signature)
                })
            })
            .collect();
        attempts
            .into_iter()
            .map(|t| t.join().unwrap() as usize)
            .sum::<usize>()
    });
    assert_eq!(accepted, 1);
    assert!(!attempt.accept(299, &public, &signature));
}

// The expected account and key version come from the test's trusted state.
fn metadata(account: u64, version: u64) -> Vec<u8> {
    let mut bytes = b"backup/v1/ml-dsa-65/ml-kem-768".to_vec();
    bytes.extend_from_slice(&account.to_be_bytes());
    bytes.extend_from_slice(&version.to_be_bytes());
    bytes
}

#[test]
fn restore_authenticates_both_seeds_and_the_expected_metadata_before_import() {
    let mut rng = SystemRandom::open().unwrap();
    let signing = ml::Seed::generate(&mut rng).unwrap();
    let receiving = kem::Seed::generate(&mut rng).unwrap();
    let (registered, _) = signing.expand();
    let (recipient, _) = receiving.expand();
    let (historical, shared) = recipient.encapsulate(&mut rng).unwrap();
    let wrapping = aes::generate(&mut rng).unwrap();
    let nonce = aes::Nonce::generate(&mut rng).unwrap();
    let mut record = [signing.as_bytes(), receiving.as_bytes()].concat();
    let tag = wrapping
        .encrypt(&nonce, &metadata(7, 3), &mut record)
        .unwrap();
    drop((signing, receiving));

    let wrong = aes::generate(&mut rng).unwrap();
    for (key, expected) in [
        (&wrong, metadata(7, 3)),
        (&wrapping, metadata(8, 3)),
        (&wrapping, metadata(7, 4)), // Restore an old backup after a rotation.
    ] {
        let mut buffer = record.clone();
        assert_eq!(
            key.decrypt(&nonce, &expected, &mut buffer, &tag),
            Err(cm_aesgcm::Error::AuthenticationFailed)
        );
        assert_eq!(buffer, record);
    }
    for byte in [0, ml::SEED_LEN - 1, ml::SEED_LEN, record.len() - 1] {
        let mut changed = record.clone();
        changed[byte] ^= 1;
        assert_eq!(
            wrapping.decrypt(&nonce, &metadata(7, 3), &mut changed, &tag),
            Err(cm_aesgcm::Error::AuthenticationFailed)
        );
    }
    wrapping
        .decrypt(&nonce, &metadata(7, 3), &mut record, &tag)
        .unwrap();
    let (first, second) = record.split_at(ml::SEED_LEN);
    let signing = ml::Seed::from_bytes(first).unwrap();
    let receiving = kem::Seed::from_bytes(second).unwrap();
    record.fill(0);
    let signer = signing.expand_checked(&registered).unwrap();
    let receiver = receiving.expand_checked(&recipient).unwrap();
    assert_eq!(receiver.decapsulate(&historical), shared);
    let proof = signer.sign(&mut rng, b"after recovery", LOGIN).unwrap();
    registered.verify(b"after recovery", LOGIN, &proof).unwrap();
}
