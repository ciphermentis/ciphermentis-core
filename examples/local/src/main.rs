//! Offline demonstration using only synthetic inputs and disposable keys.
//! The test process supplies trusted public keys. No network protocol is implemented.

#![forbid(unsafe_code)]

mod random;
#[cfg(test)]
mod scenarios;

use cm_aesgcm::aes_256_gcm as aes;
use cm_mldsa::ml_dsa_65 as ml;
use cm_mlkem::ml_kem_768 as kem;
use cm_slhdsa::slh_dsa_sha2_192s as slh;
use random::SystemRandom;
use std::error::Error;

const RELEASE: &[u8] = b"ciphermentis/release/v1";
const MESSAGE: &[u8] = b"synthetic manifest v1";

fn signatures(rng: &mut SystemRandom) -> Result<(), Box<dyn Error>> {
    let (ml_public, ml_private) = ml::Seed::generate(rng)?.expand();
    let sig = ml_private.sign_checked(rng, MESSAGE, RELEASE, &ml_public)?;
    assert!(
        ml_public
            .verify(MESSAGE, b"ciphermentis/login/v1", &sig)
            .is_err()
    );

    let (slh_public, slh_private) = slh::generate(rng)?;
    let sig = slh_private.sign_checked(rng, MESSAGE, RELEASE, &slh_public)?;
    slh_public.verify(MESSAGE, RELEASE, &sig)?;
    assert!(
        slh_public
            .verify(b"changed manifest", RELEASE, &sig)
            .is_err()
    );
    Ok(())
}

fn payload(rng: &mut SystemRandom) -> Result<(), Box<dyn Error>> {
    // Test a single payload. The process already trusts the recipient key.
    let (recipient, private) = kem::Seed::generate(rng)?.expand();
    let (ciphertext, sender_secret) = recipient.encapsulate(rng)?;
    let nonce = aes::Nonce::generate(rng)?;
    let header = b"synthetic record v1";
    let original = *b"temporary test data";
    let mut buffer = original;
    let tag =
        aes::Key::from_bytes(sender_secret.as_bytes())?.encrypt(&nonce, header, &mut buffer)?;
    drop(sender_secret);

    let received_secret = private.decapsulate(&ciphertext);
    let key = aes::Key::from_bytes(received_secret.as_bytes())?;
    drop(received_secret);
    let encrypted = buffer;
    assert_eq!(
        key.decrypt(&nonce, b"changed header", &mut buffer, &tag),
        Err(cm_aesgcm::Error::AuthenticationFailed)
    );
    assert_eq!(buffer, encrypted);
    key.decrypt(&nonce, header, &mut buffer, &tag)?;
    assert_eq!(buffer, original);
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut rng = SystemRandom::open()?;
    signatures(&mut rng)?;
    println!(
        "ML-DSA and SLH-DSA signatures verified. Wrong context and changed manifest rejected."
    );
    payload(&mut rng)?;
    println!("ML-KEM and AES-GCM round trip passed. Changed header rejected, buffer preserved.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_both_signatures() {
        signatures(&mut SystemRandom::open().unwrap()).unwrap();
    }

    #[test]
    fn checks_authenticated_decryption() {
        payload(&mut SystemRandom::open().unwrap()).unwrap();
    }

    #[test]
    fn wrong_trusted_key_prevents_returning_signature() {
        let mut rng = SystemRandom::open().unwrap();
        let (_, signer) = ml::generate(&mut rng).unwrap();
        let (different, _) = ml::generate(&mut rng).unwrap();
        assert_eq!(
            signer.sign_checked(&mut rng, MESSAGE, RELEASE, &different),
            Err(cm_mldsa::Error::InvalidSignature)
        );
    }
}
