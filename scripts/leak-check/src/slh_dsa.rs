// Included once for each SLH-DSA set, with its module as `scheme`.

use crate::marks::{is_secret, public, secret};
use crate::random::SecretRng;
use scheme::{SIGNING_KEY_LEN, SigningKey};

/// The signatures to make, with random bytes or without. One takes billions of
/// instructions, so in the simulator only SHA2-192f makes one. It uses both
/// SHA-256 and SHA-512.
const IS_RANDOM: &[bool] = match (cfg!(target_os = "none"), SIGNING_KEY_LEN) {
    (false, _) => &[true, false],
    (true, 96) => &[true],
    (true, _) => &[],
};

pub fn run() {
    let rng = &mut SecretRng(3);

    // Key generation. The second half of the signing key is the public key
    let (verifying_key, signing_key) = scheme::generate(rng).unwrap();
    let signing_bytes = signing_key.as_bytes();
    assert!(is_secret(signing_bytes));
    public(verifying_key.as_bytes());
    public(&signing_bytes[SIGNING_KEY_LEN / 2..]);

    // Import, which computes the public key again
    let imported = SigningKey::from_bytes(signing_bytes).unwrap();
    assert!(is_secret(imported.as_bytes()));

    // Signing
    for is_random in IS_RANDOM {
        let mut message = *b"a confidential message";
        secret(&mut message);
        let signature = if *is_random {
            signing_key.sign(rng, &message, b"context")
        } else {
            signing_key.sign_deterministic(&message, b"context")
        }
        .unwrap();
        assert!(is_secret(signature.as_bytes()));

        // Without the right result the run would prove nothing
        public(&message);
        public(signature.as_bytes());
        verifying_key
            .verify(&message, b"context", &signature)
            .unwrap();
    }
}
