// Included once for each ML-DSA set, with its module as `scheme`.

use crate::marks::{is_secret, public, secret};
use crate::random::SecretRng;
use scheme::{Seed, SigningKey};

pub fn run() {
    let rng = &mut SecretRng(2);

    // Key generation. ρ and tr in the signing key are public
    let (verifying_key, signing_key) = scheme::generate(rng).unwrap();
    let signing_bytes = signing_key.as_bytes();
    assert!(is_secret(signing_bytes));
    public(verifying_key.as_bytes());
    public(&signing_bytes[..32]);
    public(&signing_bytes[64..128]);

    // Signing, in both modes
    let mut message = *b"a confidential message";
    secret(&mut message);
    let signatures = [
        signing_key.sign(rng, &message, b"context"),
        signing_key.sign(rng, &message, b"context"),
        signing_key.sign(rng, &message, b"context"),
        signing_key.sign_deterministic(&message, b"context"),
    ]
    .map(Result::unwrap);

    // Import, and the public key that belongs to a signing key
    let imported = SigningKey::from_bytes(signing_bytes).unwrap();
    assert!(is_secret(imported.as_bytes()));
    let derived = signing_key.verifying_key();

    // Seeds
    let seed = Seed::generate(rng).unwrap();
    let (seed_public, _) = seed.expand();
    public(seed_public.as_bytes());
    seed.expand_checked(&seed_public).unwrap();

    // Without the right results the run would prove nothing
    public(derived.as_bytes());
    assert!(derived == verifying_key);
    public(&message);
    for signature in &signatures {
        assert!(is_secret(signature.as_bytes()));
        public(signature.as_bytes());
        verifying_key
            .verify(&message, b"context", signature)
            .unwrap();
    }
}
