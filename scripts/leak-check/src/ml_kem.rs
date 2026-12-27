// Included once for each ML-KEM set, with its module as `scheme`.

use crate::marks::{is_secret, public};
use crate::random::SecretRng;
use scheme::{Ciphertext, DecapsulationKey, ENCAPSULATION_KEY_LEN, Seed};

pub fn run() {
    let rng = &mut SecretRng(1);

    // Key generation. The private key also holds the public key and its hash
    let (public_key, private_key) = scheme::generate(rng).unwrap();
    let private_bytes = private_key.as_bytes();
    assert!(is_secret(private_bytes));
    public(public_key.as_bytes());
    public(&private_bytes[ENCAPSULATION_KEY_LEN - 32..2 * ENCAPSULATION_KEY_LEN]);

    // Encapsulation
    let (ciphertext, sent) = public_key.encapsulate(rng).unwrap();
    assert!(is_secret(sent.as_bytes()));
    public(ciphertext.as_bytes());

    // Decapsulation, also of a ciphertext that was changed on the way
    let received = private_key.decapsulate(&ciphertext);
    let mut changed = *ciphertext.as_bytes();
    changed[0] ^= 1;
    let rejected = private_key.decapsulate(&Ciphertext::from_bytes(&changed).unwrap());
    assert!(is_secret(received.as_bytes()) && is_secret(rejected.as_bytes()));

    // Import
    let imported = DecapsulationKey::from_bytes(private_bytes).unwrap();
    assert!(is_secret(imported.as_bytes()));
    DecapsulationKey::from_bytes_checked(private_bytes, &public_key, rng).unwrap();

    // Seeds
    let seed = Seed::generate(rng).unwrap();
    let (seed_public, _) = seed.expand();
    public(seed_public.as_bytes());
    seed.expand_checked(&seed_public).unwrap();

    // Without the right results the run would prove nothing
    public(sent.as_bytes());
    public(received.as_bytes());
    public(rejected.as_bytes());
    assert!(sent == received && sent != rejected);
}
