// Included once for each AES-GCM key size, with its module as `scheme`.

use crate::marks::{is_secret, public};
use crate::random::SecretRng;
use scheme::{KEY_LEN, Key, Nonce, Tag};

pub fn run() {
    let rng = &mut SecretRng(4);

    // A new key, and an imported one
    let mut bytes = [0u8; KEY_LEN];
    rng.fill(&mut bytes);
    for key in [
        scheme::generate(rng).unwrap(),
        Key::from_bytes(&bytes).unwrap(),
    ] {
        assert!(is_secret(key.as_bytes()));

        // Encryption
        let nonce = Nonce::from_bytes(&[7; 12]).unwrap();
        let mut message = [0u8; 100];
        rng.fill(&mut message);
        let mut data = message;
        let tag = key.encrypt(&nonce, b"header", &mut data).unwrap();
        assert!(is_secret(&data) && is_secret(tag.as_bytes()));
        public(&data);
        public(tag.as_bytes());

        // Decryption, also with a wrong tag
        let mut wrong = *tag.as_bytes();
        wrong[0] ^= 1;
        let wrong = Tag::from_bytes(&wrong).unwrap();
        assert!(key.decrypt(&nonce, b"header", &mut data, &wrong).is_err());
        key.decrypt(&nonce, b"header", &mut data, &tag).unwrap();
        assert!(is_secret(&data));

        // Without the right result the run would prove nothing
        public(&data);
        public(&message);
        assert!(data == message);
    }
}
