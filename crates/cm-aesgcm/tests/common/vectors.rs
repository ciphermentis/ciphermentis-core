use crate::common::{data::read_test_file, gcm_cases};
use cm_aesgcm::Error;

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
