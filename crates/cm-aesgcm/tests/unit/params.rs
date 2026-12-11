//! Key sizes and rounds, checked against FIPS 197 Table 3.

use crate::aes::params::{AES_128, AES_192, AES_256};
use crate::{aes_128_gcm, aes_192_gcm, aes_256_gcm};

#[test]
fn key_sizes_match_fips_197_table_3() {
    assert_eq!((AES_128.nk, AES_128.nr, AES_128.key_len()), (4, 10, 16));
    assert_eq!((AES_192.nk, AES_192.nr, AES_192.key_len()), (6, 12, 24));
    assert_eq!((AES_256.nk, AES_256.nr, AES_256.key_len()), (8, 14, 32));
}

#[test]
fn module_constants_match_their_key_sizes() {
    assert_eq!(aes_128_gcm::KEY_LEN, AES_128.key_len());
    assert_eq!(aes_192_gcm::KEY_LEN, AES_192.key_len());
    assert_eq!(aes_256_gcm::KEY_LEN, AES_256.key_len());

    // 96-bit nonces and 128-bit tags for every key size
    for (nonce_len, tag_len) in [
        (aes_128_gcm::NONCE_LEN, aes_128_gcm::TAG_LEN),
        (aes_192_gcm::NONCE_LEN, aes_192_gcm::TAG_LEN),
        (aes_256_gcm::NONCE_LEN, aes_256_gcm::TAG_LEN),
    ] {
        assert_eq!((nonce_len, tag_len), (12, 16));
    }
}
