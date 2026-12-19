//! Reference vectors from the repository's full test corpus.

mod common;

macro_rules! vectors {
    ($module:ident, $bits:literal, $failures:literal) => {
        mod $module {
            use cm_aesgcm::$module::*;
            const ENCRYPTION_TESTS: &str = concat!("gcmEncryptExtIV", $bits, ".rsp");
            const DECRYPTION_TESTS: &str = concat!("gcmDecrypt", $bits, ".rsp");
            const DECRYPTION_FAILURES: usize = $failures;
            include!("common/vectors.rs");
        }
    };
}

vectors!(aes_128_gcm, 128, 196);
vectors!(aes_192_gcm, 192, 190);
vectors!(aes_256_gcm, 256, 191);
