//! Reference vectors from the repository's full test corpus.

mod common;

macro_rules! vectors {
    ($module:ident, $name:literal) => {
        mod $module {
            use cm_slhdsa::$module::*;
            const SET: &str = $name;
            include!("common/vectors.rs");
        }
    };
}

vectors!(slh_dsa_sha2_128f, "SLH-DSA-SHA2-128f");
vectors!(slh_dsa_sha2_128s, "SLH-DSA-SHA2-128s");
vectors!(slh_dsa_sha2_192f, "SLH-DSA-SHA2-192f");
vectors!(slh_dsa_sha2_192s, "SLH-DSA-SHA2-192s");
vectors!(slh_dsa_sha2_256f, "SLH-DSA-SHA2-256f");
vectors!(slh_dsa_sha2_256s, "SLH-DSA-SHA2-256s");
vectors!(slh_dsa_shake_128f, "SLH-DSA-SHAKE-128f");
vectors!(slh_dsa_shake_128s, "SLH-DSA-SHAKE-128s");
vectors!(slh_dsa_shake_192f, "SLH-DSA-SHAKE-192f");
vectors!(slh_dsa_shake_192s, "SLH-DSA-SHAKE-192s");
vectors!(slh_dsa_shake_256f, "SLH-DSA-SHAKE-256f");
vectors!(slh_dsa_shake_256s, "SLH-DSA-SHAKE-256s");
