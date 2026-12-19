//! Reference vectors from the repository's full test corpus.

mod common;

macro_rules! vectors {
    ($module:ident, $name:literal) => {
        mod $module {
            use cm_mldsa::$module::*;
            const SET: &str = $name;
            include!("common/vectors.rs");
        }
    };
}

vectors!(ml_dsa_44, "ML-DSA-44");
vectors!(ml_dsa_65, "ML-DSA-65");
vectors!(ml_dsa_87, "ML-DSA-87");
