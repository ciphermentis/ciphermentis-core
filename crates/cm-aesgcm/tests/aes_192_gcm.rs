//! AES-192-GCM public API tests.

mod common;
use cm_aesgcm::aes_192_gcm as scheme;

const CARRY_TAGS: [(usize, &str); 4] = [
    (4_064, "c915a806b6bcd6426b211520e6e8a14f"),
    (4_065, "608dfc5d3153e9d0f099366884b815c3"),
    (1_048_544, "7bc719a46950b4c43675ca1c665a9d6c"),
    (1_048_545, "7ab91c594b5344d2c522cf1fcbc2071a"),
];

#[path = "common/behavior.rs"]
mod behavior;
