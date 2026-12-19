//! AES-128-GCM public API tests.

mod common;
use cm_aesgcm::aes_128_gcm as scheme;

const CARRY_TAGS: [(usize, &str); 4] = [
    (4_064, "9359bd03765e7d75198b7265e64e7870"),
    (4_065, "487515a9fdda53af39add121da312780"),
    (1_048_544, "8fbca6066f00a168fd79b49940737fb9"),
    (1_048_545, "99001c9e1424fb39bdb27c183fa89b6e"),
];

#[path = "common/behavior.rs"]
mod behavior;
