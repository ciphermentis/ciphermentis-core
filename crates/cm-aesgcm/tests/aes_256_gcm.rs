//! AES-256-GCM public API tests.

mod common;
use cm_aesgcm::aes_256_gcm as scheme;

const CARRY_TAGS: [(usize, &str); 4] = [
    (4_064, "88bbb3f6dd524684c1100577aa23ef8f"),
    (4_065, "fb749dc998ab47c3e810b0dc9a9b36a9"),
    (1_048_544, "c14f3406b176dfd929027a7391ffd2d2"),
    (1_048_545, "d276744034fd75df72fb25cbc0453277"),
];

#[path = "common/behavior.rs"]
mod behavior;
