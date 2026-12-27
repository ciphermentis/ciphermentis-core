//! The jumps and addresses that may depend on a secret, and why that gives
//! nothing away. They are reported because they are computed from a key or from
//! random bytes, even where the result is public.
//!
//! Each entry is a function and one of its lines. An empty line allows the
//! whole function. Compilers merge code, and then a jump has no line itself. It
//! counts as part of the last line before it in the same function. An entry
//! with "after" allows only such jumps. Add an entry only for a value that an
//! attacker may know.

pub const ALLOWED: [(&str, &str); 31] = [
    // The matrix A comes from ρ, which is in the public key
    ("cm-mlkem sample_ntt", ""),
    ("cm-mldsa rej_ntt_poly", ""),
    // Key generation skips the half-bytes that it cannot use. Where they were
    // says nothing about the ones that it keeps
    ("cm-mldsa rej_bounded_poly", "if low < limit {"),
    ("cm-mldsa rej_bounded_poly", "if high < limit && j < 256 {"),
    // The same two decisions in builds for RISC-V
    (
        "cm-mldsa rej_bounded_poly",
        "let low = (block[i] & 0x0f) as u32;",
    ),
    ("cm-mldsa rej_bounded_poly", "after j += 1;"),
    // Signing starts again with a new mask when FIPS 204 rejects an attempt.
    // How often that happens does not depend on the key
    ("cm-mldsa sign_with_mu", "if too_big == 1 {"),
    (
        "cm-mldsa sign_with_mu",
        "if poly::norm_at_least(&ct0[..k], p.gamma2) == 1 || ones > p.omega {",
    ),
    // The same two decisions in builds for Cortex-M0
    (
        "cm-mldsa sign_with_mu",
        "let too_big = poly::norm_at_least(&z[..l], p.gamma1 - p.beta())",
    ),
    ("cm-mldsa sign_with_mu", "after for i in 0..k {"),
    // The challenge comes from a hash that is part of the signature. A rejected
    // attempt has its own hash, which says nothing about its mask
    ("cm-mldsa sample_in_ball", ""),
    // The hint is part of the signature
    ("cm-mldsa hint_bit_pack", ""),
    // The leaf positions and chain lengths of a signature can be computed from it
    ("cm-slhdsa climb", ""),
    ("cm-slhdsa chain", ""),
    // The first of them in a build with Rust 1.85 for RISC-V
    ("cm-slhdsa word", "u32::from_be_bytes(["),
    // Whether a key passes its import or recovery checks. The caller is told
    (
        "cm-mlkem check_key_pair",
        "|| !is_reduced_12(&dk[..384 * p.k])",
    ),
    // In a key that passes, every number does, so this always goes the same way
    (
        "cm-mlkem is_reduced_12",
        "valid &= (first < Q) & (second < Q);",
    ),
    ("cm-mlkem check_key_pair", "if sent != received {"),
    ("cm-mlkem check_key_pair", "pub fn check_key_pair("),
    ("cm-mlkem check_key_pair", "after }"),
    (
        "cm-mlkem from_bytes_checked",
        "ml_kem::check_key_pair(PARAMS, bytes, expected.as_bytes(), rng)?;",
    ),
    ("cm-mlkem expand_checked", "if &public != expected {"),
    (
        "cm-mldsa rebuild_keys",
        "if !encode::sk_decode(p, sk, &mut parts) {",
    ),
    ("cm-mldsa signing_key_is_valid", "let valid = rebuild_keys("),
    (
        "cm-mldsa from_bytes",
        "if !ml_dsa::signing_key_is_valid(PARAMS, bytes) {",
    ),
    ("cm-mldsa expand_checked", "if &public != expected {"),
    (
        "cm-slhdsa from_bytes",
        "if !slh_dsa::signing_key_is_valid(PARAMS, bytes) {",
    ),
    // Whether the tag is right. The caller is told
    ("cm-aesgcm decrypt", "if !matches {"),
    // Whether two keys or tags are equal. These three crates tell the caller
    // each time. cm-mlkem keeps it secret in decapsulation and is not listed
    (
        "cm-mldsa difference_mask",
        "comparison[0] = 0u8.wrapping_sub(is_different as u8);",
    ),
    (
        "cm-slhdsa difference_mask",
        "comparison[0] = 0u8.wrapping_sub(is_different as u8);",
    ),
    (
        "cm-aesgcm difference_mask",
        "comparison[0] = 0u8.wrapping_sub(is_different as u8);",
    ),
];
