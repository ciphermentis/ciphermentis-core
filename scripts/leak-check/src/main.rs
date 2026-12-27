//! Looks for secrets that decide which way the compiled crates jump, or which
//! memory they use. docs/testing.md explains how to run it.
//!
//! The tests mark their keys, messages and random bytes as secret, and every
//! jump and memory address that depends on them is reported. A place that is
//! not listed in `check/allowed.rs` counts as a leak.
//!
//! On x86-64 and arm64, the tests run under Valgrind. For RISC-V and
//! Cortex-M0, this program is compiled once more without an operating system,
//! and `check/simulator` runs the result.

#![cfg_attr(target_os = "none", no_std, no_main)]

mod random;
mod requests;

// The program for a chip only runs the tests
#[cfg(target_os = "none")]
mod chip;
#[cfg(target_os = "none")]
use chip as marks;

// The one for this computer also starts them and judges what they report
#[cfg(not(target_os = "none"))]
mod check;
#[cfg(not(target_os = "none"))]
use check::valgrind as marks;

use core::hint::black_box;

// Every set runs the same file for its algorithm
mod ml_kem_512 {
    use cm_mlkem::ml_kem_512 as scheme;
    include!("ml_kem.rs");
}
mod ml_kem_768 {
    use cm_mlkem::ml_kem_768 as scheme;
    include!("ml_kem.rs");
}
mod ml_kem_1024 {
    use cm_mlkem::ml_kem_1024 as scheme;
    include!("ml_kem.rs");
}
mod ml_dsa_44 {
    use cm_mldsa::ml_dsa_44 as scheme;
    include!("ml_dsa.rs");
}
mod ml_dsa_65 {
    use cm_mldsa::ml_dsa_65 as scheme;
    include!("ml_dsa.rs");
}
mod ml_dsa_87 {
    use cm_mldsa::ml_dsa_87 as scheme;
    include!("ml_dsa.rs");
}
mod slh_dsa_sha2_128f {
    use cm_slhdsa::slh_dsa_sha2_128f as scheme;
    include!("slh_dsa.rs");
}
mod slh_dsa_sha2_192f {
    use cm_slhdsa::slh_dsa_sha2_192f as scheme;
    include!("slh_dsa.rs");
}
mod slh_dsa_shake_128f {
    use cm_slhdsa::slh_dsa_shake_128f as scheme;
    include!("slh_dsa.rs");
}
mod aes_128_gcm {
    use cm_aesgcm::aes_128_gcm as scheme;
    include!("aes_gcm.rs");
}
mod aes_192_gcm {
    use cm_aesgcm::aes_192_gcm as scheme;
    include!("aes_gcm.rs");
}
mod aes_256_gcm {
    use cm_aesgcm::aes_256_gcm as scheme;
    include!("aes_gcm.rs");
}

// For SLH-DSA, three fast sets cover SHA-256, SHA-512 and SHAKE. The others
// run the same code with other sizes
const SETS: [(&str, fn()); 12] = [
    ("ML-KEM-512", ml_kem_512::run),
    ("ML-KEM-768", ml_kem_768::run),
    ("ML-KEM-1024", ml_kem_1024::run),
    ("ML-DSA-44", ml_dsa_44::run),
    ("ML-DSA-65", ml_dsa_65::run),
    ("ML-DSA-87", ml_dsa_87::run),
    ("SLH-DSA-SHA2-128f", slh_dsa_sha2_128f::run),
    ("SLH-DSA-SHA2-192f", slh_dsa_sha2_192f::run),
    ("SLH-DSA-SHAKE-128f", slh_dsa_shake_128f::run),
    ("AES-128-GCM", aes_128_gcm::run),
    ("AES-192-GCM", aes_192_gcm::run),
    ("AES-256-GCM", aes_256_gcm::run),
];

#[cfg(not(target_os = "none"))]
fn main() -> std::process::ExitCode {
    check::main()
}

/// Branches on a secret on purpose. If this is missed, a clean run would prove
/// nothing.
#[inline(never)]
fn planted_leak() {
    let mut byte = [1];
    marks::secret(&mut byte);
    if black_box(byte)[0] == 1 {
        black_box("odd");
    }
}
