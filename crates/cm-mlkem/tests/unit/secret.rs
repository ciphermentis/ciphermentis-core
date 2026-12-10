//! Constant-time comparison and selection, and wiping.

use crate::secret::constant_time::{equal, replace_if_different};
use crate::secret::wipe::{wipe_words, with_stack_wiped};

#[test]
fn equal_finds_any_difference() {
    let a = [0x5au8; 100];
    assert_eq!(equal(&a, &a), 1);
    assert_eq!(equal(&[], &[]), 1);
    for i in 0..100 {
        for bit in 0..8 {
            let mut b = a;
            b[i] ^= 1 << bit;
            assert_eq!(equal(&a, &b), 0, "byte {i}, bit {bit}");
        }
    }
}

#[test]
fn select_picks_the_right_value() {
    let source = [1u8; 32];
    let original = [2u8; 32];

    let mut destination = original;
    replace_if_different(&mut destination, &source, &[0x81, 0], &[0x81, 0]);
    assert_eq!(destination, original);

    replace_if_different(&mut destination, &source, &[0x81, 0], &[0x81, 0x80]);
    assert_eq!(destination, source);
}

#[test]
fn wiping_zeroes_words() {
    let mut words = [u64::MAX; 25];
    wipe_words(&mut words);
    assert_eq!(words, [0; 25]);
}

// Whether the stack really ends up zeroed can't be checked from safe Rust (it
// means reading memory after the call that used it has returned); see
// CHANGELOG.md for how it was checked.
#[test]
fn stack_wiping_runs_the_operation_once_and_returns_its_result() {
    let mut calls = 0;
    let result = with_stack_wiped::<4, _>(|| {
        calls += 1;
        [7u8; 1000]
    });
    assert_eq!(calls, 1);
    assert_eq!(result, [7u8; 1000]);
}

// The zeroing on the way out of a panic can't be checked from safe Rust
// either; this checks that the panic still reaches the caller.
#[test]
fn stack_wiping_lets_a_panic_through() {
    let result = std::panic::catch_unwind(|| {
        with_stack_wiped::<4, _>(|| -> u8 { panic!("operation failed") })
    });
    assert!(result.is_err());
}
