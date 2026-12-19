//! Constant-time comparison and wiping.

use crate::secret::constant_time::equal;
use crate::secret::wipe::{wipe_bytes, wipe_u32s, wipe_words, with_stack_wiped};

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
fn wiping_zeroes_bytes_and_words() {
    let mut bytes = [0xffu8; 33];
    wipe_bytes(&mut bytes);
    assert_eq!(bytes, [0; 33]);
    let mut words = [u32::MAX; 8];
    wipe_u32s(&mut words);
    assert_eq!(words, [0; 8]);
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
#[cfg(panic = "unwind")]
#[test]
fn stack_wiping_lets_a_panic_through() {
    let result = std::panic::catch_unwind(|| {
        with_stack_wiped::<4, _>(|| -> u8 { panic!("operation failed") })
    });
    assert!(result.is_err());
}

#[test]
fn guarded_random_bytes_are_wiped_on_success_and_error() {
    use crate::secret::wipe::WipeOnDrop;

    // Model a generator that can stop after a partial write.
    let mut bytes = [0u8; 32];
    for fail in [false, true] {
        let result = (|| {
            let guard = WipeOnDrop(&mut bytes);
            guard.0[..7].fill(0xa5);
            if fail {
                return Err(());
            }
            guard.0[7..].fill(0x5a);
            Ok(())
        })();
        assert_eq!(result.is_err(), fail);
        assert_eq!(bytes, [0; 32]);
    }
}

#[cfg(panic = "unwind")]
#[test]
fn guarded_random_bytes_are_wiped_on_unwind() {
    use crate::secret::wipe::WipeOnDrop;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let mut bytes = [0u8; 32];
    let result = catch_unwind(AssertUnwindSafe(|| {
        let guard = WipeOnDrop(&mut bytes);
        guard.0[..7].fill(0xa5);
        panic!("interrupted generator");
    }));
    assert!(result.is_err());
    assert_eq!(bytes, [0; 32]);
}

#[test]
fn guarded_scratch_is_wiped_on_return() {
    use crate::secret::wipe::WipeOnDrop;

    let mut scratch = [0u8; 32];
    {
        let guard = WipeOnDrop(&mut scratch);
        guard.0.fill(0x5a);
    }
    assert_eq!(scratch, [0; 32]);
}

#[cfg(panic = "unwind")]
#[test]
fn guarded_scratch_is_wiped_on_unwind() {
    use crate::secret::wipe::WipeOnDrop;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let mut scratch = [0u8; 32];
    let result = catch_unwind(AssertUnwindSafe(|| {
        let guard = WipeOnDrop(&mut scratch);
        guard.0.fill(0x5a);
        panic!("interrupted chain");
    }));
    assert!(result.is_err());
    assert_eq!(scratch, [0; 32]);
}
