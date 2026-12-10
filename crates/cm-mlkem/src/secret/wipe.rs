//! Wiping secrets from memory.
//!
//! Volatile writes are used because the compiler may skip plain writes to
//! memory that is never read again.

use core::mem::MaybeUninit;
use core::ptr::write_volatile;
use core::sync::atomic::{Ordering, compiler_fence};

use crate::math::poly::Poly;

/// Sets `bytes` to zero.
#[allow(unsafe_code)]
pub fn wipe_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid reference
        unsafe { write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Sets a polynomial to zero.
#[allow(unsafe_code)]
pub fn wipe_poly(poly: &mut Poly) {
    for coefficient in poly.iter_mut() {
        // SAFETY: `coefficient` is a valid reference
        unsafe { write_volatile(coefficient, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Sets every polynomial in `polys` to zero.
pub fn wipe_polys(polys: &mut [Poly]) {
    for poly in polys.iter_mut() {
        wipe_poly(poly);
    }
}

/// Sets 64-bit words, such as a Keccak state, to zero.
#[allow(unsafe_code)]
pub fn wipe_words(words: &mut [u64]) {
    for word in words.iter_mut() {
        // SAFETY: `word` is a valid reference
        unsafe { write_volatile(word, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Runs `operation`, then zeroes the `KIB` KiB of stack it ran in, also when
/// `operation` panics.
///
/// `operation` runs in frames of its own, so everything it leaves on the
/// stack lies in that memory: the named buffers, and also the copies the
/// compiler makes (temporaries, spilled registers, moved values). Only the
/// result, kept in the caller's frame, survives. `KIB` must be at least the
/// stack `operation` uses.
#[inline(always)]
pub fn with_stack_wiped<const KIB: usize, T>(operation: impl FnOnce() -> T) -> T {
    // Dropped, and so zeroing the stack, only if `operation` panics
    let on_unwind = WipeOnUnwind::<KIB>;
    let result = run_apart(operation);
    core::mem::forget(on_unwind);
    wipe_stack::<KIB>();
    result
}

/// Calls `operation` in a frame of its own.
#[inline(never)]
fn run_apart<T>(operation: impl FnOnce() -> T) -> T {
    operation()
}

/// Zeroes the stack while a panic unwinds out of [`run_apart`], which skips
/// the zeroing that follows a return.
struct WipeOnUnwind<const KIB: usize>;

impl<const KIB: usize> Drop for WipeOnUnwind<KIB> {
    #[inline(always)]
    fn drop(&mut self) {
        wipe_stack::<KIB>();
    }
}

/// Zeroes `KIB` KiB of stack: called from the same frame as [`run_apart`],
/// its frame lands on the memory that call used. Rust does not promise this
/// layout; CHANGELOG.md says how it was checked.
#[inline(never)]
#[allow(unsafe_code)]
fn wipe_stack<const KIB: usize>() {
    let mut area = MaybeUninit::<[[u64; 128]; KIB]>::uninit();
    let words = area.as_mut_ptr().cast::<u64>();
    for i in 0..KIB * 128 {
        // SAFETY: `area` holds KIB × 128 words, and i is below that
        unsafe { write_volatile(words.add(i), 0) };
    }
    compiler_fence(Ordering::SeqCst);
}
