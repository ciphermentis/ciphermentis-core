//! Polynomials: 256 numbers modulo q.

use crate::math::field;

/// A polynomial (also used for its NTT form).
pub type Poly = [u32; 256];

/// The zero polynomial.
pub const ZERO: Poly = [0; 256];

/// a + b.
pub fn add(a: &Poly, b: &Poly) -> Poly {
    let mut sum = ZERO;
    for i in 0..256 {
        sum[i] = field::add(a[i], b[i]);
    }
    sum
}

/// a − b.
pub fn sub(a: &Poly, b: &Poly) -> Poly {
    let mut difference = ZERO;
    for i in 0..256 {
        difference[i] = field::sub(a[i], b[i]);
    }
    difference
}

/// Returns 1 if any number in `polys` has size ≥ `bound`, otherwise 0.
///
/// Checks every number, so the time does not show which one was too big.
pub fn norm_at_least(polys: &[Poly], bound: u32) -> u32 {
    let mut too_big = 0;
    for i in 0..polys.len() {
        for j in 0..256 {
            // 1 if |x| > bound − 1
            too_big |= (bound - 1).wrapping_sub(field::centered_abs(polys[i][j])) >> 31;
        }
    }
    too_big
}
