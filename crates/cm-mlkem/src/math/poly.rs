//! Polynomials: 256 numbers modulo q.

use crate::math::field;

/// A polynomial (also used for its NTT form).
pub type Poly = [u16; 256];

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
