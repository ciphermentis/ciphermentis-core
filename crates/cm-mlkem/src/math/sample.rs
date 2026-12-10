//! Making polynomials from random bytes (FIPS 203 §4.2.2).

use crate::math::field::{self, Q};
use crate::math::poly::{Poly, ZERO};
use crate::sha3::sponge::Sponge;

/// Algorithm 7: a random polynomial in NTT form, from the seed ρ and indexes j, i.
pub fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Poly {
    let mut xof = Sponge::shake128();
    xof.absorb(rho);
    xof.absorb(&[j, i]);

    let mut a = ZERO;
    let mut count = 0;
    // Read one SHAKE128 block at a time
    let mut block = [0u8; 168];
    while count < 256 {
        xof.squeeze(&mut block);
        let mut k = 0;
        while k < 168 && count < 256 {
            // Three bytes give two 12-bit candidates
            let d1 = block[k] as u16 | ((block[k + 1] & 0x0f) as u16) << 8;
            let d2 = (block[k + 1] >> 4) as u16 | (block[k + 2] as u16) << 4;
            // Keep the ones below q
            if d1 < Q {
                a[count] = d1;
                count += 1;
            }
            if d2 < Q && count < 256 {
                a[count] = d2;
                count += 1;
            }
            k += 3;
        }
    }
    a
}

/// Algorithm 8: a small noise polynomial, numbers between −η and η.
pub fn sample_poly_cbd(eta: usize, bytes: &[u8]) -> Poly {
    debug_assert_eq!(bytes.len(), 64 * eta);
    let mut f = ZERO;
    for i in 0..256 {
        // (sum of η bits) − (sum of the next η bits)
        let mut x = 0;
        let mut y = 0;
        for j in 0..eta {
            x += bit(bytes, 2 * i * eta + j);
            y += bit(bytes, 2 * i * eta + eta + j);
        }
        f[i] = field::sub(x, y);
    }
    f
}

/// Bit number `index` of `bytes`.
fn bit(bytes: &[u8], index: usize) -> u16 {
    ((bytes[index / 8] >> (index % 8)) & 1) as u16
}
