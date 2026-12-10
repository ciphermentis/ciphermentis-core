//! The hash functions H, G, J and PRF (FIPS 203 §4.1).

use crate::secret::wipe::wipe_bytes;
use crate::sha3::sponge::Sponge;

/// H: SHA3-256.
pub fn h(s: &[u8]) -> [u8; 32] {
    let mut sponge = Sponge::sha3_256();
    sponge.absorb(s);
    let mut output = [0u8; 32];
    sponge.squeeze(&mut output);
    output
}

/// G: SHA3-512, split into two 32-byte halves.
pub fn g(a: &[u8], b: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut sponge = Sponge::sha3_512();
    sponge.absorb(a);
    sponge.absorb(b);
    let mut output = [0u8; 64];
    sponge.squeeze(&mut output);

    let mut first = [0u8; 32];
    let mut second = [0u8; 32];
    first.copy_from_slice(&output[..32]);
    second.copy_from_slice(&output[32..]);
    wipe_bytes(&mut output);
    (first, second)
}

/// J: SHAKE256 with 32 bytes of output.
pub fn j(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut sponge = Sponge::shake256();
    sponge.absorb(a);
    sponge.absorb(b);
    let mut output = [0u8; 32];
    sponge.squeeze(&mut output);
    output
}

/// PRF: SHAKE256 with 64·η bytes of output.
pub fn prf(eta: usize, s: &[u8; 32], b: u8, output: &mut [u8]) {
    debug_assert_eq!(output.len(), 64 * eta);
    let mut sponge = Sponge::shake256();
    sponge.absorb(s);
    sponge.absorb(&[b]);
    sponge.squeeze(output);
}
