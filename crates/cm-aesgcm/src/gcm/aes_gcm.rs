//! AES-GCM authenticated encryption and decryption (SP 800-38D §7), with
//! 96-bit IVs, the length §5.2.1.1 recommends, and 128-bit tags, the longest
//! of the lengths §5.2.1.2 allows.

use crate::aes::cipher::{RoundKeys, encrypt_block};
use crate::aes::params::Params;
use crate::common::error::Error;
use crate::gcm::ghash::Ghash;
use crate::secret::constant_time;
use crate::secret::wipe::wipe_bytes;

/// Stack wiped after each public operation, in KiB. Measured with rustc 1.98
/// on arm64: the operations themselves use under 2 KiB (5 KiB unoptimized),
/// and unwinding after a panic in the caller's `CryptoRng` up to 24 KiB
/// (26 KiB). The size is the same in every build, because Cargo lets a build
/// turn optimization and debug assertions on and off separately, so neither
/// tells how much stack the build uses.
pub const STACK_KIB: usize = 48;

/// Longest plaintext: 2^39 − 256 bits (§5.2.1.1). With a 96-bit IV, payload
/// blocks use counter values from 2 through 2^32 − 1 inclusive.
const MAX_TEXT_LEN: u64 = (1 << 36) - 32;

/// Longest associated data: 2^64 − 1 bits (§5.2.1.1), so 2^61 − 1 bytes.
const MAX_AAD_LEN: u64 = (1 << 61) - 1;

/// An AES-GCM key ready for use: the AES round keys and the hash subkey
/// H = CIPH_K(0^128) (Algorithm 4, step 1). Wiped when dropped.
#[derive(Clone)]
pub struct ExpandedKey {
    round_keys: RoundKeys,
    h: [u8; 16],
}

impl ExpandedKey {
    /// Expands `key`, which must be the key length of `p`.
    pub fn new(p: Params, key: &[u8]) -> ExpandedKey {
        let round_keys = RoundKeys::new(p, key);
        let mut h = [0u8; 16];
        encrypt_block(&round_keys, &mut h);
        ExpandedKey { round_keys, h }
    }
}

// Wipe when dropped (the round keys wipe themselves)
impl Drop for ExpandedKey {
    fn drop(&mut self) {
        wipe_bytes(&mut self.h);
    }
}

/// J0 = IV ‖ 0^31 ‖ 1, the pre-counter block for a 96-bit IV (Algorithm 4,
/// step 2).
fn pre_counter_block(iv: &[u8; 12]) -> [u8; 16] {
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(iv);
    j0[15] = 1;
    j0
}

/// inc32: adds 1 to the last 32 bits, modulo 2^32 (§6.2).
fn inc32(block: &mut [u8; 16]) {
    let counter = u32::from_be_bytes([block[12], block[13], block[14], block[15]]);
    block[12..].copy_from_slice(&counter.wrapping_add(1).to_be_bytes());
}

/// Algorithm 3, GCTR_K(ICB, X), in place: XORs `data` with the encryptions of
/// ICB, inc32(ICB), …; the last block uses only as much as it needs.
fn gctr(keys: &RoundKeys, icb: &[u8; 16], data: &mut [u8]) {
    let mut counter = *icb;
    let mut keystream = [0u8; 16];
    for chunk in data.chunks_mut(16) {
        keystream = counter;
        encrypt_block(keys, &mut keystream);
        for i in 0..chunk.len() {
            chunk[i] ^= keystream[i];
        }
        inc32(&mut counter);
    }
    wipe_bytes(&mut keystream);
}

/// Algorithm 4, steps 4–6: T = GCTR_K(J0, S), with
/// S = GHASH_H(A ‖ 0^v ‖ C ‖ 0^u ‖ [len(A)]₆₄ ‖ [len(C)]₆₄).
fn tag(key: &ExpandedKey, j0: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut ghash = Ghash::new(&key.h);
    ghash.update_padded(aad);
    ghash.update_padded(ciphertext);
    let mut tag = ghash.finish(aad.len(), ciphertext.len());
    gctr(&key.round_keys, j0, &mut tag);
    tag
}

/// Whether associated data and a message of these lengths in bytes are within
/// §5.2.1.1's limits.
pub fn lengths_are_supported(aad_len: usize, text_len: usize) -> bool {
    aad_len as u64 <= MAX_AAD_LEN && text_len as u64 <= MAX_TEXT_LEN
}

/// Algorithm 4, GCM-AE_K(IV, P, A): encrypts `buffer` in place and returns
/// the tag.
pub fn encrypt(
    key: &ExpandedKey,
    iv: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; 16], Error> {
    if !lengths_are_supported(aad.len(), buffer.len()) {
        return Err(Error::InvalidLength);
    }
    let j0 = pre_counter_block(iv);
    let mut first_counter = j0;
    inc32(&mut first_counter);
    gctr(&key.round_keys, &first_counter, buffer);
    Ok(tag(key, &j0, aad, buffer))
}

/// Algorithm 5, GCM-AD_K(IV, C, A, T): checks the tag in constant time and,
/// only if it matches, decrypts `buffer` in place. On failure `buffer` is
/// left as it was, so no unauthenticated plaintext is released.
pub fn decrypt(
    key: &ExpandedKey,
    iv: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
    received_tag: &[u8; 16],
) -> Result<(), Error> {
    if !lengths_are_supported(aad.len(), buffer.len()) {
        return Err(Error::InvalidLength);
    }
    let j0 = pre_counter_block(iv);
    let mut expected_tag = tag(key, &j0, aad, buffer);
    let matches = constant_time::equal(&expected_tag, received_tag) == 1;
    wipe_bytes(&mut expected_tag);
    if !matches {
        return Err(Error::AuthenticationFailed);
    }
    let mut first_counter = j0;
    inc32(&mut first_counter);
    gctr(&key.round_keys, &first_counter, buffer);
    Ok(())
}
