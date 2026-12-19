//! The AES block cipher (FIPS 197 §5): key expansion and the forward cipher.
//! GCM only ever encrypts with AES, so the inverse cipher is not needed.
//!
//! A block is 16 bytes in input order; byte r + 4c is row r, column c of the
//! state (§3.4).

use crate::aes::params::{MAX_NR, Params};
use crate::aes::sbox::sub_bytes;
use crate::secret::wipe::wipe_bytes;

/// The round constants Rcon[1..10], first bytes only (Table 5).
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// The key schedule: Nr + 1 round keys of 16 bytes. Wiped when dropped.
#[derive(Clone)]
pub struct RoundKeys {
    nr: usize,
    keys: [[u8; 16]; MAX_NR + 1],
}

impl RoundKeys {
    /// Algorithm 2, KEYEXPANSION(key): the round keys for `key`, which must be
    /// the key length of `p`.
    pub fn new(p: Params, key: &[u8]) -> RoundKeys {
        debug_assert_eq!(key.len(), p.key_len());
        let nk = p.nk;
        let total_words = 4 * (p.nr + 1);
        let mut w = [[0u8; 4]; 4 * (MAX_NR + 1)];
        for i in 0..nk {
            w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
        }
        for i in nk..total_words {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                temp = rot_word(temp);
                sub_word(&mut temp);
                temp[0] ^= RCON[i / nk - 1];
            } else if nk > 6 && i % nk == 4 {
                sub_word(&mut temp);
            }
            for b in 0..4 {
                w[i][b] = w[i - nk][b] ^ temp[b];
            }
            wipe_bytes(&mut temp);
        }

        // Round key r is the words w[4r..4r + 3]
        let mut keys = [[0u8; 16]; MAX_NR + 1];
        for r in 0..=p.nr {
            for c in 0..4 {
                keys[r][4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
        }
        for word in w.iter_mut() {
            wipe_bytes(word);
        }
        RoundKeys { nr: p.nr, keys }
    }
}

// Wipe when dropped
impl Drop for RoundKeys {
    fn drop(&mut self) {
        for key in self.keys.iter_mut() {
            wipe_bytes(key);
        }
    }
}

/// ROTWORD(): [a0, a1, a2, a3] → [a1, a2, a3, a0] (§5.2).
fn rot_word(word: [u8; 4]) -> [u8; 4] {
    [word[1], word[2], word[3], word[0]]
}

/// SUBWORD(): the S-box on each byte of a word (§5.2).
fn sub_word(word: &mut [u8; 4]) {
    let mut bytes = [0u8; 16];
    bytes[..4].copy_from_slice(word);
    sub_bytes(&mut bytes);
    word.copy_from_slice(&bytes[..4]);
    wipe_bytes(&mut bytes);
}

/// Algorithm 1, CIPHER(in, Nr, w): encrypts `block` in place.
pub fn encrypt_block(keys: &RoundKeys, block: &mut [u8; 16]) {
    add_round_key(block, &keys.keys[0]);
    for round in 1..keys.nr {
        sub_bytes(block);
        shift_rows(block);
        mix_columns(block);
        add_round_key(block, &keys.keys[round]);
    }
    sub_bytes(block);
    shift_rows(block);
    add_round_key(block, &keys.keys[keys.nr]);
}

/// SHIFTROWS() (§5.1.2): row r moves r places to the left.
fn shift_rows(state: &mut [u8; 16]) {
    let before = *state;
    for r in 1..4 {
        for c in 0..4 {
            state[r + 4 * c] = before[r + 4 * ((c + r) % 4)];
        }
    }
}

/// Multiplies by x, {02}, in GF(2^8), without branching on the byte (§4.2).
fn xtime(b: u8) -> u8 {
    (b << 1) ^ (0x1b & 0u8.wrapping_sub(b >> 7))
}

/// MIXCOLUMNS() (§5.1.3): each column times {03}x³ + {01}x² + {01}x + {02}.
/// Row r of a column becomes {02}·`s[r]` ⊕ {03}·`s[r+1]` ⊕ `s[r+2]` ⊕ `s[r+3]`,
/// which is `s[r]` ⊕ (the XOR of all four) ⊕ {02}·(`s[r]` ⊕ `s[r+1]`).
fn mix_columns(state: &mut [u8; 16]) {
    for c in 0..4 {
        let column = [
            state[4 * c],
            state[4 * c + 1],
            state[4 * c + 2],
            state[4 * c + 3],
        ];
        let all = column[0] ^ column[1] ^ column[2] ^ column[3];
        for r in 0..4 {
            state[4 * c + r] = column[r] ^ all ^ xtime(column[r] ^ column[(r + 1) % 4]);
        }
    }
}

/// ADDROUNDKEY() (§5.1.4).
fn add_round_key(state: &mut [u8; 16], key: &[u8; 16]) {
    for i in 0..16 {
        state[i] ^= key[i];
    }
}
