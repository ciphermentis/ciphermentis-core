//! AES-128-GCM: AES with a 128-bit key, in Galois/Counter Mode.

use core::fmt;

use crate::aes::params::{AES_128, Params};
use crate::common::error::Error;
use crate::common::rng::CryptoRng;
use crate::gcm::aes_gcm::{self, ExpandedKey, STACK_KIB};
use crate::secret::constant_time;
use crate::secret::wipe::{WipeOnDrop, wipe_bytes, with_stack_wiped};

// The key size this file uses
const PARAMS: Params = AES_128;

/// Key length in bytes.
pub const KEY_LEN: usize = 16;

/// Nonce length in bytes: 96 bits, the IV length SP 800-38D recommends (§5.2.1.1).
pub const NONCE_LEN: usize = 12;

/// Tag length in bytes: the full 128 bits.
pub const TAG_LEN: usize = 16;

/// Makes a new key from [`KEY_LEN`] random bytes drawn from `rng`.
///
/// # Errors
///
/// [`Error::RandomGeneration`] if `rng` fails.
#[inline(always)]
pub fn generate(rng: &mut impl CryptoRng) -> Result<Key, Error> {
    with_stack_wiped::<STACK_KIB, _>(|| {
        let mut bytes = [0u8; KEY_LEN];
        let key = WipeOnDrop(&mut bytes);
        rng.try_fill_bytes(key.0)
            .map_err(|_| Error::RandomGeneration)?;
        Ok(Key::expand(key.0))
    })
}

/// Key (secret): the sender and the recipient share it. Wiped from memory
/// when dropped.
#[derive(Clone)]
pub struct Key {
    bytes: [u8; KEY_LEN],
    expanded: ExpandedKey, // round keys and the hash subkey H
}

impl Key {
    /// A key from its bytes, with its round keys and hash subkey worked out.
    fn expand(bytes: &[u8; KEY_LEN]) -> Key {
        Key {
            bytes: *bytes,
            expanded: ExpandedKey::new(PARAMS, bytes),
        }
    }

    /// Reads a key from bytes. Only the length is checked: any [`KEY_LEN`]
    /// bytes are a valid key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `bytes` is not [`KEY_LEN`] bytes long.
    #[inline(always)]
    pub fn from_bytes(bytes: &[u8]) -> Result<Key, Error> {
        let bytes: &[u8; KEY_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        Ok(with_stack_wiped::<STACK_KIB, _>(|| Key::expand(bytes)))
    }

    /// The key's bytes. Keep them secret.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }

    /// Encrypts `buffer` in place, and returns the tag that authenticates it
    /// together with `associated_data` (SP 800-38D Algorithm 4).
    ///
    /// `associated_data`, such as a header sent in the clear, is
    /// authenticated but not encrypted; the recipient must supply the same
    /// bytes. Send the nonce and the tag with the ciphertext.
    ///
    /// Never encrypt twice with the same nonce and key: that reveals the XOR
    /// of the two plaintexts and lets an attacker forge messages (SP 800-38D
    /// §8). See [`Nonce`] for the two ways to choose nonces.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `buffer` is longer than 2^36 − 32 bytes or
    /// `associated_data` longer than 2^61 − 1 bytes (SP 800-38D §5.2.1.1).
    #[inline(always)]
    pub fn encrypt(
        &self,
        nonce: &Nonce,
        associated_data: &[u8],
        buffer: &mut [u8],
    ) -> Result<Tag, Error> {
        with_stack_wiped::<STACK_KIB, _>(|| {
            aes_gcm::encrypt(&self.expanded, &nonce.0, associated_data, buffer).map(Tag)
        })
    }

    /// Checks `tag` against the ciphertext in `buffer` and `associated_data`
    /// and, only if it matches, decrypts `buffer` in place (SP 800-38D
    /// Algorithm 5). On failure `buffer` is left as it was, so no
    /// unauthenticated plaintext is released.
    ///
    /// # Errors
    ///
    /// - [`Error::AuthenticationFailed`] if the tag does not match: the
    ///   ciphertext, associated data, nonce or tag was changed, or this is
    ///   not the key that encrypted.
    /// - [`Error::InvalidLength`] if `buffer` or `associated_data` is longer
    ///   than [`Key::encrypt`] accepts.
    #[inline(always)]
    pub fn decrypt(
        &self,
        nonce: &Nonce,
        associated_data: &[u8],
        buffer: &mut [u8],
        tag: &Tag,
    ) -> Result<(), Error> {
        with_stack_wiped::<STACK_KIB, _>(|| {
            aes_gcm::decrypt(&self.expanded, &nonce.0, associated_data, buffer, &tag.0)
        })
    }
}

// Wipe when dropped (the expanded key wipes itself)
impl Drop for Key {
    fn drop(&mut self) {
        wipe_bytes(&mut self.bytes);
    }
}

// Never print the key
impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("Key(..)")
    }
}

/// Nonce (public), the IV of SP 800-38D: send it with the ciphertext.
///
/// This crate does not track nonces. Coordinate allocation across senders
/// and restarts and retire the key before the sequence runs out.
///
/// Use a fresh nonce for each encryption under a key, including when only
/// the associated data changes. Decryption may use the original nonce again. SP 800-38D
/// allows two ways to choose nonces; use one of them, not both, for a given
/// key (§8.2):
///
/// - random, with [`Nonce::generate`] (§8.2.2); then encrypt at most 2^32
///   messages in total across all devices using the key (§8.3);
/// - deterministic, with a field that is fixed for each sender followed by a
///   counter that never repeats, such as 4 and 8 bytes (§8.2.1), given to
///   [`Nonce::from_bytes`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Nonce([u8; NONCE_LEN]);

impl Nonce {
    /// A random nonce: [`NONCE_LEN`] bytes from `rng` (SP 800-38D §8.2.2).
    ///
    /// # Errors
    ///
    /// [`Error::RandomGeneration`] if `rng` fails.
    pub fn generate(rng: &mut impl CryptoRng) -> Result<Nonce, Error> {
        let mut nonce = Nonce([0u8; NONCE_LEN]);
        rng.try_fill_bytes(&mut nonce.0)
            .map_err(|_| Error::RandomGeneration)?;
        Ok(nonce)
    }

    /// Reads a nonce from bytes. Only the length is checked.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `bytes` is not [`NONCE_LEN`] bytes long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Nonce, Error> {
        let bytes: &[u8; NONCE_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        Ok(Nonce(*bytes))
    }

    /// The nonce's bytes.
    pub fn as_bytes(&self) -> &[u8; NONCE_LEN] {
        &self.0
    }
}

/// Tag (public): authenticates the ciphertext and the associated data. Send it
/// with them.
#[derive(Clone, Copy, Eq, Debug)]
#[must_use = "Store or transmit this tag with the ciphertext"]
pub struct Tag([u8; TAG_LEN]);

impl Tag {
    /// Reads a tag from bytes. Only the length is checked.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `bytes` is not [`TAG_LEN`] bytes long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Tag, Error> {
        let bytes: &[u8; TAG_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        Ok(Tag(*bytes))
    }

    /// The tag's bytes.
    pub fn as_bytes(&self) -> &[u8; TAG_LEN] {
        &self.0
    }
}

// `==` in constant time
impl PartialEq for Tag {
    fn eq(&self, other: &Tag) -> bool {
        constant_time::equal(&self.0, &other.0) == 1
    }
}
