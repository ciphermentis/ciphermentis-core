//! ML-KEM-768 (security category 3, recommended).

use core::fmt;

use crate::common::error::Error;
use crate::common::rng::CryptoRng;
use crate::common::shared_secret::SharedSecret;
use crate::kem::ml_kem::{self, STACK_KIB};
use crate::kem::params::{ML_KEM_768, Params};
use crate::secret::wipe::{wipe_bytes, with_stack_wiped};

// The parameter set this file uses
const PARAMS: Params = ML_KEM_768;

/// Encapsulation key length in bytes.
pub const ENCAPSULATION_KEY_LEN: usize = 1184;

/// Decapsulation key length in bytes.
pub const DECAPSULATION_KEY_LEN: usize = 2400;

/// Ciphertext length in bytes.
pub const CIPHERTEXT_LEN: usize = 1088;

// Each operation below that handles secrets runs inside `with_stack_wiped`,
// which zeroes the stack the operation used when it returns or panics (best
// effort: see "Memory" in the crate documentation).

/// Makes a new key pair from two 32-byte seeds drawn from `rng`.
///
/// # Errors
///
/// [`Error::RandomGeneration`] if `rng` fails.
#[inline(always)]
pub fn generate(rng: &mut impl CryptoRng) -> Result<(EncapsulationKey, DecapsulationKey), Error> {
    with_stack_wiped::<STACK_KIB, _>(|| {
        let mut encapsulation_key = EncapsulationKey([0u8; ENCAPSULATION_KEY_LEN]);
        let mut decapsulation_key = DecapsulationKey([0u8; DECAPSULATION_KEY_LEN]);
        ml_kem::generate(
            PARAMS,
            rng,
            &mut encapsulation_key.0,
            &mut decapsulation_key.0,
        )?;
        Ok((encapsulation_key, decapsulation_key))
    })
}

/// Encapsulation key (public): give it to whoever will send you a secret.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct EncapsulationKey([u8; ENCAPSULATION_KEY_LEN]);

impl EncapsulationKey {
    /// Reads a key from bytes, checking its length and its coefficient
    /// encoding (FIPS 203 §7.2).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `bytes` is not [`ENCAPSULATION_KEY_LEN`]
    /// bytes long, and [`Error::InvalidEncapsulationKey`] if a coefficient is
    /// not below q = 3329.
    pub fn from_bytes(bytes: &[u8]) -> Result<EncapsulationKey, Error> {
        if bytes.len() != ENCAPSULATION_KEY_LEN {
            return Err(Error::InvalidLength);
        }
        if !ml_kem::encapsulation_key_is_valid(PARAMS, bytes) {
            return Err(Error::InvalidEncapsulationKey);
        }
        let mut key = EncapsulationKey([0u8; ENCAPSULATION_KEY_LEN]);
        key.0.copy_from_slice(bytes);
        Ok(key)
    }

    /// The key's bytes.
    pub fn as_bytes(&self) -> &[u8; ENCAPSULATION_KEY_LEN] {
        &self.0
    }

    /// Makes a shared secret, plus the ciphertext to send to the key's owner,
    /// from 32 random bytes drawn from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::RandomGeneration`] if `rng` fails.
    #[inline(always)]
    pub fn encapsulate(
        &self,
        rng: &mut impl CryptoRng,
    ) -> Result<(Ciphertext, SharedSecret), Error> {
        with_stack_wiped::<STACK_KIB, _>(|| {
            let mut ciphertext = Ciphertext([0u8; CIPHERTEXT_LEN]);
            let mut shared_secret = SharedSecret([0u8; 32]);
            ml_kem::encapsulate(
                PARAMS,
                rng,
                &self.0,
                &mut ciphertext.0,
                &mut shared_secret.0,
            )?;
            Ok((ciphertext, shared_secret))
        })
    }
}

/// Decapsulation key (private): keep it secret. Wiped from memory when dropped.
#[derive(Clone)]
pub struct DecapsulationKey([u8; DECAPSULATION_KEY_LEN]);

impl DecapsulationKey {
    /// Imports an expanded key, checking its length, the stored hash, and the
    /// encoding of the embedded encapsulation key.
    ///
    /// Pairwise consistency is a separate check described in FIPS 203 §7.1.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `bytes` is not [`DECAPSULATION_KEY_LEN`]
    /// bytes long, and [`Error::InvalidDecapsulationKey`] if another check
    /// fails.
    #[inline(always)]
    pub fn from_bytes(bytes: &[u8]) -> Result<DecapsulationKey, Error> {
        with_stack_wiped::<STACK_KIB, _>(|| {
            if bytes.len() != DECAPSULATION_KEY_LEN {
                return Err(Error::InvalidLength);
            }
            if !ml_kem::decapsulation_key_is_valid(PARAMS, bytes) {
                return Err(Error::InvalidDecapsulationKey);
            }
            let mut key = DecapsulationKey([0u8; DECAPSULATION_KEY_LEN]);
            key.0.copy_from_slice(bytes);
            Ok(key)
        })
    }

    /// The key's bytes. Keep them secret.
    pub fn as_bytes(&self) -> &[u8; DECAPSULATION_KEY_LEN] {
        &self.0
    }

    /// Returns the encapsulation key embedded in this decapsulation key.
    pub fn encapsulation_key(&self) -> EncapsulationKey {
        let mut key = EncapsulationKey([0u8; ENCAPSULATION_KEY_LEN]);
        key.0
            .copy_from_slice(ml_kem::embedded_encapsulation_key(PARAMS, &self.0));
        key
    }

    /// Gets the shared secret from a ciphertext. A bad ciphertext gives an unrelated secret.
    #[inline(always)]
    pub fn decapsulate(&self, ciphertext: &Ciphertext) -> SharedSecret {
        with_stack_wiped::<STACK_KIB, _>(|| {
            let mut shared_secret = SharedSecret([0u8; 32]);
            ml_kem::decapsulate(PARAMS, &self.0, &ciphertext.0, &mut shared_secret.0);
            shared_secret
        })
    }
}

// Too long to print
impl fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("EncapsulationKey(..)")
    }
}

// Wipe when dropped
impl Drop for DecapsulationKey {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

// Never print the key
impl fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("DecapsulationKey(..)")
    }
}

/// Ciphertext: carries a shared secret to the key's owner.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Ciphertext([u8; CIPHERTEXT_LEN]);

impl Ciphertext {
    /// Reads a ciphertext from bytes. Only the length is checked.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `bytes` is not [`CIPHERTEXT_LEN`] bytes long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Ciphertext, Error> {
        if bytes.len() != CIPHERTEXT_LEN {
            return Err(Error::InvalidLength);
        }
        let mut ciphertext = Ciphertext([0u8; CIPHERTEXT_LEN]);
        ciphertext.0.copy_from_slice(bytes);
        Ok(ciphertext)
    }

    /// The ciphertext's bytes.
    pub fn as_bytes(&self) -> &[u8; CIPHERTEXT_LEN] {
        &self.0
    }
}

// Too long to print
impl fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("Ciphertext(..)")
    }
}
