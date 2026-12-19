//! ML-DSA-44 targets security category 2 with an approved key-generation RBG
//! of at least 192-bit strength. At 128 to less than 192 bits, FIPS 204
//! §3.6.1 assigns category 1. See [`CryptoRng`].

use core::fmt;

use crate::common::error::Error;
use crate::common::rng::CryptoRng;
use crate::dsa::ml_dsa::{self, KEY_STACK_KIB, SIGN_STACK_KIB, VERIFY_STACK_KIB};
use crate::dsa::params::{ML_DSA_44, Params};
use crate::secret::wipe::{wipe_bytes, with_stack_wiped};

// The parameter set this file uses
const PARAMS: Params = ML_DSA_44;

/// Verifying key length in bytes.
pub const VERIFYING_KEY_LEN: usize = 1312;

/// Signing key length in bytes.
pub const SIGNING_KEY_LEN: usize = 2560;

/// Signature length in bytes.
pub const SIGNATURE_LEN: usize = 2420;

/// Makes a new key pair from a 32-byte seed drawn from `rng`.
///
/// # Errors
///
/// [`Error::RandomGeneration`] if `rng` fails.
#[inline(always)]
pub fn generate(rng: &mut impl CryptoRng) -> Result<(VerifyingKey, SigningKey), Error> {
    with_stack_wiped::<KEY_STACK_KIB, _>(|| {
        let mut verifying_key = VerifyingKey([0u8; VERIFYING_KEY_LEN]);
        let mut signing_key = SigningKey([0u8; SIGNING_KEY_LEN]);
        ml_dsa::generate(PARAMS, rng, &mut verifying_key.0, &mut signing_key.0)?;
        Ok((verifying_key, signing_key))
    })
}

/// Verifying key (public): give it to whoever will check your signatures.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct VerifyingKey([u8; VERIFYING_KEY_LEN]);

impl VerifyingKey {
    /// Reads a key from bytes. Only the length is checked: every encoding is a valid key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `bytes` is not [`VERIFYING_KEY_LEN`] bytes long.
    pub fn from_bytes(bytes: &[u8]) -> Result<VerifyingKey, Error> {
        if bytes.len() != VERIFYING_KEY_LEN {
            return Err(Error::InvalidLength);
        }
        let mut key = VerifyingKey([0u8; VERIFYING_KEY_LEN]);
        key.0.copy_from_slice(bytes);
        Ok(key)
    }

    /// The key's bytes.
    pub fn as_bytes(&self) -> &[u8; VERIFYING_KEY_LEN] {
        &self.0
    }

    /// Checks `signature` on `message`, signed with the same `context`.
    ///
    /// Like FIPS 204, this treats its inputs as public: how long it takes can
    /// depend on them. FIPS 204 asks for extra care against side channels when
    /// the message or signature is confidential, such as a signature used as a
    /// bearer token (§3.6.3). This function only goes as far as wiping the
    /// memory it used.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] if the signature is not valid for this key,
    /// message and context, including when `context` is longer than 255 bytes.
    #[inline(always)]
    pub fn verify(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &Signature,
    ) -> Result<(), Error> {
        with_stack_wiped::<VERIFY_STACK_KIB, _>(|| {
            ml_dsa::verify(PARAMS, &self.0, message, context, &signature.0)
        })
    }
}

/// Signing key (private): keep it secret. Wiped from memory when dropped.
#[derive(Clone)]
pub struct SigningKey([u8; SIGNING_KEY_LEN]);

impl SigningKey {
    /// Imports a key, checking its length, that s1 and s2 are in range, and
    /// that t0 and tr match the rest of the key.
    ///
    /// Authenticate the entire private record before import. The public key
    /// cannot detect changes to `K`. During recovery, also compare
    /// [`Self::verifying_key`] with the account's trusted verifying key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `bytes` is not [`SIGNING_KEY_LEN`] bytes
    /// long, and [`Error::InvalidSigningKey`] if another check fails.
    #[inline(always)]
    pub fn from_bytes(bytes: &[u8]) -> Result<SigningKey, Error> {
        if bytes.len() != SIGNING_KEY_LEN {
            return Err(Error::InvalidLength);
        }
        with_stack_wiped::<KEY_STACK_KIB, _>(|| {
            if !ml_dsa::signing_key_is_valid(PARAMS, bytes) {
                return Err(Error::InvalidSigningKey);
            }
            let mut key = SigningKey([0u8; SIGNING_KEY_LEN]);
            key.0.copy_from_slice(bytes);
            Ok(key)
        })
    }

    /// The key's bytes. Keep them secret.
    pub fn as_bytes(&self) -> &[u8; SIGNING_KEY_LEN] {
        &self.0
    }

    /// Returns the verifying key that matches this signing key.
    #[inline(always)]
    pub fn verifying_key(&self) -> VerifyingKey {
        with_stack_wiped::<KEY_STACK_KIB, _>(|| {
            let mut key = VerifyingKey([0u8; VERIFYING_KEY_LEN]);
            ml_dsa::verifying_key_from_signing_key(PARAMS, &self.0, &mut key.0);
            key
        })
    }

    /// Signs `message` with 32 fresh random bytes from `rng` (hedged signing).
    ///
    /// `context` (at most 255 bytes) separates uses of one key; it is often
    /// empty. The signature does not carry it: the verifier supplies the same
    /// context.
    ///
    /// # Errors
    ///
    /// - [`Error::ContextTooLong`] if `context` is longer than 255 bytes.
    /// - [`Error::RandomGeneration`] if `rng` fails.
    /// - [`Error::SigningAttemptsExhausted`] if FIPS 204's checks reject 1,000
    ///   attempts in a row.
    #[inline(always)]
    pub fn sign(
        &self,
        rng: &mut impl CryptoRng,
        message: &[u8],
        context: &[u8],
    ) -> Result<Signature, Error> {
        with_stack_wiped::<SIGN_STACK_KIB, _>(|| {
            let mut signature = Signature([0u8; SIGNATURE_LEN]);
            ml_dsa::sign(PARAMS, rng, &self.0, message, context, &mut signature.0)?;
            Ok(signature)
        })
    }

    /// Signs `message` without randomness: the same input always gives the same signature.
    ///
    /// Hedged signing ([`SigningKey::sign`]) is the FIPS 204 default. This
    /// optional deterministic mode uses 32 zero bytes in place of fresh
    /// randomness. Without that randomness, side-channel attacks, fault
    /// attacks in particular, are harder to defend against, so FIPS 204 says
    /// not to use this mode on platforms where those attacks are a concern
    /// and cannot be otherwise mitigated (§3.4). Its timing can also reveal
    /// information about the message, though not the key: to keep the
    /// message private, use hedged signing (§3.6.1).
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`] and [`Error::SigningAttemptsExhausted`], as for
    /// [`SigningKey::sign`].
    #[inline(always)]
    pub fn sign_deterministic(&self, message: &[u8], context: &[u8]) -> Result<Signature, Error> {
        with_stack_wiped::<SIGN_STACK_KIB, _>(|| {
            let mut signature = Signature([0u8; SIGNATURE_LEN]);
            ml_dsa::sign_deterministic(PARAMS, &self.0, message, context, &mut signature.0)?;
            Ok(signature)
        })
    }
}

// Too long to print
impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("VerifyingKey(..)")
    }
}

// Wipe when dropped
impl Drop for SigningKey {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

// Never print the key
impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("SigningKey(..)")
    }
}

/// Signature: shows that the message was signed with the matching signing key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Signature([u8; SIGNATURE_LEN]);

impl Signature {
    /// Reads a signature from bytes. Only the length is checked.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `bytes` is not [`SIGNATURE_LEN`] bytes long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Signature, Error> {
        if bytes.len() != SIGNATURE_LEN {
            return Err(Error::InvalidLength);
        }
        let mut signature = Signature([0u8; SIGNATURE_LEN]);
        signature.0.copy_from_slice(bytes);
        Ok(signature)
    }

    /// The signature's bytes.
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }
}

// Too long to print
impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("Signature(..)")
    }
}

// These implementations use the key types of this parameter set.
include!("checked.rs");
include!("seed.rs");
