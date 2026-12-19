//! SLH-DSA-SHA2-128f (security category 1): fast signing, larger signatures.

use core::fmt;

use crate::common::error::Error;
use crate::common::rng::CryptoRng;
use crate::dsa::params::{Params, SLH_DSA_SHA2_128F};
use crate::dsa::slh_dsa::{self, STACK_KIB};
use crate::secret::wipe::{wipe_bytes, with_stack_wiped};

// The parameter set this file uses
const PARAMS: Params = SLH_DSA_SHA2_128F;

/// Verifying key length in bytes.
pub const VERIFYING_KEY_LEN: usize = 32;

/// Signing key length in bytes.
pub const SIGNING_KEY_LEN: usize = 64;

/// Signature length in bytes.
pub const SIGNATURE_LEN: usize = 17088;

/// Makes a new key pair from three n-byte seeds drawn from `rng`: SK.seed,
/// SK.prf and PK.seed, in that order.
///
/// # Errors
///
/// [`Error::RandomGeneration`] if `rng` fails.
#[inline(always)]
pub fn generate(rng: &mut impl CryptoRng) -> Result<(VerifyingKey, SigningKey), Error> {
    with_stack_wiped::<STACK_KIB, _>(|| {
        let mut verifying_key = VerifyingKey([0u8; VERIFYING_KEY_LEN]);
        let mut signing_key = SigningKey([0u8; SIGNING_KEY_LEN]);
        slh_dsa::generate(PARAMS, rng, &mut verifying_key.0, &mut signing_key.0)?;
        Ok((verifying_key, signing_key))
    })
}

/// Verifying key (public), PK.seed ‖ PK.root: give it to whoever will check
/// your signatures.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct VerifyingKey([u8; VERIFYING_KEY_LEN]);

impl VerifyingKey {
    /// Reads a key from bytes. Only the length is checked, as FIPS 205 §3.1
    /// asks: every encoding is a valid key.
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
    /// This treats its inputs as public: how long it takes can depend on them.
    /// FIPS 205 §3.1 notes that the message or signature can be confidential,
    /// such as a signature used as a bearer token; this function only goes as
    /// far as wiping the memory it used.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] if the signature is not valid for this key,
    /// message and context, including when `context` is longer than 255 bytes
    /// (FIPS 205 Algorithm 24), or when the SHA-256 input would reach 2^61
    /// bytes (50 bytes of overhead plus the context and message).
    #[inline(always)]
    pub fn verify(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &Signature,
    ) -> Result<(), Error> {
        with_stack_wiped::<STACK_KIB, _>(|| {
            slh_dsa::verify(PARAMS, &self.0, message, context, &signature.0)
        })
    }
}

/// Signing key (private), SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root: keep it
/// secret. Wiped from memory when dropped.
#[derive(Clone)]
pub struct SigningKey([u8; SIGNING_KEY_LEN]);

impl SigningKey {
    /// Imports a key, checking its length and that PK.root matches the root
    /// rebuilt from SK.seed and PK.seed, using the regeneration check in FIPS 205 §3.1.
    /// The check costs as much as key generation.
    ///
    /// Authenticate the entire private record before import. The public key
    /// cannot detect changes to `SK.prf`. During recovery, also compare
    /// [`Self::verifying_key`] with the account's trusted verifying key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `bytes` is not [`SIGNING_KEY_LEN`] bytes
    /// long, and [`Error::InvalidSigningKey`] if PK.root does not match.
    #[inline(always)]
    pub fn from_bytes(bytes: &[u8]) -> Result<SigningKey, Error> {
        if bytes.len() != SIGNING_KEY_LEN {
            return Err(Error::InvalidLength);
        }
        with_stack_wiped::<STACK_KIB, _>(|| {
            if !slh_dsa::signing_key_is_valid(PARAMS, bytes) {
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

    /// Returns the verifying key that matches this signing key: the
    /// PK.seed ‖ PK.root it holds.
    pub fn verifying_key(&self) -> VerifyingKey {
        let mut key = VerifyingKey([0u8; VERIFYING_KEY_LEN]);
        key.0
            .copy_from_slice(&self.0[SIGNING_KEY_LEN - VERIFYING_KEY_LEN..]);
        key
    }

    /// Signs `message` with fresh random bytes from `rng` as opt_rand (hedged
    /// signing, the FIPS 205 default).
    ///
    /// `context` (at most 255 bytes) separates uses of one key; it is often
    /// empty. The signature does not carry it: the verifier supplies the same
    /// context.
    ///
    /// # Errors
    ///
    /// - [`Error::ContextTooLong`] if `context` is longer than 255 bytes.
    /// - [`Error::InvalidLength`] if the HMAC input would reach 2^61 bytes
    ///   (82 bytes of overhead plus the context and message).
    /// - [`Error::RandomGeneration`] if `rng` fails.
    #[inline(always)]
    pub fn sign(
        &self,
        rng: &mut impl CryptoRng,
        message: &[u8],
        context: &[u8],
    ) -> Result<Signature, Error> {
        // The signature is public and large, so it stays in this frame,
        // outside the wiped stack
        let mut signature = Signature([0u8; SIGNATURE_LEN]);
        with_stack_wiped::<STACK_KIB, _>(|| {
            slh_dsa::sign(PARAMS, rng, &self.0, message, context, &mut signature.0)
        })?;
        Ok(signature)
    }

    /// Signs `message` without randomness, with PK.seed as opt_rand: the same
    /// input always gives the same signature.
    ///
    /// Hedged signing ([`SigningKey::sign`]) is the FIPS 205 default, and the
    /// one to use on platforms where side-channel attacks are a concern; this
    /// deterministic variant is for platforms without a random-bit generator
    /// (§9.2). FIPS 205 also says each key pair should be used for only one of
    /// the two variants (§9.1).
    ///
    /// # Errors
    ///
    /// - [`Error::ContextTooLong`] if `context` is longer than 255 bytes.
    /// - [`Error::InvalidLength`] if the HMAC input would reach 2^61 bytes
    ///   (82 bytes of overhead plus the context and message).
    #[inline(always)]
    pub fn sign_deterministic(&self, message: &[u8], context: &[u8]) -> Result<Signature, Error> {
        let mut signature = Signature([0u8; SIGNATURE_LEN]);
        with_stack_wiped::<STACK_KIB, _>(|| {
            slh_dsa::sign_deterministic(PARAMS, &self.0, message, context, &mut signature.0)
        })?;
        Ok(signature)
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

/// Signature, R ‖ SIG_FORS ‖ SIG_HT: shows that the message was signed with
/// the matching signing key.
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
