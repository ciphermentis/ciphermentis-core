// Compact private keys for the enclosing parameter set.

/// Length in bytes of the private key generation seed ξ.
pub const SEED_LEN: usize = 32;

/// Secret seed for one key pair of this parameter set. Wiped on drop.
///
/// Authenticate the whole record, including the algorithm, parameter set
/// and key version. Never reuse seed bytes for another purpose or set.
pub struct Seed([u8; SEED_LEN]);

impl Seed {
    /// Generates a new private seed for storage and later expansion.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RandomGeneration`] if the generator fails.
    #[inline(always)]
    pub fn generate(rng: &mut impl CryptoRng) -> Result<Self, Error> {
        with_stack_wiped::<KEY_STACK_KIB, _>(|| {
            let mut seed = Self([0; SEED_LEN]);
            rng.try_fill_bytes(&mut seed.0)
                .map_err(|_| Error::RandomGeneration)?;
            Ok(seed)
        })
    }

    /// Imports a previously authenticated secret seed. Only length is checked.
    /// The caller remains responsible for clearing the original bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] for lengths other than [`SEED_LEN`].
    #[inline(always)]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: &[u8; SEED_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        Ok(with_stack_wiped::<KEY_STACK_KIB, _>(|| Self(*bytes)))
    }

    /// Borrows the private seed for protected storage. Keep it secret.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Recomputes the key pair. On recovery compare the verifying key to
    /// the one registered independently for the account.
    #[inline(always)]
    pub fn expand(&self) -> (VerifyingKey, SigningKey) {
        with_stack_wiped::<KEY_STACK_KIB, _>(|| {
            let mut public = VerifyingKey([0; VERIFYING_KEY_LEN]);
            let mut secret = SigningKey([0; SIGNING_KEY_LEN]);
            ml_dsa::generate_from_seed(PARAMS, &self.0, &mut public.0, &mut secret.0);
            (public, secret)
        })
    }

    /// Recovers the private key only if the public key matches a trusted registration.
    /// Authenticate the entire seed record before import.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSigningKey`] if the public keys differ.
    #[inline(always)]
    pub fn expand_checked(&self, expected: &VerifyingKey) -> Result<SigningKey, Error> {
        let (public, secret) = self.expand();
        if &public != expected {
            return Err(Error::InvalidSigningKey);
        }
        Ok(secret)
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seed(..)")
    }
}
