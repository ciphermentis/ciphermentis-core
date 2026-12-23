// Compact private keys for the enclosing parameter set.

/// Length in bytes of the private key generation seed `d || z`.
pub const SEED_LEN: usize = 64;

/// Secret seed for one key pair of this parameter set. Wiped on drop.
///
/// Authenticate the whole record, including the algorithm, parameter set
/// and key version. Never reuse seed bytes for another purpose or set.
pub struct Seed([[u8; 32]; 2]);

impl Seed {
    /// Generates a new private seed for storage and later expansion.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RandomGeneration`] if the generator fails.
    #[inline(always)]
    pub fn generate(rng: &mut impl CryptoRng) -> Result<Self, Error> {
        with_stack_wiped::<STACK_KIB, _>(|| {
            let mut seed = Self([[0; 32]; 2]);
            for half in &mut seed.0 {
                rng.try_fill_bytes(half)
                    .map_err(|_| Error::RandomGeneration)?;
            }
            Ok(seed)
        })
    }

    /// Imports a previously authenticated secret seed in `d || z` order.
    /// Only length is checked. The public key cannot authenticate `z`.
    /// The caller remains responsible for clearing the original bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] for lengths other than [`SEED_LEN`].
    #[inline(always)]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: &[u8; SEED_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        Ok(with_stack_wiped::<STACK_KIB, _>(|| {
            let mut seed = Self([[0; 32]; 2]);
            seed.0.as_flattened_mut().copy_from_slice(bytes);
            seed
        }))
    }

    /// Borrows the private seed for protected storage. Keep it secret.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_flattened()
    }

    /// Recomputes the key pair. On recovery compare the encapsulation key to
    /// the one registered independently for the account.
    #[inline(always)]
    pub fn expand(&self) -> (EncapsulationKey, DecapsulationKey) {
        with_stack_wiped::<STACK_KIB, _>(|| {
            let mut public = EncapsulationKey([0; ENCAPSULATION_KEY_LEN]);
            let mut secret = DecapsulationKey([0; DECAPSULATION_KEY_LEN]);
            let [d, z] = &self.0;
            ml_kem::generate_from_seed(PARAMS, d, z, &mut public.0, &mut secret.0);
            (public, secret)
        })
    }

    /// Recovers the private key only if the public key matches a trusted registration.
    /// Authenticate the entire seed record before import. For ML-KEM a public key cannot check `z`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidDecapsulationKey`] if the public keys differ.
    #[inline(always)]
    pub fn expand_checked(&self, expected: &EncapsulationKey) -> Result<DecapsulationKey, Error> {
        let (public, secret) = self.expand();
        if &public != expected {
            return Err(Error::InvalidDecapsulationKey);
        }
        Ok(secret)
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        wipe_bytes(self.0.as_flattened_mut());
    }
}

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seed(..)")
    }
}
