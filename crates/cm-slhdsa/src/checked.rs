// Optional verification before returning a signature.

impl SigningKey {
    /// Signs with fresh randomness and verifies against a trusted public key.
    ///
    /// Use a public key obtained independently of the signing operation.
    /// Verification treats the message and signature as public. This check
    /// adds one verification and cannot guarantee resistance to faults.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::sign`] and [`VerifyingKey::verify`].
    pub fn sign_checked(
        &self,
        rng: &mut impl CryptoRng,
        message: &[u8],
        context: &[u8],
        expected: &VerifyingKey,
    ) -> Result<Signature, Error> {
        check(
            self.sign(rng, message, context)?,
            message,
            context,
            expected,
        )
    }

    /// Signs deterministically and checks the result against a trusted public key.
    ///
    /// The precautions for [`Self::sign_deterministic`] still apply.
    /// As in [`Self::sign_checked`], verification treats its inputs as public.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::sign_deterministic`] and [`VerifyingKey::verify`].
    pub fn sign_deterministic_checked(
        &self,
        message: &[u8],
        context: &[u8],
        expected: &VerifyingKey,
    ) -> Result<Signature, Error> {
        check(
            self.sign_deterministic(message, context)?,
            message,
            context,
            expected,
        )
    }
}

fn check(
    mut signature: Signature,
    message: &[u8],
    context: &[u8],
    expected: &VerifyingKey,
) -> Result<Signature, Error> {
    if let Err(error) = expected.verify(message, context, &signature) {
        wipe_bytes(&mut signature.0);
        return Err(error);
    }
    Ok(signature)
}
