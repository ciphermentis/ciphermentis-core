//! ML-DSA key generation, signing, verification and key checks (FIPS 204 §§5–6).

use crate::common::error::Error;
use crate::common::rng::CryptoRng;
use crate::dsa::encode::{self, SigningKeyParts};
use crate::dsa::params::{
    MAX_K, MAX_L, MAX_SIGNING_KEY_LEN, MAX_VERIFYING_KEY_LEN, MAX_W1_LEN, Params,
};
use crate::math::field;
use crate::math::ntt::{multiply, ntt, ntt_inverse};
use crate::math::poly::{self, Poly, ZERO};
use crate::math::rounding::{self, D};
use crate::math::sample;
use crate::secret::constant_time;
use crate::secret::wipe::{wipe_bytes, wipe_poly, wipe_polys};
use crate::sha3::sponge::Sponge;

// Stack wiped after each public operation, in KiB. Unoptimized builds use the
// most: with rustc 1.98 on arm64 and x86-64, up to 283 KiB for signing,
// 231 KiB for key generation and 171 KiB for verification. The sizes leave
// over 50 KiB to spare. They are the same in every build, because Cargo
// lets a build turn optimization and debug assertions on and off separately,
// so neither tells how much stack the build uses.

/// Key generation, signing-key import and finding the verifying key.
pub const KEY_STACK_KIB: usize = 288;
/// Signing.
pub const SIGN_STACK_KIB: usize = 336;
/// Verification.
pub const VERIFY_STACK_KIB: usize = 240;

/// Most masks signing tries before giving up (FIPS 204 §6.2, footnote 10, and
/// Appendix C).
///
/// FIPS 204 recommends leaving this loop unbounded, but allows a limit of at
/// least 814 attempts (Appendix C, Table 3). With the repetition rates revised
/// in NIST's errata workbook (Table 1 left out the line-28 checks), the same
/// calculation gives 821. A correct run needs 1,000 attempts with probability
/// below 2⁻³⁰⁰, so reaching the limit suggests something went wrong, such as
/// a fault, but the error only says that every attempt was rejected: it
/// cannot tell why. Do not lower it: a limit reached in practice would make
/// failures observable, and which inputs fail depends on the key. The limit
/// also keeps ExpandMask's 16-bit counter from wrapping.
pub const MAX_SIGNING_ATTEMPTS: u32 = 1000;

/// H: SHAKE256 of the joined `inputs`, filling `out`.
fn h(inputs: &[&[u8]], out: &mut [u8]) {
    let mut sponge = Sponge::shake256();
    for i in 0..inputs.len() {
        sponge.absorb(inputs[i]);
    }
    sponge.squeeze(out);
}

/// out = Â · v, all in NTT form.
fn matrix_times(p: Params, a_hat: &[[Poly; MAX_L]; MAX_K], v: &[Poly], out: &mut [Poly]) {
    for i in 0..p.k {
        out[i] = ZERO;
        for j in 0..p.l {
            out[i] = poly::add(&out[i], &multiply(&a_hat[i][j], &v[j]));
        }
    }
}

/// Algorithm 6 (from line 3): fills t0 and tr, and writes both keys, from ρ, K, s1 and s2.
fn keys_from_parts(p: Params, parts: &mut SigningKeyParts, pk: &mut [u8], sk: &mut [u8]) {
    // t = A·s1 + s2
    let a_hat = sample::expand_a(p, &parts.rho);
    let mut s1_hat = [ZERO; MAX_L];
    for j in 0..p.l {
        s1_hat[j] = parts.s1[j];
        ntt(&mut s1_hat[j]);
    }
    let mut t = [ZERO; MAX_K];
    matrix_times(p, &a_hat, &s1_hat, &mut t);

    // Split t into t1 (public) and t0
    let mut t1 = [ZERO; MAX_K];
    for i in 0..p.k {
        ntt_inverse(&mut t[i]);
        t[i] = poly::add(&t[i], &parts.s2[i]);
        for j in 0..256 {
            let (high, low) = rounding::power2round(t[i][j]);
            t1[i][j] = high;
            parts.t0[i][j] = low;
        }
    }

    // pk = ρ ‖ t1; tr = H(pk, 64); sk = ρ ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0
    encode::pk_encode(p, &parts.rho, &t1, pk);
    h(&[pk], &mut parts.tr);
    encode::sk_encode(p, parts, sk);

    wipe_polys(&mut s1_hat);
    wipe_polys(&mut t);
}

/// Algorithm 6: makes a key pair from the 32-byte seed ξ.
pub fn generate_from_seed(p: Params, seed: &[u8; 32], pk: &mut [u8], sk: &mut [u8]) {
    // (ρ, ρ′, K) = H(ξ ‖ k ‖ l, 128)
    let mut expanded = [0u8; 128];
    h(&[seed, &[p.k as u8, p.l as u8]], &mut expanded);

    let mut parts = SigningKeyParts::empty();
    parts.rho.copy_from_slice(&expanded[..32]);
    parts.key.copy_from_slice(&expanded[96..]);
    sample::expand_s(p, &expanded[32..96], &mut parts.s1, &mut parts.s2);
    wipe_bytes(&mut expanded);

    keys_from_parts(p, &mut parts, pk, sk);
}

/// Algorithm 1: makes a key pair using `rng`.
pub fn generate(
    p: Params,
    rng: &mut impl CryptoRng,
    pk: &mut [u8],
    sk: &mut [u8],
) -> Result<(), Error> {
    // Random seed ξ
    let mut seed = [0u8; 32];
    let have_randomness = rng.try_fill_bytes(&mut seed).is_ok();
    if have_randomness {
        generate_from_seed(p, &seed, pk, sk);
    }
    wipe_bytes(&mut seed);
    if have_randomness {
        Ok(())
    } else {
        Err(Error::RandomGeneration)
    }
}

/// Rebuilds both keys from the ρ, K, s1 and s2 inside `sk`.
///
/// Returns false if s1 or s2 is out of range.
fn rebuild_keys(p: Params, sk: &[u8], pk: &mut [u8], sk_again: &mut [u8]) -> bool {
    let mut parts = SigningKeyParts::empty();
    if !encode::sk_decode(p, sk, &mut parts) {
        return false;
    }
    keys_from_parts(p, &mut parts, pk, sk_again);
    true
}

/// Checks a signing key: length, s1 and s2 in range, and t0 and tr match the rest.
pub fn signing_key_is_valid(p: Params, sk: &[u8]) -> bool {
    let sk_len = p.signing_key_len();
    if sk.len() != sk_len {
        return false;
    }
    let mut pk = [0u8; MAX_VERIFYING_KEY_LEN];
    let mut sk_again = [0u8; MAX_SIGNING_KEY_LEN];
    let valid = rebuild_keys(
        p,
        sk,
        &mut pk[..p.verifying_key_len()],
        &mut sk_again[..sk_len],
    ) && constant_time::equal(sk, &sk_again[..sk_len]) == 1;
    wipe_bytes(&mut sk_again);
    valid
}

/// Writes the verifying key that belongs to a valid signing key.
pub fn verifying_key_from_signing_key(p: Params, sk: &[u8], pk: &mut [u8]) {
    let mut sk_again = [0u8; MAX_SIGNING_KEY_LEN];
    rebuild_keys(p, sk, pk, &mut sk_again[..p.signing_key_len()]);
    wipe_bytes(&mut sk_again);
}

/// tr = H(pk, 64).
pub fn hash_public_key(pk: &[u8]) -> [u8; 64] {
    let mut tr = [0u8; 64];
    h(&[pk], &mut tr);
    tr
}

/// μ = H(tr ‖ M′, 64), with M′ = 0 ‖ |ctx| ‖ ctx ‖ M (Algorithms 2 and 3). `context` is at most 255 bytes.
pub fn message_representative(tr: &[u8], context: &[u8], message: &[u8]) -> [u8; 64] {
    let mut mu = [0u8; 64];
    h(&[tr, &[0, context.len() as u8], context, message], &mut mu);
    mu
}

/// c̃ = H(μ ‖ w1Encode(w1), λ/4).
fn commitment_hash(mu: &[u8], w1_bytes: &[u8], c_tilde: &mut [u8]) {
    h(&[mu, w1_bytes], c_tilde);
}

/// Algorithm 2: signs `message` with randomness from `rng` (hedged signing).
pub fn sign(
    p: Params,
    rng: &mut impl CryptoRng,
    sk: &[u8],
    message: &[u8],
    context: &[u8],
    sig: &mut [u8],
) -> Result<(), Error> {
    if context.len() > 255 {
        return Err(Error::ContextTooLong);
    }
    // Random rnd
    let mut rnd = [0u8; 32];
    let result = if rng.try_fill_bytes(&mut rnd).is_ok() {
        sign_with_rnd(p, sk, message, context, &rnd, sig)
    } else {
        Err(Error::RandomGeneration)
    };
    wipe_bytes(&mut rnd);
    result
}

/// Algorithm 2 with rnd = 32 zero bytes (deterministic signing).
pub fn sign_deterministic(
    p: Params,
    sk: &[u8],
    message: &[u8],
    context: &[u8],
    sig: &mut [u8],
) -> Result<(), Error> {
    if context.len() > 255 {
        return Err(Error::ContextTooLong);
    }
    sign_with_rnd(p, sk, message, context, &[0u8; 32], sig)
}

/// Algorithm 2, lines 10–11: signs `message` with the given rnd, the only
/// input on which the two signing modes differ. `context` is at most 255 bytes.
fn sign_with_rnd(
    p: Params,
    sk: &[u8],
    message: &[u8],
    context: &[u8],
    rnd: &[u8; 32],
    sig: &mut [u8],
) -> Result<(), Error> {
    let mut mu = message_representative(&sk[64..128], context, message);
    let signed = sign_with_mu(p, sk, &mu, rnd, sig, MAX_SIGNING_ATTEMPTS);
    wipe_bytes(&mut mu);
    if signed {
        Ok(())
    } else {
        Err(Error::SigningAttemptsExhausted)
    }
}

/// Algorithm 7 (from line 7): signs the message representative μ, trying at
/// most `max_attempts` masks.
///
/// Returns false if every attempt was rejected. `sig` is then left as it was,
/// and the rejected attempts' work buffers are wiped as after a success: FIPS
/// 204 asks for no other output and for those results to be destroyed.
pub fn sign_with_mu(
    p: Params,
    sk: &[u8],
    mu: &[u8; 64],
    rnd: &[u8; 32],
    sig: &mut [u8],
    max_attempts: u32,
) -> bool {
    let k = p.k;
    let l = p.l;
    let c_tilde_len = p.c_tilde_len();
    let w1_len = k * p.w1_poly_len();

    // Unpack the key (checked when it was imported)
    let mut parts = SigningKeyParts::empty();
    encode::sk_decode(p, sk, &mut parts);
    let a_hat = sample::expand_a(p, &parts.rho);

    // NTT forms of s1, s2 and t0
    let mut s1_hat = [ZERO; MAX_L];
    let mut s2_hat = [ZERO; MAX_K];
    let mut t0_hat = [ZERO; MAX_K];
    for j in 0..l {
        s1_hat[j] = parts.s1[j];
        ntt(&mut s1_hat[j]);
    }
    for i in 0..k {
        s2_hat[i] = parts.s2[i];
        ntt(&mut s2_hat[i]);
        t0_hat[i] = parts.t0[i];
        ntt(&mut t0_hat[i]);
    }

    // ρ″ = H(K ‖ rnd ‖ μ, 64): the private seed for the masks
    let mut rho_prime_prime = [0u8; 64];
    h(&[&parts.key, rnd, mu], &mut rho_prime_prime);

    // Work space, reused by every attempt
    let mut y = [ZERO; MAX_L];
    let mut y_hat = [ZERO; MAX_L];
    let mut w = [ZERO; MAX_K];
    let mut w1 = [ZERO; MAX_K];
    let mut w1_bytes = [0u8; MAX_W1_LEN];
    let mut c_tilde = [0u8; 64];
    let mut c_hat = ZERO;
    let mut z = [ZERO; MAX_L];
    let mut w_minus_cs2 = [ZERO; MAX_K];
    let mut r0 = [ZERO; MAX_K];
    let mut ct0 = [ZERO; MAX_K];
    let mut hint = [ZERO; MAX_K];
    let mut product = ZERO;

    // Try masks until one gives a safe signature, or the limit is reached
    let mut signed = false;
    let mut kappa: u32 = 0;
    for _ in 0..max_attempts {
        // y = ExpandMask(ρ″, κ); w = A·y; w1 = HighBits(w)
        sample::expand_mask(p, &rho_prime_prime, kappa, &mut y);
        kappa += l as u32;
        for j in 0..l {
            y_hat[j] = y[j];
            ntt(&mut y_hat[j]);
        }
        matrix_times(p, &a_hat, &y_hat, &mut w);
        for i in 0..k {
            ntt_inverse(&mut w[i]);
            for j in 0..256 {
                w1[i][j] = rounding::high_bits(w[i][j], p.gamma2);
            }
        }

        // Challenge: c̃ = H(μ ‖ w1Encode(w1)); c = SampleInBall(c̃)
        encode::w1_encode(p, &w1, &mut w1_bytes[..w1_len]);
        commitment_hash(mu, &w1_bytes[..w1_len], &mut c_tilde[..c_tilde_len]);
        c_hat = sample::sample_in_ball(&c_tilde[..c_tilde_len], p.tau);
        ntt(&mut c_hat);

        // z = y + c·s1
        for j in 0..l {
            product = multiply(&c_hat, &s1_hat[j]);
            ntt_inverse(&mut product);
            z[j] = poly::add(&y[j], &product);
        }

        // r0 = LowBits(w − c·s2)
        for i in 0..k {
            product = multiply(&c_hat, &s2_hat[i]);
            ntt_inverse(&mut product);
            w_minus_cs2[i] = poly::sub(&w[i], &product);
            for j in 0..256 {
                r0[i][j] = rounding::low_bits(w_minus_cs2[i][j], p.gamma2);
            }
        }

        // Reject if z or r0 is too big
        let too_big = poly::norm_at_least(&z[..l], p.gamma1 - p.beta())
            | poly::norm_at_least(&r0[..k], p.gamma2 - p.beta());
        if too_big == 1 {
            continue;
        }

        // h = MakeHint(−c·t0, w − c·s2 + c·t0)
        let mut ones = 0;
        for i in 0..k {
            ct0[i] = multiply(&c_hat, &t0_hat[i]);
            ntt_inverse(&mut ct0[i]);
            for j in 0..256 {
                let r = field::add(w_minus_cs2[i][j], ct0[i][j]);
                hint[i][j] = rounding::make_hint(field::sub(0, ct0[i][j]), r, p.gamma2);
                ones += hint[i][j] as usize;
            }
        }

        // Reject if c·t0 is too big or the hint has too many 1s
        if poly::norm_at_least(&ct0[..k], p.gamma2) == 1 || ones > p.omega {
            continue;
        }

        // σ = c̃ ‖ z ‖ h
        encode::sig_encode(p, &c_tilde[..c_tilde_len], &z, &hint, sig);
        signed = true;
        break;
    }

    // Wipe secrets, including those of rejected attempts
    wipe_polys(&mut s1_hat);
    wipe_polys(&mut s2_hat);
    wipe_polys(&mut t0_hat);
    wipe_bytes(&mut rho_prime_prime);
    wipe_polys(&mut y);
    wipe_polys(&mut y_hat);
    wipe_polys(&mut w);
    wipe_polys(&mut w1);
    wipe_bytes(&mut w1_bytes);
    wipe_bytes(&mut c_tilde);
    wipe_poly(&mut c_hat);
    wipe_polys(&mut z);
    wipe_polys(&mut w_minus_cs2);
    wipe_polys(&mut r0);
    wipe_polys(&mut ct0);
    wipe_polys(&mut hint);
    wipe_poly(&mut product);
    signed
}

/// Algorithm 3: checks a signature on `message`.
///
/// A context over 255 bytes fails like a bad signature, as the FIPS 204
/// errata asks (Algorithm 3 returns false rather than an error).
pub fn verify(
    p: Params,
    pk: &[u8],
    message: &[u8],
    context: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    if context.len() > 255 {
        return Err(Error::InvalidSignature);
    }
    let mut mu = message_representative(&hash_public_key(pk), context, message);
    let valid = verify_with_mu(p, pk, &mu, sig);
    wipe_bytes(&mut mu);
    if valid {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}

/// Algorithm 8 (from line 7): checks a signature on the message representative μ.
///
/// The inputs are treated as public, so this can branch on them. The work
/// buffers are still wiped: FIPS 204 §3.6.3 notes that the message or the
/// signature can be confidential in some uses.
pub fn verify_with_mu(p: Params, pk: &[u8], mu: &[u8; 64], sig: &[u8]) -> bool {
    let c_tilde_len = p.c_tilde_len();
    let w1_len = p.k * p.w1_poly_len();
    if pk.len() != p.verifying_key_len() || sig.len() != p.signature_len() {
        return false;
    }

    // Unpack the signature; ‖z‖∞ must be below γ1 − β
    let mut z = [ZERO; MAX_L];
    let mut hint = [ZERO; MAX_K];
    let mut valid = encode::sig_decode(p, sig, &mut z, &mut hint)
        && poly::norm_at_least(&z[..p.l], p.gamma1 - p.beta()) == 0;

    // c̃ must equal H(μ ‖ w1Encode(w1′)), compared in constant time
    if valid {
        let c_tilde = &sig[..c_tilde_len];
        let mut w1_bytes = [0u8; MAX_W1_LEN];
        let mut c_tilde_again = [0u8; 64];
        verifier_commitment(p, pk, c_tilde, &mut z, &hint, &mut w1_bytes[..w1_len]);
        commitment_hash(mu, &w1_bytes[..w1_len], &mut c_tilde_again[..c_tilde_len]);
        valid = constant_time::equal(c_tilde, &c_tilde_again[..c_tilde_len]) == 1;
        wipe_bytes(&mut w1_bytes);
        wipe_bytes(&mut c_tilde_again);
    }

    wipe_polys(&mut z);
    wipe_polys(&mut hint);
    valid
}

/// Algorithm 8, lines 8–10: w1′ = UseHint(h, A·z − c·t1·2ᵈ), written out with
/// w1Encode for line 12.
///
/// Reads t1 and expands Â from `pk` itself, and turns `z` into NTT form.
fn verifier_commitment(
    p: Params,
    pk: &[u8],
    c_tilde: &[u8],
    z: &mut [Poly],
    hint: &[Poly],
    w1_bytes: &mut [u8],
) {
    let mut t1 = [ZERO; MAX_K];
    encode::pk_decode(p, pk, &mut t1);

    // w′ = A·z − c·t1·2ᵈ
    let a_hat = sample::expand_a(p, &pk[..32]);
    let mut c_hat = sample::sample_in_ball(c_tilde, p.tau);
    ntt(&mut c_hat);
    for j in 0..p.l {
        ntt(&mut z[j]);
    }
    let mut w = [ZERO; MAX_K];
    matrix_times(p, &a_hat, z, &mut w);
    let mut w1 = [ZERO; MAX_K];
    let mut t1_scaled = ZERO;
    for i in 0..p.k {
        for j in 0..256 {
            t1_scaled[j] = t1[i][j] << D;
        }
        ntt(&mut t1_scaled);
        w[i] = poly::sub(&w[i], &multiply(&c_hat, &t1_scaled));
        ntt_inverse(&mut w[i]);
        // w1′ = UseHint(h, w′)
        for j in 0..256 {
            w1[i][j] = rounding::use_hint(hint[i][j], w[i][j], p.gamma2);
        }
    }
    encode::w1_encode(p, &w1, w1_bytes);

    wipe_poly(&mut c_hat);
    wipe_polys(&mut w);
    wipe_polys(&mut w1);
}
