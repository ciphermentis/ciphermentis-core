//! ML-KEM key generation, encapsulation, decapsulation and key checks (FIPS 203 §§6–7).

use crate::common::error::Error;
use crate::common::rng::CryptoRng;
use crate::common::shared_secret::SharedSecret;
use crate::kem::hash;
use crate::kem::k_pke;
use crate::kem::params::{MAX_CIPHERTEXT_LEN, Params};
use crate::math::encode::is_reduced_12;
use crate::secret::constant_time;
use crate::secret::wipe::{WipeOnDrop, wipe_bytes};

/// Stack wiped after each public operation, in KiB. Unoptimized builds use the
/// most: with rustc 1.98 on arm64 and x86-64, up to 63 KiB, for ML-KEM-1024
/// key generation. The size leaves room for one more copy of the 8 KiB matrix
/// A. It is the same in every build, because Cargo lets a build turn
/// optimization and debug assertions on and off separately, so neither tells
/// how much stack the build uses.
pub const STACK_KIB: usize = 80;

/// The encapsulation key stored inside `dk`.
pub fn embedded_encapsulation_key(p: Params, dk: &[u8]) -> &[u8] {
    &dk[384 * p.k..768 * p.k + 32]
}

/// Checks an encapsulation key: right length, every number below q.
pub fn encapsulation_key_is_valid(p: Params, ek: &[u8]) -> bool {
    ek.len() == p.encapsulation_key_len() && is_reduced_12(&ek[..384 * p.k])
}

/// Checks the hash stored inside a decapsulation key.
pub fn decapsulation_key_hash_is_valid(p: Params, dk: &[u8]) -> bool {
    let k = p.k;
    let hash = hash::h(&dk[384 * k..768 * k + 32]);
    constant_time::equal(&hash, &dk[768 * k + 32..768 * k + 64]) == 1
}

/// Checks a decapsulation key: length, hash, and the encapsulation key inside it.
pub fn decapsulation_key_is_valid(p: Params, dk: &[u8]) -> bool {
    dk.len() == p.decapsulation_key_len()
        && decapsulation_key_hash_is_valid(p, dk)
        && encapsulation_key_is_valid(p, embedded_encapsulation_key(p, dk))
}

/// Local recovery only. Check the expanded private encoding and the trusted
/// public key before testing the pair with a fresh encapsulation (FIPS 203 §7.1).
pub fn check_key_pair(
    p: Params,
    dk: &[u8],
    expected: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<(), Error> {
    if !decapsulation_key_is_valid(p, dk)
        || embedded_encapsulation_key(p, dk) != expected
        || !is_reduced_12(&dk[..384 * p.k])
    {
        return Err(Error::InvalidDecapsulationKey);
    }

    let mut buffer = [0; MAX_CIPHERTEXT_LEN];
    let ciphertext = &mut buffer[..p.ciphertext_len()];
    let mut sent = SharedSecret([0; 32]);
    let mut received = SharedSecret([0; 32]);
    encapsulate(p, rng, expected, ciphertext, &mut sent.0)?;
    decapsulate(p, dk, ciphertext, &mut received.0);
    if sent != received {
        return Err(Error::InvalidDecapsulationKey);
    }
    Ok(())
}

/// Algorithm 19: makes a key pair using `rng`.
pub fn generate(
    p: Params,
    rng: &mut impl CryptoRng,
    ek: &mut [u8],
    dk: &mut [u8],
) -> Result<(), Error> {
    // Random seeds d and z
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    let d = WipeOnDrop(&mut d);
    let z = WipeOnDrop(&mut z);
    rng.try_fill_bytes(d.0)
        .map_err(|_| Error::RandomGeneration)?;
    rng.try_fill_bytes(z.0)
        .map_err(|_| Error::RandomGeneration)?;
    generate_from_seed(p, d.0, z.0, ek, dk);
    Ok(())
}

/// Algorithm 16: makes a key pair from the seeds `d` and `z`.
pub fn generate_from_seed(p: Params, d: &[u8; 32], z: &[u8; 32], ek: &mut [u8], dk: &mut [u8]) {
    let k = p.k;
    // dk = dk_PKE ‖ ek ‖ H(ek) ‖ z
    k_pke::generate_keys(p, d, ek, &mut dk[..384 * k]);
    dk[384 * k..768 * k + 32].copy_from_slice(ek);
    dk[768 * k + 32..768 * k + 64].copy_from_slice(&hash::h(ek));
    dk[768 * k + 64..768 * k + 96].copy_from_slice(z);
}

/// Algorithm 20: makes a ciphertext `c` and shared secret using `rng`.
pub fn encapsulate(
    p: Params,
    rng: &mut impl CryptoRng,
    ek: &[u8],
    c: &mut [u8],
    shared_secret: &mut [u8; 32],
) -> Result<(), Error> {
    // Random message m
    let mut m = [0u8; 32];
    let m = WipeOnDrop(&mut m);
    rng.try_fill_bytes(m.0)
        .map_err(|_| Error::RandomGeneration)?;
    encapsulate_with(p, ek, m.0, c, shared_secret);
    Ok(())
}

/// Algorithm 17: makes a ciphertext `c` and shared secret from the message `m`.
pub fn encapsulate_with(
    p: Params,
    ek: &[u8],
    m: &[u8; 32],
    c: &mut [u8],
    shared_secret: &mut [u8; 32],
) {
    // Shared secret K and encryption randomness r
    let (mut key, mut r) = hash::g(m, &hash::h(ek));
    // Encrypt m
    k_pke::encrypt(p, ek, m, &r, c);
    shared_secret.copy_from_slice(&key);
    wipe_bytes(&mut key);
    wipe_bytes(&mut r);
}

/// Algorithm 18: gets the shared secret from `c`. A bad `c` gives an unrelated secret.
pub fn decapsulate(p: Params, dk: &[u8], c: &[u8], shared_secret: &mut [u8; 32]) {
    let k = p.k;

    // Split dk = dk_PKE ‖ ek ‖ H(ek) ‖ z
    let dk_pke = &dk[..384 * k];
    let ek = &dk[384 * k..768 * k + 32];
    let h = &dk[768 * k + 32..768 * k + 64];
    let z = &dk[768 * k + 64..768 * k + 96];

    // Decrypt, then make the real secret and the rejection secret
    let mut m = k_pke::decrypt(p, dk_pke, c);
    let (mut key, mut r) = hash::g(&m, h);
    let mut rejection_key = hash::j(z, c);

    // Encrypt again
    let mut c_again = [0u8; MAX_CIPHERTEXT_LEN];
    let ciphertext_len = p.ciphertext_len();
    k_pke::encrypt(p, ek, &m, &r, &mut c_again[..ciphertext_len]);

    // Keep the comparison result inside the selection helper.
    constant_time::replace_if_different(&mut key, &rejection_key, c, &c_again[..ciphertext_len]);
    shared_secret.copy_from_slice(&key);

    // Wipe secrets
    wipe_bytes(&mut m);
    wipe_bytes(&mut key);
    wipe_bytes(&mut r);
    wipe_bytes(&mut rejection_key);
    wipe_bytes(&mut c_again);
}
