//! SLH-DSA key generation, signing, verification and the key check (FIPS 205
//! §§3.1, 9 and 10).

use crate::common::error::Error;
use crate::common::rng::CryptoRng;
use crate::dsa::address::{Adrs, FORS_TREE};
use crate::dsa::convert::to_int;
use crate::dsa::hashes::{Hashes, h_msg, prf_msg};
use crate::dsa::params::{Family, MAX_M, MAX_N, Params};
use crate::dsa::{fors, hypertree, xmss};
use crate::secret::constant_time;
use crate::secret::wipe::wipe_bytes;

/// Stack wiped after each public operation, in KiB. Measured with rustc 1.98
/// on arm64: the operations themselves use at most 7 KiB (14 KiB unoptimized,
/// SLH-DSA-SHA2-192s signing deepest), and unwinding after a panic in the
/// caller's `CryptoRng` up to 25 KiB (27 KiB). The size is the same in every
/// build, because Cargo lets a build turn optimization and debug assertions
/// on and off separately, so neither tells how much stack the build uses.
pub const STACK_KIB: usize = 48;

/// Algorithm 18, lines 1–3: PK.root, the root of the top XMSS tree.
fn top_root(p: Params, sk_seed: &[u8], pk_seed: &[u8], root: &mut [u8]) {
    let hashes = Hashes::new(p, pk_seed);
    let mut adrs = Adrs::new();
    adrs.set_layer_address((p.d - 1) as u32);
    xmss::node(&hashes, sk_seed, 0, p.hp() as u32, &mut adrs, root);
}

/// Algorithm 18, slh_keygen_internal: writes PK = PK.seed ‖ PK.root and
/// SK = SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root from the three n-byte seeds.
pub fn generate_from_seeds(
    p: Params,
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
    pk: &mut [u8],
    sk: &mut [u8],
) {
    let n = p.n;
    let mut root = [0u8; MAX_N];
    top_root(p, sk_seed, pk_seed, &mut root[..n]);
    sk[..n].copy_from_slice(sk_seed);
    sk[n..2 * n].copy_from_slice(sk_prf);
    sk[2 * n..3 * n].copy_from_slice(pk_seed);
    sk[3 * n..4 * n].copy_from_slice(&root[..n]);
    pk[..n].copy_from_slice(pk_seed);
    pk[n..2 * n].copy_from_slice(&root[..n]);
}

/// Algorithm 21, slh_keygen: draws SK.seed, SK.prf and PK.seed from `rng`, in
/// that order, and makes the key pair.
pub fn generate(
    p: Params,
    rng: &mut impl CryptoRng,
    pk: &mut [u8],
    sk: &mut [u8],
) -> Result<(), Error> {
    let n = p.n;
    let mut seeds = [0u8; 3 * MAX_N];
    let (sk_seed, rest) = seeds.split_at_mut(n);
    let (sk_prf, rest) = rest.split_at_mut(n);
    let pk_seed = &mut rest[..n];
    let have_randomness = rng.try_fill_bytes(sk_seed).is_ok()
        && rng.try_fill_bytes(sk_prf).is_ok()
        && rng.try_fill_bytes(pk_seed).is_ok();
    if have_randomness {
        generate_from_seeds(p, sk_seed, sk_prf, pk_seed, pk, sk);
    }
    wipe_bytes(&mut seeds);
    if have_randomness {
        Ok(())
    } else {
        Err(Error::RandomGeneration)
    }
}

/// The regeneration check of FIPS 205 §3.1: the key is 4n bytes, and PK.root,
/// recomputed from SK.seed and PK.seed, matches the stored one.
pub fn signing_key_is_valid(p: Params, sk: &[u8]) -> bool {
    let n = p.n;
    if sk.len() != p.signing_key_len() {
        return false;
    }
    let mut root = [0u8; MAX_N];
    top_root(p, &sk[..n], &sk[2 * n..3 * n], &mut root[..n]);
    constant_time::equal(&root[..n], &sk[3 * n..4 * n]) == 1
}

/// SHA2-128 PRF_msg hashes the 64-byte HMAC inner pad and 16-byte opt_rand before M′.
pub(crate) const PRF_MSG_SHA256_PREFIX_LEN: usize = 64 + 16;
/// SHA2-128 H_msg hashes three 16-byte values (R, PK.seed, PK.root) before M′.
pub(crate) const H_MSG_SHA256_PREFIX_LEN: usize = 3 * 16;

/// Checks the lengths for pure SLH-DSA and returns the first two bytes of M′.
pub(crate) fn pure_prefix(
    p: Params,
    message_len: usize,
    context_len: usize,
    hash_prefix_len: usize,
) -> Result<[u8; 2], Error> {
    if context_len > 255 {
        return Err(Error::ContextTooLong);
    }
    if p.family == Family::Sha2 && p.n == 16 {
        // FIPS 180-4 bounds the complete SHA-256 input to fewer than 2^61 bytes.
        let overhead = hash_prefix_len + 2 + context_len;
        if message_len as u128 >= (1u128 << 61) - overhead as u128 {
            return Err(Error::InvalidLength);
        }
    }
    Ok([0, context_len as u8])
}

/// Algorithm 22, slh_sign, hedged: opt_rand is n fresh random bytes from `rng`.
pub fn sign(
    p: Params,
    rng: &mut impl CryptoRng,
    sk: &[u8],
    message: &[u8],
    context: &[u8],
    sig: &mut [u8],
) -> Result<(), Error> {
    let prefix = pure_prefix(p, message.len(), context.len(), PRF_MSG_SHA256_PREFIX_LEN)?;
    let n = p.n;
    let mut addrnd = [0u8; MAX_N];
    let result = if rng.try_fill_bytes(&mut addrnd[..n]).is_ok() {
        sign_internal(p, sk, &[&prefix, context, message], &addrnd[..n], sig);
        Ok(())
    } else {
        Err(Error::RandomGeneration)
    };
    wipe_bytes(&mut addrnd);
    result
}

/// Algorithm 22, slh_sign, deterministic: opt_rand is PK.seed (§9.2).
pub fn sign_deterministic(
    p: Params,
    sk: &[u8],
    message: &[u8],
    context: &[u8],
    sig: &mut [u8],
) -> Result<(), Error> {
    let prefix = pure_prefix(p, message.len(), context.len(), PRF_MSG_SHA256_PREFIX_LEN)?;
    let n = p.n;
    sign_internal(p, sk, &[&prefix, context, message], &sk[2 * n..3 * n], sig);
    Ok(())
}

/// Algorithm 19, lines 6–10 (and Algorithm 20, lines 9–13): splits the digest
/// into md, the index of the XMSS tree, and the index of the leaf in it.
fn split_digest(p: Params, digest: &[u8]) -> (&[u8], u64, u32) {
    let (md, rest) = digest.split_at(p.md_len());
    let (tree_bytes, rest) = rest.split_at(p.tree_index_len());
    let leaf_bytes = &rest[..p.leaf_index_len()];
    // mod 2^(h − h/d), which can be all 64 bits
    let idx_tree = to_int(tree_bytes) & (u64::MAX >> (64 - (p.h - p.hp())));
    // mod 2^(h/d)
    let idx_leaf = (to_int(leaf_bytes) & ((1 << p.hp()) - 1)) as u32;
    (md, idx_tree, idx_leaf)
}

/// Algorithm 19, slh_sign_internal: signs M′, given in parts, with `opt_rand`
/// (n bytes). `sig` is the signature's length.
pub fn sign_internal(p: Params, sk: &[u8], message: &[&[u8]], opt_rand: &[u8], sig: &mut [u8]) {
    let n = p.n;
    let (sk_seed, sk_prf) = (&sk[..n], &sk[n..2 * n]);
    let (pk_seed, pk_root) = (&sk[2 * n..3 * n], &sk[3 * n..4 * n]);
    let hashes = Hashes::new(p, pk_seed);
    let (r, rest) = sig.split_at_mut(n);
    let (fors_sig, ht_sig) = rest.split_at_mut(p.fors_signature_len());

    // The randomizer R, and the digest it gives
    prf_msg(p, sk_prf, opt_rand, message, r);
    let mut digest = [0u8; MAX_M];
    h_msg(p, r, pk_seed, pk_root, message, &mut digest[..p.m()]);
    let (md, idx_tree, idx_leaf) = split_digest(p, &digest[..p.m()]);

    // FORS signs md; the hypertree signs the FORS public key
    let mut adrs = Adrs::new();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);
    fors::sign(&hashes, md, sk_seed, &mut adrs, fors_sig);
    let mut pk_fors = [0u8; MAX_N];
    fors::pk_from_sig(&hashes, fors_sig, md, &mut adrs, &mut pk_fors[..n]);
    hypertree::sign(&hashes, &pk_fors[..n], sk_seed, idx_tree, idx_leaf, ht_sig);
}

/// Algorithm 24, slh_verify. A context over 255 bytes fails like a bad
/// signature, as the algorithm returns false for it.
pub fn verify(
    p: Params,
    pk: &[u8],
    message: &[u8],
    context: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    let prefix = pure_prefix(p, message.len(), context.len(), H_MSG_SHA256_PREFIX_LEN)
        .map_err(|_| Error::InvalidSignature)?;
    if verify_internal(p, pk, &[&prefix, context, message], sig) {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}

/// Algorithm 20, slh_verify_internal: whether `sig` signs M′, given in parts,
/// under `pk`. Wrong lengths give false (line 1, and §3.1 for the key).
///
/// The inputs are treated as public, so this can branch on them. Its work
/// buffers are left for the stack wiping around it: FIPS 205 §3.1 notes that
/// the message or the signature can be confidential in some uses.
pub fn verify_internal(p: Params, pk: &[u8], message: &[&[u8]], sig: &[u8]) -> bool {
    if pk.len() != p.verifying_key_len() || sig.len() != p.signature_len() {
        return false;
    }
    let n = p.n;
    let (pk_seed, pk_root) = pk.split_at(n);
    let hashes = Hashes::new(p, pk_seed);
    let (r, rest) = sig.split_at(n);
    let (fors_sig, ht_sig) = rest.split_at(p.fors_signature_len());

    let mut digest = [0u8; MAX_M];
    h_msg(p, r, pk_seed, pk_root, message, &mut digest[..p.m()]);
    let (md, idx_tree, idx_leaf) = split_digest(p, &digest[..p.m()]);

    let mut adrs = Adrs::new();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);
    let mut pk_fors = [0u8; MAX_N];
    fors::pk_from_sig(&hashes, fors_sig, md, &mut adrs, &mut pk_fors[..n]);
    hypertree::verify(&hashes, &pk_fors[..n], ht_sig, idx_tree, idx_leaf, pk_root)
}
