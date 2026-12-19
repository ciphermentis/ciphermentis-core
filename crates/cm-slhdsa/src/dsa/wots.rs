//! WOTS+, the one-time signatures at the leaves of every XMSS tree (FIPS 205 §5).

use crate::dsa::address::{Adrs, WOTS_PK, WOTS_PRF};
use crate::dsa::convert::base_2b;
use crate::dsa::hashes::Hashes;
use crate::dsa::params::{LEN2, LG_W, MAX_LEN, MAX_N, W};
use crate::secret::wipe::WipeOnDrop;

/// Bytes that hold the shifted checksum, ⌈len2·lg w / 8⌉.
const CHECKSUM_BYTES: usize = (LEN2 * LG_W as usize).div_ceil(8);

/// Algorithm 5, chain: applies F `steps` times to `x` (n bytes), starting at
/// position `start` of the chain that `adrs` addresses.
fn chain(hashes: &Hashes, x: &mut [u8], start: u32, steps: u32, adrs: &mut Adrs) {
    let n = hashes.p.n;
    let mut scratch = [0u8; MAX_N];
    let next = WipeOnDrop(&mut scratch[..n]);
    for j in start..start + steps {
        adrs.set_hash_address(j);
        hashes.f(adrs, x, next.0);
        x.copy_from_slice(next.0);
    }
}

/// Algorithm 7, lines 1–7 (and Algorithm 8, lines 1–7): the len base-w
/// digits of the n-byte message `m`, then of its checksum.
fn digits(hashes: &Hashes, m: &[u8], digits: &mut [u32; MAX_LEN]) {
    let len1 = hashes.p.len1();
    base_2b(m, LG_W, &mut digits[..len1]);
    let mut checksum = 0u32;
    for i in 0..len1 {
        checksum += W - 1 - digits[i];
    }
    // Left-align the len2·lg w checksum bits in whole bytes
    checksum <<= (8 - ((LEN2 * LG_W as usize) % 8)) % 8;
    let bytes = checksum.to_be_bytes();
    base_2b(
        &bytes[4 - CHECKSUM_BYTES..],
        LG_W,
        &mut digits[len1..len1 + LEN2],
    );
}

/// The address of the secret values of the key that `adrs` addresses.
fn secret_address(adrs: &Adrs) -> Adrs {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(WOTS_PRF);
    sk_adrs.set_key_pair_address(adrs.key_pair_address());
    sk_adrs
}

/// T_len over the chain ends in `ends`: the public key of the key that `adrs`
/// addresses (Algorithm 6, lines 10–13, and Algorithm 8, lines 12–15).
fn compress(hashes: &Hashes, adrs: &Adrs, ends: &[u8], pk: &mut [u8]) {
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.set_key_pair_address(adrs.key_pair_address());
    hashes.t(&pk_adrs, ends, pk);
}

/// Algorithm 6, wots_pkGen: the n-byte public key of the WOTS+ key that `adrs`
/// addresses (type WOTS_HASH, layer, tree and key pair set).
pub fn pk_gen(hashes: &Hashes, sk_seed: &[u8], adrs: &mut Adrs, pk: &mut [u8]) {
    let (n, len) = (hashes.p.n, hashes.p.len());
    let mut sk_adrs = secret_address(adrs);
    let mut ends = [0u8; MAX_LEN * MAX_N];
    for i in 0..len {
        let end = &mut ends[i * n..(i + 1) * n];
        sk_adrs.set_chain_address(i as u32);
        hashes.prf(&sk_adrs, sk_seed, end);
        adrs.set_chain_address(i as u32);
        chain(hashes, end, 0, W - 1, adrs);
    }
    compress(hashes, adrs, &ends[..len * n], pk);
}

/// Algorithm 7, wots_sign: signs the n-byte message `m`; `sig` is len·n bytes.
pub fn sign(hashes: &Hashes, m: &[u8], sk_seed: &[u8], adrs: &mut Adrs, sig: &mut [u8]) {
    let (n, len) = (hashes.p.n, hashes.p.len());
    let mut msg = [0u32; MAX_LEN];
    digits(hashes, m, &mut msg);
    let mut sk_adrs = secret_address(adrs);
    for i in 0..len {
        // The caller owns the signature buffer. Only write completed elements.
        let mut scratch = [0u8; MAX_N];
        let node = WipeOnDrop(&mut scratch[..n]);
        sk_adrs.set_chain_address(i as u32);
        hashes.prf(&sk_adrs, sk_seed, node.0);
        adrs.set_chain_address(i as u32);
        chain(hashes, node.0, 0, msg[i], adrs);
        sig[i * n..(i + 1) * n].copy_from_slice(node.0);
    }
}

/// Algorithm 8, wots_pkFromSig: the public key that `sig` gives for the
/// n-byte message `m`.
pub fn pk_from_sig(hashes: &Hashes, sig: &[u8], m: &[u8], adrs: &mut Adrs, pk: &mut [u8]) {
    let (n, len) = (hashes.p.n, hashes.p.len());
    let mut msg = [0u32; MAX_LEN];
    digits(hashes, m, &mut msg);
    let mut ends = [0u8; MAX_LEN * MAX_N];
    ends[..len * n].copy_from_slice(&sig[..len * n]);
    for i in 0..len {
        adrs.set_chain_address(i as u32);
        chain(
            hashes,
            &mut ends[i * n..(i + 1) * n],
            msg[i],
            W - 1 - msg[i],
            adrs,
        );
    }
    compress(hashes, adrs, &ends[..len * n], pk);
}
