//! FORS, the few-time signatures that sign the message digest (FIPS 205 §8).

use crate::dsa::address::{Adrs, FORS_PRF, FORS_ROOTS};
use crate::dsa::convert::base_2b;
use crate::dsa::hashes::Hashes;
use crate::dsa::merkle::climb;
use crate::dsa::params::{MAX_K, MAX_N};
use crate::secret::wipe::wipe_bytes;

/// Algorithm 14, fors_skGen: the secret value at index `idx` of the FORS key
/// that `adrs` addresses (n bytes).
fn sk_gen(hashes: &Hashes, sk_seed: &[u8], adrs: &Adrs, idx: u32, sk: &mut [u8]) {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(FORS_PRF);
    sk_adrs.set_key_pair_address(adrs.key_pair_address());
    sk_adrs.set_tree_index(idx);
    hashes.prf(&sk_adrs, sk_seed, sk);
}

/// Algorithm 15, fors_node: the node at index `i` (counted across all k
/// trees) and height `z`, written to `node_out` (n bytes).
fn node(hashes: &Hashes, sk_seed: &[u8], i: u32, z: u32, adrs: &mut Adrs, node_out: &mut [u8]) {
    let n = hashes.p.n;
    if z == 0 {
        let mut sk = [0u8; MAX_N];
        sk_gen(hashes, sk_seed, adrs, i, &mut sk[..n]);
        adrs.set_tree_height(0);
        adrs.set_tree_index(i);
        hashes.f(adrs, &sk[..n], node_out);
        wipe_bytes(&mut sk);
    } else {
        let mut left = [0u8; MAX_N];
        let mut right = [0u8; MAX_N];
        node(hashes, sk_seed, 2 * i, z - 1, adrs, &mut left[..n]);
        node(hashes, sk_seed, 2 * i + 1, z - 1, adrs, &mut right[..n]);
        adrs.set_tree_height(z);
        adrs.set_tree_index(i);
        hashes.h(adrs, &left[..n], &right[..n], node_out);
    }
}

/// Algorithm 16, line 2 (and Algorithm 17, line 1): the k a-bit indices in `md`.
fn indices(hashes: &Hashes, md: &[u8]) -> [u32; MAX_K] {
    let mut indices = [0u32; MAX_K];
    base_2b(md, hashes.p.a as u32, &mut indices[..hashes.p.k]);
    indices
}

/// Algorithm 16, fors_sign: signs the digest `md`; `sig` is k·(a + 1)·n bytes,
/// a secret value and its a-node authentication path for each tree.
pub fn sign(hashes: &Hashes, md: &[u8], sk_seed: &[u8], adrs: &mut Adrs, sig: &mut [u8]) {
    let (n, a) = (hashes.p.n, hashes.p.a);
    let indices = indices(hashes, md);
    for i in 0..hashes.p.k {
        let tree_sig = &mut sig[i * (a + 1) * n..(i + 1) * (a + 1) * n];
        let (sk, auth) = tree_sig.split_at_mut(n);
        sk_gen(hashes, sk_seed, adrs, ((i << a) as u32) + indices[i], sk);
        for j in 0..a {
            let s = (indices[i] >> j) ^ 1;
            let index = ((i << (a - j)) as u32) + s;
            node(
                hashes,
                sk_seed,
                index,
                j as u32,
                adrs,
                &mut auth[j * n..(j + 1) * n],
            );
        }
    }
}

/// Algorithm 17, fors_pkFromSig: the FORS public key that `sig` gives for the
/// digest `md`, written to `pk` (n bytes).
pub fn pk_from_sig(hashes: &Hashes, sig: &[u8], md: &[u8], adrs: &mut Adrs, pk: &mut [u8]) {
    let (n, a, k) = (hashes.p.n, hashes.p.a, hashes.p.k);
    let indices = indices(hashes, md);
    let mut roots = [0u8; MAX_K * MAX_N];
    for i in 0..k {
        let tree_sig = &sig[i * (a + 1) * n..(i + 1) * (a + 1) * n];
        let (sk, auth) = tree_sig.split_at(n);
        let root = &mut roots[i * n..(i + 1) * n];
        adrs.set_tree_height(0);
        adrs.set_tree_index(((i << a) as u32) + indices[i]);
        hashes.f(adrs, sk, root);
        climb(hashes, indices[i], auth, adrs, root);
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(FORS_ROOTS);
    pk_adrs.set_key_pair_address(adrs.key_pair_address());
    hashes.t(&pk_adrs, &roots[..k * n], pk);
}
