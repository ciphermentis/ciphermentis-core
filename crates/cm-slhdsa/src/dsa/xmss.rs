//! XMSS: Merkle trees of WOTS+ public keys (FIPS 205 §6).

use crate::dsa::address::{Adrs, TREE, WOTS_HASH};
use crate::dsa::hashes::Hashes;
use crate::dsa::merkle::climb;
use crate::dsa::params::MAX_N;
use crate::dsa::wots;

/// Algorithm 9, xmss_node: the node at index `i` and height `z` of the tree
/// that `adrs` addresses (layer and tree set), written to `node` (n bytes).
pub fn node(hashes: &Hashes, sk_seed: &[u8], i: u32, z: u32, adrs: &mut Adrs, node_out: &mut [u8]) {
    if z == 0 {
        adrs.set_type_and_clear(WOTS_HASH);
        adrs.set_key_pair_address(i);
        wots::pk_gen(hashes, sk_seed, adrs, node_out);
    } else {
        let n = hashes.p.n;
        let mut left = [0u8; MAX_N];
        let mut right = [0u8; MAX_N];
        node(hashes, sk_seed, 2 * i, z - 1, adrs, &mut left[..n]);
        node(hashes, sk_seed, 2 * i + 1, z - 1, adrs, &mut right[..n]);
        adrs.set_type_and_clear(TREE);
        adrs.set_tree_height(z);
        adrs.set_tree_index(i);
        hashes.h(adrs, &left[..n], &right[..n], node_out);
    }
}

/// Algorithm 10, xmss_sign: signs the n-byte message `m` with WOTS+ key
/// `idx`; `sig` is the (len + h′)·n-byte WOTS+ signature ‖ AUTH.
pub fn sign(hashes: &Hashes, m: &[u8], sk_seed: &[u8], idx: u32, adrs: &mut Adrs, sig: &mut [u8]) {
    let n = hashes.p.n;
    let (wots_sig, auth) = sig.split_at_mut(hashes.p.len() * n);
    // The authentication path: the sibling of each node on the way up
    for j in 0..hashes.p.hp() {
        let k = (idx >> j) ^ 1;
        node(
            hashes,
            sk_seed,
            k,
            j as u32,
            adrs,
            &mut auth[j * n..(j + 1) * n],
        );
    }
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_key_pair_address(idx);
    wots::sign(hashes, m, sk_seed, adrs, wots_sig);
}

/// Algorithm 11, xmss_pkFromSig: the root that `sig` gives for the n-byte
/// message `m` and WOTS+ key `idx`, written to `root` (n bytes).
pub fn pk_from_sig(
    hashes: &Hashes,
    idx: u32,
    sig: &[u8],
    m: &[u8],
    adrs: &mut Adrs,
    root: &mut [u8],
) {
    let (wots_sig, auth) = sig.split_at(hashes.p.len() * hashes.p.n);
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_key_pair_address(idx);
    wots::pk_from_sig(hashes, wots_sig, m, adrs, root);
    adrs.set_type_and_clear(TREE);
    adrs.set_tree_index(idx);
    climb(hashes, idx, auth, adrs, root);
}
