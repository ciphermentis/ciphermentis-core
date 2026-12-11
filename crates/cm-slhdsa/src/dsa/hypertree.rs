//! The hypertree: d layers of XMSS trees, each signing a root of the layer
//! below (FIPS 205 §7).

use crate::dsa::address::Adrs;
use crate::dsa::hashes::Hashes;
use crate::dsa::params::MAX_N;
use crate::dsa::xmss;
use crate::secret::constant_time;

/// Algorithm 12, lines 7–8 (and Algorithm 13, lines 6–7): moves up a layer.
/// The leaf in the next layer is the h′ low bits of the tree index, and the
/// tree is what remains.
fn next_layer(hp: usize, idx_tree: &mut u64, idx_leaf: &mut u32) {
    *idx_leaf = (*idx_tree & ((1 << hp) - 1)) as u32;
    *idx_tree >>= hp;
}

/// Algorithm 12, ht_sign: signs the n-byte message `m` (the FORS public key)
/// from leaf `idx_leaf` of tree `idx_tree`; `sig` is (h + d·len)·n bytes.
pub fn sign(
    hashes: &Hashes,
    m: &[u8],
    sk_seed: &[u8],
    idx_tree: u64,
    idx_leaf: u32,
    sig: &mut [u8],
) {
    let p = hashes.p;
    let (n, xmss_len) = (p.n, p.xmss_signature_len());
    let (mut idx_tree, mut idx_leaf) = (idx_tree, idx_leaf);
    let mut adrs = Adrs::new();
    adrs.set_tree_address(idx_tree);
    // What each layer signs: m, then the root of the layer below
    let mut root = [0u8; MAX_N];
    root[..n].copy_from_slice(m);
    for j in 0..p.d {
        if j > 0 {
            next_layer(p.hp(), &mut idx_tree, &mut idx_leaf);
            adrs.set_layer_address(j as u32);
            adrs.set_tree_address(idx_tree);
        }
        let layer_sig = &mut sig[j * xmss_len..(j + 1) * xmss_len];
        xmss::sign(hashes, &root[..n], sk_seed, idx_leaf, &mut adrs, layer_sig);
        if j < p.d - 1 {
            let signed = root;
            xmss::pk_from_sig(
                hashes,
                idx_leaf,
                layer_sig,
                &signed[..n],
                &mut adrs,
                &mut root[..n],
            );
        }
    }
}

/// Algorithm 13, ht_verify: whether `sig` signs the n-byte message `m` from
/// leaf `idx_leaf` of tree `idx_tree`, up to the root `pk_root`.
pub fn verify(
    hashes: &Hashes,
    m: &[u8],
    sig: &[u8],
    idx_tree: u64,
    idx_leaf: u32,
    pk_root: &[u8],
) -> bool {
    let p = hashes.p;
    let (n, xmss_len) = (p.n, p.xmss_signature_len());
    let (mut idx_tree, mut idx_leaf) = (idx_tree, idx_leaf);
    let mut adrs = Adrs::new();
    adrs.set_tree_address(idx_tree);
    let mut node = [0u8; MAX_N];
    node[..n].copy_from_slice(m);
    for j in 0..p.d {
        if j > 0 {
            next_layer(p.hp(), &mut idx_tree, &mut idx_leaf);
            adrs.set_layer_address(j as u32);
            adrs.set_tree_address(idx_tree);
        }
        let signed = node;
        let layer_sig = &sig[j * xmss_len..(j + 1) * xmss_len];
        xmss::pk_from_sig(
            hashes,
            idx_leaf,
            layer_sig,
            &signed[..n],
            &mut adrs,
            &mut node[..n],
        );
    }
    constant_time::equal(&node[..n], pk_root) == 1
}
