//! The authentication-path climb that XMSS and FORS share (FIPS 205
//! Algorithm 11, lines 8–18, and Algorithm 17, lines 8–18).

use crate::dsa::address::Adrs;
use crate::dsa::hashes::Hashes;
use crate::dsa::params::MAX_N;

/// Climbs from the leaf value in `node` to the root of its tree, one level per
/// n-byte node of `auth`, and leaves the root in `node`.
///
/// `adrs` holds the leaf's tree index. `position` is the leaf's position
/// within its own tree: bit j says whether the level-j node is a right child,
/// so that its sibling in `auth` goes on the left.
pub fn climb(hashes: &Hashes, position: u32, auth: &[u8], adrs: &mut Adrs, node: &mut [u8]) {
    let n = hashes.p.n;
    let mut parent = [0u8; MAX_N];
    for j in 0..auth.len() / n {
        let sibling = &auth[j * n..(j + 1) * n];
        adrs.set_tree_height(j as u32 + 1);
        if (position >> j) % 2 == 0 {
            adrs.set_tree_index(adrs.tree_index() / 2);
            hashes.h(adrs, node, sibling, &mut parent[..n]);
        } else {
            adrs.set_tree_index((adrs.tree_index() - 1) / 2);
            hashes.h(adrs, sibling, node, &mut parent[..n]);
        }
        node.copy_from_slice(&parent[..n]);
    }
}
