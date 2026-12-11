//! The twelve parameter sets (FIPS 205 §11, Table 2).

/// The hash family that instantiates a parameter set's functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// SHA-256 and SHA-512 (§11.2).
    Sha2,
    /// SHAKE256 (§11.1).
    Shake,
}

/// One parameter set. Table 2's other columns (h′, m and the sizes) are
/// worked out from these, as its footnote 21 notes.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub family: Family,
    pub n: usize, // security parameter: bytes per hash value
    pub h: usize, // height of the hypertree
    pub d: usize, // layers of XMSS trees in the hypertree
    pub a: usize, // height of each FORS tree
    pub k: usize, // number of FORS trees
}

/// Bits per WOTS+ digit, lg w (4 in every set).
pub const LG_W: u32 = 4;

/// Winternitz parameter w = 2^lg w. A full chain applies F exactly w − 1 times.
pub const W: u32 = 1 << LG_W;

/// WOTS+ checksum digits, len2 (3 in every set: §3.1, Algorithm 1).
pub const LEN2: usize = 3;

/// Largest n.
pub const MAX_N: usize = 32;

/// Largest number of WOTS+ chains, len = 2n + 3.
pub const MAX_LEN: usize = 2 * MAX_N + LEN2;

/// Largest number of FORS trees, k.
pub const MAX_K: usize = 35;

/// Largest message digest, m bytes.
pub const MAX_M: usize = 49;

/// A parameter set, from the columns of Table 2 that define it.
const fn set(family: Family, n: usize, h: usize, d: usize, a: usize, k: usize) -> Params {
    Params {
        family,
        n,
        h,
        d,
        a,
        k,
    }
}

/// SLH-DSA-SHA2-128s.
pub const SLH_DSA_SHA2_128S: Params = set(Family::Sha2, 16, 63, 7, 12, 14);
/// SLH-DSA-SHAKE-128s.
pub const SLH_DSA_SHAKE_128S: Params = set(Family::Shake, 16, 63, 7, 12, 14);
/// SLH-DSA-SHA2-128f.
pub const SLH_DSA_SHA2_128F: Params = set(Family::Sha2, 16, 66, 22, 6, 33);
/// SLH-DSA-SHAKE-128f.
pub const SLH_DSA_SHAKE_128F: Params = set(Family::Shake, 16, 66, 22, 6, 33);
/// SLH-DSA-SHA2-192s.
pub const SLH_DSA_SHA2_192S: Params = set(Family::Sha2, 24, 63, 7, 14, 17);
/// SLH-DSA-SHAKE-192s.
pub const SLH_DSA_SHAKE_192S: Params = set(Family::Shake, 24, 63, 7, 14, 17);
/// SLH-DSA-SHA2-192f.
pub const SLH_DSA_SHA2_192F: Params = set(Family::Sha2, 24, 66, 22, 8, 33);
/// SLH-DSA-SHAKE-192f.
pub const SLH_DSA_SHAKE_192F: Params = set(Family::Shake, 24, 66, 22, 8, 33);
/// SLH-DSA-SHA2-256s.
pub const SLH_DSA_SHA2_256S: Params = set(Family::Sha2, 32, 64, 8, 14, 22);
/// SLH-DSA-SHAKE-256s.
pub const SLH_DSA_SHAKE_256S: Params = set(Family::Shake, 32, 64, 8, 14, 22);
/// SLH-DSA-SHA2-256f.
pub const SLH_DSA_SHA2_256F: Params = set(Family::Sha2, 32, 68, 17, 9, 35);
/// SLH-DSA-SHAKE-256f.
pub const SLH_DSA_SHAKE_256F: Params = set(Family::Shake, 32, 68, 17, 9, 35);

impl Params {
    /// h′ = h / d: height of each XMSS tree.
    pub const fn hp(self) -> usize {
        self.h / self.d
    }

    /// len1 = ⌊(8n + lg w − 1) / lg w⌋ = ⌈8n / lg w⌉ = 2n: WOTS+ digits of the
    /// message (Equation 5.2).
    pub const fn len1(self) -> usize {
        (8 * self.n).div_ceil(LG_W as usize)
    }

    /// len = len1 + len2: WOTS+ chains per key (Equation 5.4).
    pub const fn len(self) -> usize {
        self.len1() + LEN2
    }

    /// ⌈k·a / 8⌉: bytes of the digest that FORS signs.
    pub const fn md_len(self) -> usize {
        (self.k * self.a).div_ceil(8)
    }

    /// ⌈(h − h/d) / 8⌉: bytes of the digest that pick the XMSS tree.
    pub const fn tree_index_len(self) -> usize {
        (self.h - self.hp()).div_ceil(8)
    }

    /// ⌈h / 8d⌉: bytes of the digest that pick the leaf.
    pub const fn leaf_index_len(self) -> usize {
        self.hp().div_ceil(8)
    }

    /// m: bytes of message digest, the three parts above.
    pub const fn m(self) -> usize {
        self.md_len() + self.tree_index_len() + self.leaf_index_len()
    }

    /// Verifying key length: PK.seed ‖ PK.root.
    pub const fn verifying_key_len(self) -> usize {
        2 * self.n
    }

    /// Signing key length: SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root.
    pub const fn signing_key_len(self) -> usize {
        4 * self.n
    }

    /// FORS signature length: k secret values, each with a-node path.
    pub const fn fors_signature_len(self) -> usize {
        self.k * (self.a + 1) * self.n
    }

    /// XMSS signature length: a WOTS+ signature and an h′-node path.
    pub const fn xmss_signature_len(self) -> usize {
        (self.len() + self.hp()) * self.n
    }

    /// Signature length: R ‖ SIG_FORS ‖ SIG_HT, (1 + k(1 + a) + h + d·len)·n.
    pub const fn signature_len(self) -> usize {
        (1 + self.k * (1 + self.a) + self.h + self.d * self.len()) * self.n
    }
}
