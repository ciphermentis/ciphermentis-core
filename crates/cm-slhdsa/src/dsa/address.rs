//! ADRS, the 32-byte address that identifies a hash's role and position (FIPS 205
//! §§4.2–4.3, Table 1), and its 22-byte compressed form for SHA-2 (§11.2).

/// Address type: a WOTS+ hash chain.
pub const WOTS_HASH: u32 = 0;
/// Address type: compressing a WOTS+ public key.
pub const WOTS_PK: u32 = 1;
/// Address type: a node of an XMSS tree.
pub const TREE: u32 = 2;
/// Address type: a node of a FORS tree.
pub const FORS_TREE: u32 = 3;
/// Address type: compressing the FORS tree roots.
pub const FORS_ROOTS: u32 = 4;
/// Address type: a WOTS+ secret value.
pub const WOTS_PRF: u32 = 5;
/// Address type: a FORS secret value.
pub const FORS_PRF: u32 = 6;

/// An address: layer (4 bytes), tree (12), type (4), then three type-specific
/// words, all big-endian. Copying it gives the pseudocode's "ADRS ← …" copies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Adrs([u8; 32]);

impl Adrs {
    /// toByte(0, 32).
    pub fn new() -> Adrs {
        Adrs([0; 32])
    }

    /// The address bytes, as SHAKE hashes them.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Writes the 4-byte word at `start`.
    fn set_word(&mut self, start: usize, value: u32) {
        self.0[start..start + 4].copy_from_slice(&value.to_be_bytes());
    }

    /// Reads the 4-byte word at `start`.
    fn word(&self, start: usize) -> u32 {
        u32::from_be_bytes([
            self.0[start],
            self.0[start + 1],
            self.0[start + 2],
            self.0[start + 3],
        ])
    }

    /// `ADRS[0:4]` ← toByte(l, 4).
    pub fn set_layer_address(&mut self, layer: u32) {
        self.set_word(0, layer);
    }

    /// `ADRS[4:16]` ← toByte(t, 12). The tree index fits in 64 bits, so the
    /// first 4 of the 12 bytes stay zero.
    pub fn set_tree_address(&mut self, tree: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    /// `ADRS[16:20]` ← toByte(Y, 4), and `ADRS[20:32]` ← toByte(0, 12).
    pub fn set_type_and_clear(&mut self, address_type: u32) {
        self.set_word(16, address_type);
        self.0[20..32].fill(0);
    }

    /// `ADRS[20:24]` ← toByte(i, 4).
    pub fn set_key_pair_address(&mut self, i: u32) {
        self.set_word(20, i);
    }

    /// toInt(`ADRS[20:24]`, 4).
    pub fn key_pair_address(&self) -> u32 {
        self.word(20)
    }

    /// `ADRS[24:28]` ← toByte(i, 4), for a WOTS+ chain.
    pub fn set_chain_address(&mut self, i: u32) {
        self.set_word(24, i);
    }

    /// `ADRS[24:28]` ← toByte(i, 4), for a tree node.
    pub fn set_tree_height(&mut self, i: u32) {
        self.set_word(24, i);
    }

    /// `ADRS[28:32]` ← toByte(i, 4), for a step of a WOTS+ chain.
    pub fn set_hash_address(&mut self, i: u32) {
        self.set_word(28, i);
    }

    /// `ADRS[28:32]` ← toByte(i, 4), for a tree node.
    pub fn set_tree_index(&mut self, i: u32) {
        self.set_word(28, i);
    }

    /// toInt(`ADRS[28:32]`, 4).
    pub fn tree_index(&self) -> u32 {
        self.word(28)
    }

    /// ADRSc = `ADRS[3]` ‖ `ADRS[8:16]` ‖ `ADRS[19]` ‖ `ADRS[20:32]`, as the SHA-2
    /// functions hash it (§11.2).
    pub fn compressed(&self) -> [u8; 22] {
        let mut c = [0u8; 22];
        c[0] = self.0[3];
        c[1..9].copy_from_slice(&self.0[8..16]);
        c[9] = self.0[19];
        c[10..22].copy_from_slice(&self.0[20..32]);
        c
    }
}
