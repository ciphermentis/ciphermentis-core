//! SHA-256 and SHA-512 hashing (FIPS 180-4), and the two constructions the
//! SLH-DSA-SHA2 sets build on them: HMAC (FIPS 198-1) and MGF1 (RFC 8017,
//! Appendix B.2.1).

use crate::secret::wipe::wipe_bytes;
use crate::sha2::compress::{Core, Sha256Core, Sha512Core};

/// SHA-256.
pub type Sha256 = Sha2<Sha256Core>;

/// SHA-512.
pub type Sha512 = Sha2<Sha512Core>;

/// A SHA-2 hash in progress. Cloning it copies the state, so a common prefix
/// can be hashed once. Wiped when dropped.
#[derive(Clone)]
pub struct Sha2<C: Core> {
    core: C,
    buffer: [u8; 128], // a partial block
    buffered: usize,   // bytes in `buffer`
    length: u128,      // bytes hashed so far
}

impl<C: Core> Sha2<C> {
    /// An empty hash.
    pub fn new() -> Sha2<C> {
        Sha2 {
            core: C::initial(),
            buffer: [0; 128],
            buffered: 0,
            length: 0,
        }
    }

    /// Adds input.
    pub fn update(&mut self, data: &[u8]) {
        let mut data = data;
        self.length += data.len() as u128;
        // The padding records the length in bits in BLOCK / 8 bytes, so the
        // input must be under 2^(BLOCK − 3) bytes: 2^61 for SHA-256 and 2^125
        // for SHA-512 (FIPS 180-4 §1). Stop rather than let the length wrap.
        assert!(self.length >> (C::BLOCK - 3) == 0, "SHA-2 input too long");
        // Top up a partial block first
        if self.buffered > 0 {
            let take = usize::min(C::BLOCK - self.buffered, data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered < C::BLOCK {
                return;
            }
            self.core.compress(&self.buffer[..C::BLOCK]);
            self.buffered = 0;
        }
        // Whole blocks straight from the input
        while data.len() >= C::BLOCK {
            self.core.compress(&data[..C::BLOCK]);
            data = &data[C::BLOCK..];
        }
        self.buffer[..data.len()].copy_from_slice(data);
        self.buffered = data.len();
    }

    /// Pads the input (§5.1) and writes the digest: `out` must be `DIGEST` bytes.
    pub fn finalize(mut self, out: &mut [u8]) {
        debug_assert_eq!(out.len(), C::DIGEST);
        // The length field takes the last BLOCK / 8 bytes: 64 or 128 bits
        let length_bytes = C::BLOCK / 8;
        let bit_length = (self.length * 8).to_be_bytes();

        self.buffer[self.buffered] = 0x80;
        self.buffered += 1;
        if self.buffered > C::BLOCK - length_bytes {
            self.buffer[self.buffered..C::BLOCK].fill(0);
            self.core.compress(&self.buffer[..C::BLOCK]);
            self.buffered = 0;
        }
        self.buffer[self.buffered..C::BLOCK - length_bytes].fill(0);
        self.buffer[C::BLOCK - length_bytes..C::BLOCK]
            .copy_from_slice(&bit_length[16 - length_bytes..]);
        self.core.compress(&self.buffer[..C::BLOCK]);
        self.core.write_digest(out);
    }
}

impl<C: Core> Default for Sha2<C> {
    fn default() -> Sha2<C> {
        Sha2::new()
    }
}

// Wipe when dropped
impl<C: Core> Drop for Sha2<C> {
    fn drop(&mut self) {
        self.core.wipe();
        wipe_bytes(&mut self.buffer);
    }
}

/// HMAC (FIPS 198-1) of the joined `message` parts under `key`, written to
/// `out` (`DIGEST` bytes).
pub fn hmac<C: Core>(key: &[u8], message: &[&[u8]], out: &mut [u8]) {
    // K0: the key padded to a block, or its hash if it is longer than one
    let mut k0 = [0u8; 128];
    if key.len() > C::BLOCK {
        let mut hash = Sha2::<C>::new();
        hash.update(key);
        hash.finalize(&mut k0[..C::DIGEST]);
    } else {
        k0[..key.len()].copy_from_slice(key);
    }

    // Inner hash: H((K0 ⊕ ipad) ‖ message)
    let mut pad = [0u8; 128];
    for i in 0..C::BLOCK {
        pad[i] = k0[i] ^ 0x36;
    }
    let mut inner = Sha2::<C>::new();
    inner.update(&pad[..C::BLOCK]);
    for part in message {
        inner.update(part);
    }
    let mut inner_digest = [0u8; 64];
    inner.finalize(&mut inner_digest[..C::DIGEST]);

    // Outer hash: H((K0 ⊕ opad) ‖ inner digest)
    for i in 0..C::BLOCK {
        pad[i] = k0[i] ^ 0x5c;
    }
    let mut outer = Sha2::<C>::new();
    outer.update(&pad[..C::BLOCK]);
    outer.update(&inner_digest[..C::DIGEST]);
    outer.finalize(out);

    wipe_bytes(&mut k0);
    wipe_bytes(&mut pad);
    wipe_bytes(&mut inner_digest);
}

/// MGF1 (RFC 8017, Appendix B.2.1) of the joined `seed` parts: fills `out`
/// with H(seed ‖ 0) ‖ H(seed ‖ 1) ‖ …, the counters 4-byte big-endian.
pub fn mgf1<C: Core>(seed: &[&[u8]], out: &mut [u8]) {
    let mut seeded = Sha2::<C>::new();
    for part in seed {
        seeded.update(part);
    }
    let mut block = [0u8; 64];
    for (counter, chunk) in out.chunks_mut(C::DIGEST).enumerate() {
        let mut hash = seeded.clone();
        hash.update(&(counter as u32).to_be_bytes());
        hash.finalize(&mut block[..C::DIGEST]);
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    wipe_bytes(&mut block);
}
