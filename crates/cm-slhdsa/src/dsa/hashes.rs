//! The six functions of FIPS 205 §4.1, instantiated as §11 specifies: with
//! SHAKE256 (§11.1) or with SHA-2 (§11.2.1 for n = 16, §11.2.2 otherwise).

use crate::dsa::address::Adrs;
use crate::dsa::params::{Family, MAX_N, Params};
use crate::secret::wipe::wipe_bytes;
use crate::sha2::compress::{Core, Sha256Core, Sha512Core};
use crate::sha2::hash::{Sha2, Sha256, Sha512, hmac, mgf1};
use crate::sha3::sponge::Sponge;

/// PRF, F, H and Tℓ under one public seed, PK.seed.
///
/// The SHA-2 instantiations start with the same block on every call,
/// PK.seed ‖ toByte(0, 64 − n) (or 128 − n for SHA-512), so it is hashed once
/// here and each call continues from a copy of that state.
pub struct Hashes {
    pub p: Params,
    pk_seed: [u8; MAX_N],
    sha256: Sha256, // after PK.seed ‖ toByte(0, 64 − n)
    sha512: Sha512, // after PK.seed ‖ toByte(0, 128 − n); used when n > 16
}

impl Hashes {
    /// The functions for parameter set `p` under `pk_seed` (n bytes).
    pub fn new(p: Params, pk_seed: &[u8]) -> Hashes {
        let mut seed = [0u8; MAX_N];
        seed[..p.n].copy_from_slice(pk_seed);
        let mut sha256 = Sha256::new();
        let mut sha512 = Sha512::new();
        if p.family == Family::Sha2 {
            let zeros = [0u8; 128];
            sha256.update(pk_seed);
            sha256.update(&zeros[..64 - p.n]);
            if p.n > 16 {
                sha512.update(pk_seed);
                sha512.update(&zeros[..128 - p.n]);
            }
        }
        Hashes {
            p,
            pk_seed: seed,
            sha256,
            sha512,
        }
    }

    /// PRF(PK.seed, SK.seed, ADRS): a WOTS+ or FORS secret value, n bytes.
    pub fn prf(&self, adrs: &Adrs, sk_seed: &[u8], out: &mut [u8]) {
        self.tweakable(false, adrs, &[sk_seed], out);
    }

    /// F(PK.seed, ADRS, M1): one step of a hash chain, or a FORS leaf.
    pub fn f(&self, adrs: &Adrs, m1: &[u8], out: &mut [u8]) {
        self.tweakable(false, adrs, &[m1], out);
    }

    /// H(PK.seed, ADRS, M2), with M2 = left ‖ right: a tree node from its children.
    pub fn h(&self, adrs: &Adrs, left: &[u8], right: &[u8], out: &mut [u8]) {
        self.tweakable(true, adrs, &[left, right], out);
    }

    /// Tℓ(PK.seed, ADRS, Mℓ): compresses ℓ values into one.
    pub fn t(&self, adrs: &Adrs, m: &[u8], out: &mut [u8]) {
        self.tweakable(true, adrs, &[m], out);
    }

    /// The common form of the four: Trunc_n(Hash(PK.seed ‖ ADRS ‖ input)).
    /// SHAKE256 hashes the full address (§11.1). SHA-2 hashes the compressed
    /// address after the padded seed block; H and Tℓ (`wide`) use SHA-512 in
    /// categories 3 and 5 (§11.2.2), and SHA-256 otherwise.
    fn tweakable(&self, wide: bool, adrs: &Adrs, input: &[&[u8]], out: &mut [u8]) {
        let n = self.p.n;
        match self.p.family {
            Family::Shake => {
                let mut sponge = Sponge::shake256();
                sponge.absorb(&self.pk_seed[..n]);
                sponge.absorb(adrs.as_bytes());
                for part in input {
                    sponge.absorb(part);
                }
                sponge.squeeze(&mut out[..n]);
            }
            Family::Sha2 => {
                if wide && n > 16 {
                    finish_truncated(self.sha512.clone(), &adrs.compressed(), input, out);
                } else {
                    finish_truncated(self.sha256.clone(), &adrs.compressed(), input, out);
                }
            }
        }
    }
}

/// Continues a seeded SHA-2 state with ADRSc and `input`, and writes the first
/// `out.len()` bytes of the digest.
fn finish_truncated<C: Core>(mut hash: Sha2<C>, adrs_c: &[u8], input: &[&[u8]], out: &mut [u8]) {
    hash.update(adrs_c);
    for part in input {
        hash.update(part);
    }
    let mut digest = [0u8; 64];
    hash.finalize(&mut digest[..C::DIGEST]);
    out.copy_from_slice(&digest[..out.len()]);
    wipe_bytes(&mut digest);
}

/// PRF_msg(SK.prf, opt_rand, M): the randomizer R, n bytes. `message` is M,
/// given in parts (M′ is never copied together).
pub fn prf_msg(p: Params, sk_prf: &[u8], opt_rand: &[u8], message: &[&[u8]], out: &mut [u8]) {
    let n = p.n;
    match p.family {
        // SHAKE256(SK.prf ‖ opt_rand ‖ M, 8n)
        Family::Shake => {
            let mut sponge = Sponge::shake256();
            sponge.absorb(sk_prf);
            sponge.absorb(opt_rand);
            for part in message {
                sponge.absorb(part);
            }
            sponge.squeeze(&mut out[..n]);
        }
        // Trunc_n(HMAC-SHA-256 or -512(SK.prf, opt_rand ‖ M))
        Family::Sha2 => {
            let mut parts: [&[u8]; 4] = [&[]; 4];
            parts[0] = opt_rand;
            parts[1..1 + message.len()].copy_from_slice(message);
            let parts = &parts[..1 + message.len()];
            let mut mac = [0u8; 64];
            if n == 16 {
                hmac::<Sha256Core>(sk_prf, parts, &mut mac[..32]);
            } else {
                hmac::<Sha512Core>(sk_prf, parts, &mut mac);
            }
            out[..n].copy_from_slice(&mac[..n]);
            wipe_bytes(&mut mac);
        }
    }
}

/// H_msg(R, PK.seed, PK.root, M): the m-byte message digest. `message` is M,
/// given in parts.
pub fn h_msg(
    p: Params,
    r: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    message: &[&[u8]],
    out: &mut [u8],
) {
    match p.family {
        // SHAKE256(R ‖ PK.seed ‖ PK.root ‖ M, 8m)
        Family::Shake => {
            let mut sponge = Sponge::shake256();
            sponge.absorb(r);
            sponge.absorb(pk_seed);
            sponge.absorb(pk_root);
            for part in message {
                sponge.absorb(part);
            }
            sponge.squeeze(out);
        }
        // MGF1-SHA-x(R ‖ PK.seed ‖ SHA-x(R ‖ PK.seed ‖ PK.root ‖ M), m)
        Family::Sha2 => {
            if p.n == 16 {
                h_msg_sha2::<Sha256Core>(r, pk_seed, pk_root, message, out);
            } else {
                h_msg_sha2::<Sha512Core>(r, pk_seed, pk_root, message, out);
            }
        }
    }
}

/// H_msg for the SHA2 sets, with SHA-256 (§11.2.1) or SHA-512 (§11.2.2).
fn h_msg_sha2<C: Core>(
    r: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    message: &[&[u8]],
    out: &mut [u8],
) {
    let mut hash = Sha2::<C>::new();
    hash.update(r);
    hash.update(pk_seed);
    hash.update(pk_root);
    for part in message {
        hash.update(part);
    }
    let mut inner = [0u8; 64];
    hash.finalize(&mut inner[..C::DIGEST]);
    mgf1::<C>(&[r, pk_seed, &inner[..C::DIGEST]], out);
}
