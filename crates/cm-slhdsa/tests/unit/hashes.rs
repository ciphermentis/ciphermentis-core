//! PRF, F, H and Tℓ, checked against their definitions in FIPS 205 §11. The
//! SHA-2 versions start from a precomputed block, and this checks that the
//! shortcut gives the defined result, with SHA-256 or SHA-512 where §11.2 says.

use std::vec::Vec;

use crate::dsa::address::{Adrs, WOTS_HASH};
use crate::dsa::hashes::Hashes;
use crate::dsa::params::{
    Params, SLH_DSA_SHA2_128F, SLH_DSA_SHA2_192F, SLH_DSA_SHA2_256F, SLH_DSA_SHAKE_128F,
    SLH_DSA_SHAKE_192F, SLH_DSA_SHAKE_256F,
};
use crate::sha2::hash::{Sha256, Sha512};
use crate::sha3::sponge::Sponge;

/// An address with every word set.
fn test_address() -> Adrs {
    let mut adrs = Adrs::new();
    adrs.set_layer_address(3);
    adrs.set_tree_address(0x0123_4567_89ab_cdef);
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_key_pair_address(77);
    adrs.set_chain_address(12);
    adrs.set_hash_address(5);
    adrs
}

/// The four functions on test inputs: PRF, F, H, then T₃.
fn outputs(p: Params, pk_seed: &[u8], adrs: &Adrs, data: &[u8]) -> [Vec<u8>; 4] {
    let n = p.n;
    let hashes = Hashes::new(p, pk_seed);
    let mut out = [
        std::vec![0u8; n],
        std::vec![0u8; n],
        std::vec![0u8; n],
        std::vec![0u8; n],
    ];
    hashes.prf(adrs, &data[..n], &mut out[0]);
    hashes.f(adrs, &data[..n], &mut out[1]);
    hashes.h(adrs, &data[..n], &data[n..2 * n], &mut out[2]);
    hashes.t(adrs, &data[..3 * n], &mut out[3]);
    out
}

#[test]
fn sha2_functions_match_section_11_2() {
    let data: Vec<u8> = (0..96u8).collect();
    let pk_seed = [0xa5u8; 32];
    let adrs = test_address();
    for p in [SLH_DSA_SHA2_128F, SLH_DSA_SHA2_192F, SLH_DSA_SHA2_256F] {
        let n = p.n;
        // Trunc_n(SHA-256(PK.seed ‖ toByte(0, 64 − n) ‖ ADRSc ‖ input))
        let sha256 = |input: &[u8]| {
            let mut hash = Sha256::new();
            hash.update(&pk_seed[..n]);
            hash.update(&[0u8; 64][..64 - n]);
            hash.update(&adrs.compressed());
            hash.update(input);
            let mut digest = [0u8; 32];
            hash.finalize(&mut digest);
            digest[..n].to_vec()
        };
        // Trunc_n(SHA-512(PK.seed ‖ toByte(0, 128 − n) ‖ ADRSc ‖ input))
        let sha512 = |input: &[u8]| {
            let mut hash = Sha512::new();
            hash.update(&pk_seed[..n]);
            hash.update(&[0u8; 128][..128 - n]);
            hash.update(&adrs.compressed());
            hash.update(input);
            let mut digest = [0u8; 64];
            hash.finalize(&mut digest);
            digest[..n].to_vec()
        };
        // PRF and F always use SHA-256; H and Tℓ use SHA-512 when n > 16
        let wide = |input: &[u8]| {
            if n == 16 {
                sha256(input)
            } else {
                sha512(input)
            }
        };
        let expected = [
            sha256(&data[..n]),
            sha256(&data[..n]),
            wide(&data[..2 * n]),
            wide(&data[..3 * n]),
        ];
        assert_eq!(outputs(p, &pk_seed[..n], &adrs, &data), expected, "n = {n}");
    }
}

#[test]
fn shake_functions_match_section_11_1() {
    let data: Vec<u8> = (0..96u8).collect();
    let pk_seed = [0xa5u8; 32];
    let adrs = test_address();
    for p in [SLH_DSA_SHAKE_128F, SLH_DSA_SHAKE_192F, SLH_DSA_SHAKE_256F] {
        let n = p.n;
        // SHAKE256(PK.seed ‖ ADRS ‖ input, 8n)
        let shake = |input: &[u8]| {
            let mut sponge = Sponge::shake256();
            sponge.absorb(&pk_seed[..n]);
            sponge.absorb(adrs.as_bytes());
            sponge.absorb(input);
            let mut out = std::vec![0u8; n];
            sponge.squeeze(&mut out);
            out
        };
        let expected = [
            shake(&data[..n]),
            shake(&data[..n]),
            shake(&data[..2 * n]),
            shake(&data[..3 * n]),
        ];
        assert_eq!(outputs(p, &pk_seed[..n], &adrs, &data), expected, "n = {n}");
    }
}

#[cfg(target_pointer_width = "64")]
#[test]
fn pure_message_sha256_length_boundaries() {
    use crate::Error;
    use crate::dsa::params::{
        SLH_DSA_SHA2_128F, SLH_DSA_SHA2_128S, SLH_DSA_SHA2_192S, SLH_DSA_SHAKE_128S,
    };
    use crate::dsa::slh_dsa::{H_MSG_SHA256_PREFIX_LEN, PRF_MSG_SHA256_PREFIX_LEN, pure_prefix};

    for p in [SLH_DSA_SHA2_128S, SLH_DSA_SHA2_128F] {
        for ctx in [0, 255] {
            // Signing hashes a 64-byte HMAC pad, n bytes, and the two format bytes.
            // Verification hashes 3n bytes and the two format bytes (n = 16).
            for (prefix, overhead) in [
                (PRF_MSG_SHA256_PREFIX_LEN, 82),
                (H_MSG_SHA256_PREFIX_LEN, 50),
            ] {
                let first_invalid = (1usize << 61) - overhead - ctx;
                assert_eq!(
                    pure_prefix(p, first_invalid - 1, ctx, prefix),
                    Ok([0, ctx as u8])
                );
                assert_eq!(
                    pure_prefix(p, first_invalid, ctx, prefix),
                    Err(Error::InvalidLength)
                );
            }
        }
    }
    for p in [SLH_DSA_SHA2_192S, SLH_DSA_SHAKE_128S] {
        assert_eq!(
            pure_prefix(p, usize::MAX, 255, PRF_MSG_SHA256_PREFIX_LEN),
            Ok([0, 255])
        );
    }
}

#[test]
fn pure_verification_context_boundary() {
    use crate::dsa::slh_dsa::{H_MSG_SHA256_PREFIX_LEN, pure_prefix};
    for p in [SLH_DSA_SHA2_128F, SLH_DSA_SHAKE_256F] {
        let prefix = |len| pure_prefix(p, 0, len, H_MSG_SHA256_PREFIX_LEN);
        assert_eq!(prefix(255), Ok([0, 255]));
        assert_eq!(prefix(256), Err(crate::Error::ContextTooLong));
    }
}
