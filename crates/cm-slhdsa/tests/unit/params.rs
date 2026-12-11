//! Parameters and sizes, checked against FIPS 205 Table 2.

use crate::dsa::params::*;
use crate::{
    slh_dsa_sha2_128f, slh_dsa_sha2_128s, slh_dsa_sha2_192f, slh_dsa_sha2_192s, slh_dsa_sha2_256f,
    slh_dsa_sha2_256s, slh_dsa_shake_128f, slh_dsa_shake_128s, slh_dsa_shake_192f,
    slh_dsa_shake_192s, slh_dsa_shake_256f, slh_dsa_shake_256s,
};

#[test]
fn module_constants_match_their_parameter_sets() {
    assert_eq!(
        slh_dsa_sha2_128s::VERIFYING_KEY_LEN,
        SLH_DSA_SHA2_128S.verifying_key_len()
    );
    assert_eq!(
        slh_dsa_sha2_128s::SIGNING_KEY_LEN,
        SLH_DSA_SHA2_128S.signing_key_len()
    );
    assert_eq!(
        slh_dsa_sha2_128s::SIGNATURE_LEN,
        SLH_DSA_SHA2_128S.signature_len()
    );

    assert_eq!(
        slh_dsa_shake_128s::VERIFYING_KEY_LEN,
        SLH_DSA_SHAKE_128S.verifying_key_len()
    );
    assert_eq!(
        slh_dsa_shake_128s::SIGNING_KEY_LEN,
        SLH_DSA_SHAKE_128S.signing_key_len()
    );
    assert_eq!(
        slh_dsa_shake_128s::SIGNATURE_LEN,
        SLH_DSA_SHAKE_128S.signature_len()
    );

    assert_eq!(
        slh_dsa_sha2_128f::VERIFYING_KEY_LEN,
        SLH_DSA_SHA2_128F.verifying_key_len()
    );
    assert_eq!(
        slh_dsa_sha2_128f::SIGNING_KEY_LEN,
        SLH_DSA_SHA2_128F.signing_key_len()
    );
    assert_eq!(
        slh_dsa_sha2_128f::SIGNATURE_LEN,
        SLH_DSA_SHA2_128F.signature_len()
    );

    assert_eq!(
        slh_dsa_shake_128f::VERIFYING_KEY_LEN,
        SLH_DSA_SHAKE_128F.verifying_key_len()
    );
    assert_eq!(
        slh_dsa_shake_128f::SIGNING_KEY_LEN,
        SLH_DSA_SHAKE_128F.signing_key_len()
    );
    assert_eq!(
        slh_dsa_shake_128f::SIGNATURE_LEN,
        SLH_DSA_SHAKE_128F.signature_len()
    );

    assert_eq!(
        slh_dsa_sha2_192s::VERIFYING_KEY_LEN,
        SLH_DSA_SHA2_192S.verifying_key_len()
    );
    assert_eq!(
        slh_dsa_sha2_192s::SIGNING_KEY_LEN,
        SLH_DSA_SHA2_192S.signing_key_len()
    );
    assert_eq!(
        slh_dsa_sha2_192s::SIGNATURE_LEN,
        SLH_DSA_SHA2_192S.signature_len()
    );

    assert_eq!(
        slh_dsa_shake_192s::VERIFYING_KEY_LEN,
        SLH_DSA_SHAKE_192S.verifying_key_len()
    );
    assert_eq!(
        slh_dsa_shake_192s::SIGNING_KEY_LEN,
        SLH_DSA_SHAKE_192S.signing_key_len()
    );
    assert_eq!(
        slh_dsa_shake_192s::SIGNATURE_LEN,
        SLH_DSA_SHAKE_192S.signature_len()
    );

    assert_eq!(
        slh_dsa_sha2_192f::VERIFYING_KEY_LEN,
        SLH_DSA_SHA2_192F.verifying_key_len()
    );
    assert_eq!(
        slh_dsa_sha2_192f::SIGNING_KEY_LEN,
        SLH_DSA_SHA2_192F.signing_key_len()
    );
    assert_eq!(
        slh_dsa_sha2_192f::SIGNATURE_LEN,
        SLH_DSA_SHA2_192F.signature_len()
    );

    assert_eq!(
        slh_dsa_shake_192f::VERIFYING_KEY_LEN,
        SLH_DSA_SHAKE_192F.verifying_key_len()
    );
    assert_eq!(
        slh_dsa_shake_192f::SIGNING_KEY_LEN,
        SLH_DSA_SHAKE_192F.signing_key_len()
    );
    assert_eq!(
        slh_dsa_shake_192f::SIGNATURE_LEN,
        SLH_DSA_SHAKE_192F.signature_len()
    );

    assert_eq!(
        slh_dsa_sha2_256s::VERIFYING_KEY_LEN,
        SLH_DSA_SHA2_256S.verifying_key_len()
    );
    assert_eq!(
        slh_dsa_sha2_256s::SIGNING_KEY_LEN,
        SLH_DSA_SHA2_256S.signing_key_len()
    );
    assert_eq!(
        slh_dsa_sha2_256s::SIGNATURE_LEN,
        SLH_DSA_SHA2_256S.signature_len()
    );

    assert_eq!(
        slh_dsa_shake_256s::VERIFYING_KEY_LEN,
        SLH_DSA_SHAKE_256S.verifying_key_len()
    );
    assert_eq!(
        slh_dsa_shake_256s::SIGNING_KEY_LEN,
        SLH_DSA_SHAKE_256S.signing_key_len()
    );
    assert_eq!(
        slh_dsa_shake_256s::SIGNATURE_LEN,
        SLH_DSA_SHAKE_256S.signature_len()
    );

    assert_eq!(
        slh_dsa_sha2_256f::VERIFYING_KEY_LEN,
        SLH_DSA_SHA2_256F.verifying_key_len()
    );
    assert_eq!(
        slh_dsa_sha2_256f::SIGNING_KEY_LEN,
        SLH_DSA_SHA2_256F.signing_key_len()
    );
    assert_eq!(
        slh_dsa_sha2_256f::SIGNATURE_LEN,
        SLH_DSA_SHA2_256F.signature_len()
    );

    assert_eq!(
        slh_dsa_shake_256f::VERIFYING_KEY_LEN,
        SLH_DSA_SHAKE_256F.verifying_key_len()
    );
    assert_eq!(
        slh_dsa_shake_256f::SIGNING_KEY_LEN,
        SLH_DSA_SHAKE_256F.signing_key_len()
    );
    assert_eq!(
        slh_dsa_shake_256f::SIGNATURE_LEN,
        SLH_DSA_SHAKE_256F.signature_len()
    );
}

/// Each row of Table 2: the SHA2 and SHAKE sets, then n, h, d, h′, a, k, m,
/// pk bytes and sig bytes.
const TABLE_2: [(Params, Params, [usize; 9]); 6] = [
    (
        SLH_DSA_SHA2_128S,
        SLH_DSA_SHAKE_128S,
        [16, 63, 7, 9, 12, 14, 30, 32, 7_856],
    ),
    (
        SLH_DSA_SHA2_128F,
        SLH_DSA_SHAKE_128F,
        [16, 66, 22, 3, 6, 33, 34, 32, 17_088],
    ),
    (
        SLH_DSA_SHA2_192S,
        SLH_DSA_SHAKE_192S,
        [24, 63, 7, 9, 14, 17, 39, 48, 16_224],
    ),
    (
        SLH_DSA_SHA2_192F,
        SLH_DSA_SHAKE_192F,
        [24, 66, 22, 3, 8, 33, 42, 48, 35_664],
    ),
    (
        SLH_DSA_SHA2_256S,
        SLH_DSA_SHAKE_256S,
        [32, 64, 8, 8, 14, 22, 47, 64, 29_792],
    ),
    (
        SLH_DSA_SHA2_256F,
        SLH_DSA_SHAKE_256F,
        [32, 68, 17, 4, 9, 35, 49, 64, 49_856],
    ),
];

#[test]
fn parameters_match_fips_205_table_2() {
    for (sha2, shake, [n, h, d, hp, a, k, m, pk, sig]) in TABLE_2 {
        assert_eq!(sha2.family, Family::Sha2);
        assert_eq!(shake.family, Family::Shake);
        for p in [sha2, shake] {
            assert_eq!(
                [
                    p.n,
                    p.h,
                    p.d,
                    p.hp(),
                    p.a,
                    p.k,
                    p.m(),
                    p.verifying_key_len(),
                    p.signature_len()
                ],
                [n, h, d, hp, a, k, m, pk, sig]
            );
            // h is a multiple of d, and the signing key is twice the public key
            assert_eq!(p.hp() * p.d, p.h);
            assert_eq!(p.signing_key_len(), 2 * pk);
        }
    }
}

#[test]
fn wots_lengths_match_equations_5_1_to_5_4() {
    assert_eq!(W, 16);
    for (p, _, _) in TABLE_2 {
        assert_eq!(p.len1(), 2 * p.n);
        assert_eq!(p.len(), 2 * p.n + 3);

        // len2 by Algorithm 1, gen_len2(n, lg w)
        let max_checksum = p.len1() as u32 * (W - 1);
        let mut len2 = 1;
        let mut capacity = W;
        while capacity <= max_checksum {
            len2 += 1;
            capacity *= W;
        }
        assert_eq!(len2, LEN2);
    }
}

#[test]
fn buffers_are_big_enough_for_every_set() {
    for (sha2, _, _) in TABLE_2 {
        let p = sha2;
        assert!(p.n <= MAX_N && p.len() <= MAX_LEN && p.k <= MAX_K && p.m() <= MAX_M);
        // idx_tree fits in 64 bits and every FORS tree index in 32
        assert!(p.h - p.hp() <= 64);
        assert!(((p.k as u64) << p.a) <= u32::MAX as u64);
        // base_2b keeps fewer than b + 8 bits in a u32
        assert!(p.a + 8 <= 32);
    }
}
