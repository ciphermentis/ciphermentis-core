# Test data

NIST's own test files, unmodified. The Rust tests read them directly; there is
no conversion step.

| File | Used by | SHA-256 |
|------|---------|---------|
| `ML-KEM-keyGen-FIPS203.json` | `tests/ml_kem_*.rs` | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `ML-KEM-encapDecap-FIPS203.json` | `tests/ml_kem_*.rs` | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |
| `ML-KEM-encapDecap-FIPS203-tr1.json` | `tests/ml_kem_*.rs` | `d27b2713e9080430de259dc7dead23cdbec7debf392f09c0d032d444fe94c87f` |
| `SHA3_256ShortMsg.rsp` | `tests/unit/sha3.rs` | `e75b1ded16e9862eaaef9ad9b89402b9832f86fe818292634b2e54dc6b3540ff` |
| `SHA3_512ShortMsg.rsp` | `tests/unit/sha3.rs` | `f73a39d8091d58c9225cfad8e6d8cfa3e8d67532c7029bf376baef0d0d86d5b6` |
| `SHAKE128ShortMsg.rsp` | `tests/unit/sha3.rs` | `c7384e3f84247d90e6b0af9ac618a968bb65f5dcbe9c2ee7e8a66475c551764b` |
| `SHAKE256ShortMsg.rsp` | `tests/unit/sha3.rs` | `a21dd9180a0f0139fa8d4056919f8194ddaca2f36dc5aafa70723682099d64f5` |
| `SHAKE128VariableOut.rsp` | `tests/unit/sha3.rs` | `56ac04dd47c8063bdd08fd7744aef55c22c22946d722012460703bcae0b2583f` |
| `SHAKE256VariableOut.rsp` | `tests/unit/sha3.rs` | `90fb72336900b22284477b76d0868fc2822ae42a114079c6c8a7fbda12eb52ca` |

Check them with `shasum -a 256 tests/data/*.json tests/data/*.rsp`.

## Where they come from

**ML-KEM (FIPS 203).** NIST's ACVP server repository at commit
[`c719d09`](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files)
(release v1.1.0.44, 1 December 2026), file
`gen-val/json-files/<name>/internalProjection.json`, where `<name>` is
`ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203` or
`ML-KEM-encapDecap-FIPS203-tr1`. Each file is saved here under its folder's
name.

`FIPS203-tr1` is NIST's newer test revision for encapsulation and
decapsulation, against the same standard. The tests use both revisions.

Per parameter set:

| Tests | `encapDecap-FIPS203` | `encapDecap-FIPS203-tr1` |
|-------|---------------------:|-------------------------:|
| Encapsulation (ek and m in; c and k out) | 25 | 25 |
| Decapsulation, including modified ciphertexts that expect the implicit-rejection secret | 10 | 42 |
| Encapsulation-key check, including keys that must be rejected | 10 | 10 |
| Decapsulation-key check, including keys that must be rejected | 10 | 10 |

`ML-KEM-keyGen-FIPS203` has 25 key-generation tests per set (d and z in; ek
and dk out).

The `tr1` decapsulation tests add NIST's "decrypt pass decapsulation fail" and
"m' mismatch" cases. Per set, 15 give the key as the seeds d and z, which the
tests expand with key generation, and 27 give the expanded key.

In all: 501 ML-KEM tests (75 + 165 + 261 across the three files).

**SHA-3 and SHAKE (FIPS 202).** NIST's CAVP byte-oriented test vectors:

- <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha-3bytetestvectors.zip>
  (the two `SHA3_*ShortMsg.rsp` files)
- <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/shakebytetestvectors.zip>
  (the four `SHAKE*.rsp` files)
