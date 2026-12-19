# Test data

This manifest describes the full repository. The package omits the large
vector suites and their input files.

NIST's own test files, unmodified. The Rust tests read them directly; there is
no conversion step. The files are read at run time rather than built into the
test binaries; each test binary parses each file it uses once.

| File | Used by | SHA-256 |
|------|---------|---------|
| `gcmEncryptExtIV128.rsp` | `tests/vectors.rs` | `30156236f768b0d81e58a3e5bd3bd79ce294cf9ef0ba0a84cf7b869c89ebd9fd` |
| `gcmEncryptExtIV192.rsp` | `tests/vectors.rs` | `86827942bf67d1c67f34532bd057adf0a41cd911396a36023d9033f89fc6f571` |
| `gcmEncryptExtIV256.rsp` | `tests/vectors.rs` | `4448b4998c3f58cd9f5542ddf7c573189a721ff3d3ac24cd5177bb4910a787f8` |
| `gcmDecrypt128.rsp` | `tests/vectors.rs` | `0d1f98d0c9e176ede1f3e85484dd13de92c3436ca97df378ec3481e04c19a732` |
| `gcmDecrypt192.rsp` | `tests/vectors.rs` | `ca65640844441d58828e29bff87b7ec4571ef6778f4c331fc06697264edb2ffd` |
| `gcmDecrypt256.rsp` | `tests/vectors.rs` | `ed318735a517d5a85c82d2846c23dcf56e57a352fb0f0a163d9e7617a7bd12ad` |
| `ACVP-AES-ECB-1.0.json` | `tests/unit/aes.rs` | `a804bbe1b4efbb775ec5a365245739ffaedad50f43d91b07ede26733e0f3b256` |

Check them with `shasum -a 256 tests/data/*.rsp tests/data/*.json`.

## Where they come from

**AES-GCM (SP 800-38D).** NIST's CAVP test vectors for GCM:
<https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip>
(all six files in the zip). They use Windows line endings, which the tests'
reader accepts.

Each file holds 7,875 tests: every combination of three IV lengths (8, 96
and 1,024 bits), seven tag lengths (32 to 128 bits), and five lengths each
of plaintext and associated data, with 15 tests per combination. This crate
supports only 96-bit IVs and 128-bit tags, so the tests use the 375 tests
per file with `IVlen = 96` and `Taglen = 128` and skip the rest. Those cover
messages of 0, 104, 128, 256 and 408 bits and associated data of 0, 128,
160, 384 and 720 bits.

| Tests run | AES-128 | AES-192 | AES-256 |
|-----------|--------:|--------:|--------:|
| Encryption: ciphertext and tag must match, then decrypt back | 375 | 375 | 375 |
| Decryption: plaintext must match | 179 | 185 | 184 |
| Decryption: marked `FAIL`, must be rejected with the buffer unchanged | 196 | 190 | 191 |

In all: 2,250 GCM tests run, and 45,000 with other IV or tag lengths are
skipped.

NIST's ACVP server repository also has an AES-GCM file, but it holds only
four groups of 15 tests, all with 128-bit keys, and the two with 96-bit IVs
and 128-bit tags have an empty message. The CAVP files cover all three key
sizes and non-empty messages.

**AES (FIPS 197).** NIST's ACVP server repository at commit
[`c719d09`](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files)
(release v1.1.0.44, 1 December 2026), file
`gen-val/json-files/ACVP-AES-ECB-1.0/internalProjection.json`, saved here
under its folder's name. GCM uses only the forward cipher, so each test,
in either direction, is run as an encryption of its plaintext.

| Tests run | AES-128 | AES-192 | AES-256 |
|-----------|--------:|--------:|--------:|
| Known answers (GFSbox, KeySbox, VarTxt, VarKey), both directions | 568 | 700 | 810 |
| Multi-block messages, both directions, one block at a time | 20 | 20 | 20 |
| Monte Carlo: **skipped** | 2 | 2 | 2 |

In all: 2,138 AES tests run. The six Monte Carlo tests, which chain 100,000
encryptions each, are skipped.

The S-box, GHASH multiplication and FIPS 197's worked examples are checked by
unit tests against their definitions, with no data file.
