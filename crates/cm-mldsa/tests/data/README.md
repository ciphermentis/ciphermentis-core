# Test data

This manifest describes the full repository. The package omits the large
vector suites and their input files.

NIST's own test files, unmodified, plus one file of signatures made with
OpenSSL for a case NIST's files don't cover. The Rust tests read them
directly; there is no conversion step. The JSON files are read at run time
rather than built into the test binaries, because
`ML-DSA-sigGen-FIPS204-tr1.json` alone is 18 MB.

| File | Used by | SHA-256 |
|------|---------|---------|
| `ML-DSA-keyGen-FIPS204.json` | `tests/vectors.rs` | `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c` |
| `ML-DSA-sigGen-FIPS204.json` | `tests/vectors.rs`, `tests/internal_vectors.rs` | `ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6` |
| `ML-DSA-sigGen-FIPS204-tr1.json` | `tests/vectors.rs`, `tests/internal_vectors.rs` | `b2dc5c6a0659c5550385be95a711fbf324e42707dfc9dd7e048c0c322ad5421e` |
| `ML-DSA-sigVer-FIPS204.json` | `tests/vectors.rs`, `tests/internal_vectors.rs` | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` |
| `ML-DSA-empty-message.json` (OpenSSL) | `tests/vectors.rs` | `c0d4dafc450411f4f4ff31ec5a25fe1592df87e3263c30cc10b773d1fe6abf4a` |
| `SHAKE128ShortMsg.rsp` | `tests/unit/sha3.rs` | `c7384e3f84247d90e6b0af9ac618a968bb65f5dcbe9c2ee7e8a66475c551764b` |
| `SHAKE256ShortMsg.rsp` | `tests/unit/sha3.rs` | `a21dd9180a0f0139fa8d4056919f8194ddaca2f36dc5aafa70723682099d64f5` |
| `SHAKE128VariableOut.rsp` | `tests/unit/sha3.rs` | `56ac04dd47c8063bdd08fd7744aef55c22c22946d722012460703bcae0b2583f` |
| `SHAKE256VariableOut.rsp` | `tests/unit/sha3.rs` | `90fb72336900b22284477b76d0868fc2822ae42a114079c6c8a7fbda12eb52ca` |

Check them with `shasum -a 256 tests/data/*.json tests/data/*.rsp`.

## Where they come from

**ML-DSA (FIPS 204).** NIST's ACVP server repository at commit
[`c719d09`](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files)
(release v1.1.0.44, 1 December 2026), file
`gen-val/json-files/<name>/internalProjection.json`, where `<name>` is
`ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigGen-FIPS204-tr1`
or `ML-DSA-sigVer-FIPS204`. Each file is saved here under its folder's name.

`FIPS204-tr1` is NIST's newer test revision for signing, against the same
standard. Each of its tests gives the key both as the 32-byte seed ξ and as the
expanded signing key; the tests check that the seed makes the same keys, then
sign. The tests use both revisions.

Per parameter set:

| Tests | `keyGen` | `sigGen-FIPS204` | `sigGen-FIPS204-tr1` | `sigVer` |
|-------|---------:|-----------------:|---------------------:|---------:|
| Key generation (ξ in; pk and sk out) | 25 | | | |
| Pure ML-DSA, public API: deterministic and hedged signing | | 30 | 60 | |
| Internal interface (M′ or μ given directly), in `tests/internal_vectors.rs` | | 60 | 120 | |
| Pure ML-DSA, public API: verification | | | | 15 |
| Internal interface verification, in `tests/internal_vectors.rs` | | | | 30 |
| HashML-DSA: **skipped**, not implemented | | 30 | 60 | 15 |

Each verification group holds valid signatures plus NIST's "modified message"
and "modified signature" cases (commitment, z and hint), which must be
rejected.

In all: 1020 ML-DSA tests run (75 + 270 + 540 + 135 across the four files),
and 315 HashML-DSA tests are skipped.

**Empty-message signatures.** None of NIST's ML-DSA tests signs an empty
message (the shortest message is 1 byte), so `ML-DSA-empty-message.json` holds
six signatures on an empty message made with OpenSSL 4.0.3's command-line tool
(version 3.5's cannot sign an empty message). Each parameter set has two:

- deterministic, with an empty context, from the seed ξ = `00 01 … 1f`;
- hedged with rnd = `40 41 … 5f` and the 255-byte context `00 01 … fe`, from
  the seed ξ = `20 21 … 3f`. Here tr ‖ M′ spans three SHAKE256 blocks.

Each key comes from `openssl genpkey -algorithm ML-DSA-65 -pkeyopt hexseed:<ξ>`
(with the set's own name), and each signature from
`openssl pkeyutl -sign -rawin -inkey <key> -in <empty file>` with
`-pkeyopt deterministic:1` or `-pkeyopt hextest-entropy:<rnd>`, plus
`-pkeyopt hexcontext-string:<context>` when the context is not empty. OpenSSL
also verified each signature. The file uses the same layout as NIST's, so the
tests read it the same way, and they check that the seed and rnd give exactly
these signatures.

**SHAKE (FIPS 202).** NIST's CAVP byte-oriented test vectors:
<https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/shakebytetestvectors.zip>
(the four `SHAKE*.rsp` files).
