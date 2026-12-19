# Test data

This manifest describes the full repository. The package omits the large
vector suites and their input files.

NIST's own test files, unmodified. The Rust tests read them directly; there is
no conversion step. The JSON files are read at run time rather than built into
the test binaries, because `SLH-DSA-sigGen-FIPS205.json` alone is 38 MB; each
test binary parses each file once.

| File | Used by | SHA-256 |
|------|---------|---------|
| `SLH-DSA-keyGen-FIPS205.json` | `tests/vectors.rs` | `37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592` |
| `SLH-DSA-keyGen-FIPS205-tr1.json` | `tests/vectors.rs` | `cac3e8dd3df55a47d6c3cf42cb350e0832ce20f4bb7494849bfcc37ac56c6481` |
| `SLH-DSA-sigGen-FIPS205.json` | `tests/vectors.rs`, `tests/internal_vectors.rs` | `88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347` |
| `SLH-DSA-sigVer-FIPS205.json` | `tests/vectors.rs`, `tests/internal_vectors.rs` | `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0` |
| `SHA256ShortMsg.rsp` | `tests/unit/sha2.rs` | `75e1cb83994638481808e225b9eb0c1ebd0c232d952ac42b61abce6363be283c` |
| `SHA256LongMsg.rsp` | `tests/unit/sha2.rs` | `6fac36f37360bcf74ffcf4465c18e30d6d5a04cc90885b901fc3130c16060974` |
| `SHA512ShortMsg.rsp` | `tests/unit/sha2.rs` | `e53a36c03609e5a3e3cc4b6e117a499db7864c23ec825c6cec99503a45f40764` |
| `SHA512LongMsg.rsp` | `tests/unit/sha2.rs` | `b1f3f05d5c209777954d49521d7ea1349447c36a0c52849e044bc397a27dd410` |
| `HMAC.rsp` | `tests/unit/sha2.rs` | `cf27b6ad24fc3d72f8d18f8cee8a2b366302395cc50f5d9e607fbce4e98001eb` |
| `SHAKE256ShortMsg.rsp` | `tests/unit/sha3.rs` | `a21dd9180a0f0139fa8d4056919f8194ddaca2f36dc5aafa70723682099d64f5` |
| `SHAKE256VariableOut.rsp` | `tests/unit/sha3.rs` | `90fb72336900b22284477b76d0868fc2822ae42a114079c6c8a7fbda12eb52ca` |

Check them with `shasum -a 256 tests/data/*.json tests/data/*.rsp`.

## Where they come from

**SLH-DSA (FIPS 205).** NIST's ACVP server repository at commit
[`c719d09`](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files)
(release v1.1.0.44, 1 December 2026), file
`gen-val/json-files/<name>/internalProjection.json`, where `<name>` is
`SLH-DSA-keyGen-FIPS205`, `SLH-DSA-sigGen-FIPS205` or `SLH-DSA-sigVer-FIPS205`,
and `gen-val/json-files/SLH-DSA-keyGen-FIPS205-tr1/InternalProjection.json`
(capital I in that folder). Each file is saved here under its folder's name.

`FIPS205-tr1` is NIST's newer test revision. Besides the twelve FIPS 205 sets,
it covers the six SP 800-230 sets (`SLH-DSA-SHA2-128-24` and so on), which this
crate does not implement. For the FIPS 205 sets its signing and verification
cases are the same kinds as the `FIPS205` revision's, with shorter messages,
so only its small key-generation file is included: the other two are 39 MB
and 32 MB.

Per parameter set:

| Tests | `keyGen` | `keyGen-tr1` | `sigGen` | `sigVer` |
|-------|---------:|-------------:|---------:|---------:|
| Key generation (SK.seed, SK.prf, PK.seed in; PK and SK out) | 10 | 10 | | |
| Pure SLH-DSA, public API: 7 deterministic and 7 hedged | | | 14 | |
| Internal interface (M′ given directly), in `tests/internal_vectors.rs` | | | 14 | |
| Pure SLH-DSA, public API: verification | | | | 14 |
| Internal interface verification, in `tests/internal_vectors.rs` | | | | 14 |
| HashSLH-DSA: **skipped**, not implemented | | | 24 | 14 |

Each verification group holds 2 valid signatures and 2 each of NIST's changed
R, SIG_FORS, SIG_HT and message, and signatures one byte too short or too
long, which must be rejected. The key-generation tests also import each key,
which recomputes PK.root.

In all: 912 SLH-DSA tests run (120 + 120 + 336 + 336 across the four files),
and 456 HashSLH-DSA tests and the 30 key-generation tests for SP 800-230 sets
(five for each of the six sets, all in `keyGen-tr1`) are skipped.

**SHA-2 and HMAC (FIPS 180-4, FIPS 198-1).** NIST's CAVP byte-oriented test
vectors:

- <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip>
  (the four `SHA256*` and `SHA512*` `.rsp` files)
- <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/hmactestvectors.zip>
  (`HMAC.rsp`; the tests use its HMAC-SHA-256 and HMAC-SHA-512 sections,
  `[L=32]` and `[L=64]`)

MGF1 has no NIST test file; a unit test checks it against its definition, and
every SHA2 signing and verification test goes through it.

**SHAKE256 (FIPS 202).** NIST's CAVP byte-oriented test vectors, the same files
`cm-mldsa` and `cm-mlkem` use:
<https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/shakebytetestvectors.zip>
(the two `SHAKE256*.rsp` files).
