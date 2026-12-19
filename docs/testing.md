# Testing and verification

Run commands from the repository root with Rust 1.85 or newer.

- [Local checks](#local-checks)
- [Continuous integration](#continuous-integration) and [nightly checks on macOS](#nightly-checks-on-macos)
- [Test vectors and comparisons](#test-vectors-and-comparisons)
- [Production readiness](#production-readiness)

## Local checks

Run the library tests, then try the [local example](../examples/local) on
macOS or Linux.

```sh
cargo test --workspace --release --locked --offline
cargo run --manifest-path examples/local/Cargo.toml --release --frozen
cargo test --manifest-path examples/local/Cargo.toml --release --frozen
```

Use a POSIX shell to check dependencies and shared implementations.

```sh
sh scripts/check-dependencies.sh
sh scripts/check-parameters.sh
```

The first script checks all target configurations, including optional,
test and build dependencies. The second compares implementations across
parameter sets, allowing for different documentation, names and sizes.

Run the main checks locally with stable Rust, Clippy and rustfmt installed.

```sh
cargo fmt --all -- --check
cargo fmt --manifest-path examples/local/Cargo.toml -- --check
rustfmt --edition 2024 --check crates/*/tests/common/vectors.rs crates/*/src/checked.rs crates/*/src/seed.rs
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo clippy --manifest-path examples/local/Cargo.toml --all-targets --frozen -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --locked --offline
cargo test --workspace --locked --offline
```

To repeat the WASI check on macOS or Linux, use the `wasm32-wasip1` Rust
target and Node.js 22 or newer. The [test runner](../scripts/run-wasi-test.cjs)
uses built-in modules only. Cargo starts it in each crate's directory.

```sh
CARGO_TARGET_WASM32_WASIP1_RUNNER="node ../../scripts/run-wasi-test.cjs" \
    cargo test --workspace --lib --target wasm32-wasip1 --release --frozen
```

Replace `--lib` with `--tests` to include the integration and vector tests.
WASI aborts on panic. The success and error paths run on both targets.
Tests that intentionally panic run only on builds with panic unwinding.

## Continuous integration

The [CI workflow](../.github/workflows/ci.yml) runs on pull requests, pushes
to `main`, version tags beginning with `v` and manual dispatches. It has
read-only repository access and no publishing step.

The [nightly workflow](../.github/workflows/nightly.yml) requests a run at
02:17 Manila time (18:17 UTC) on the default branch. It runs the library
suite once and repeats the [application scenarios](../examples/local/README.md#workflow-tests)
ten times with fresh keys. Both workflows report failures without editing
or publishing the source. To reproduce the nightly run on Linux or macOS,
use `sh scripts/test-scenarios.sh 10`. Omit the number for one round.

### Nightly checks on macOS

The [local scheduler](../scripts/nightly-macos.sh) runs the same checks at
02:17 in the Mac's local time zone while the user is logged in. It uses
the current checkout, including uncommitted code. Use a trusted checkout
and uninstall the job before moving the directory or switching to untrusted
code. Installation is per user. Run the following from the repository root.

| Action | Command |
| --- | --- |
| Install the schedule | `sh scripts/nightly-macos.sh install` |
| View state and latest output | `sh scripts/nightly-macos.sh status` |
| Stop and remove the schedule | `sh scripts/nightly-macos.sh uninstall` |

The job uses the installed stable Rust toolchain and writes build files
under `target/nightly`. Check `~/Library/Logs/com.ciphermentis.core.tests/`
for `latest.log`, the most recent failed run in `last-failure.log` if any,
and launch errors. Uninstalling preserves those logs. A failure stops the
test run for inspection. Reproduce it with the named test before making
a correction and rerun the full suite after the change.

### Continuous integration coverage

| Check | Coverage |
| --- | --- |
| Release tests | Stable Rust on Linux and macOS (x86-64 and ARM64), and Windows (x86-64 and i686 MSVC) |
| Local application | Kernel randomness, login, recovery, manifest signatures, ordered records and simultaneous requests on macOS and Linux |
| Compatibility | Rust 1.85.0 release tests and stable Rust debug tests on Linux x86-64 |
| WebAssembly runtime | Library unit tests on 32-bit `wasm32-wasip1` using Node.js |
| Cross-builds only | `wasm32v1-none`, `x86_64-pc-windows-gnu`, `thumbv7em-none-eabi` |
| Source checks | Formatting, Clippy, private and public rustdoc, fixture hashes and shared source consistency |
| Distribution | Build and test unpacked archives, check size and bundled notices, and log SHA-256 checksums |

## Test vectors and comparisons

The workspace tests read NIST’s ACVP and CAVP files directly. Each crate’s
fixture list links to the sources and records the SHA-256 hashes.

| Fixtures | Cases | Coverage |
| --- | ---: | --- |
| [ML-KEM](../crates/cm-mlkem/tests/data/README.md) | 501 | Includes exact implicit-rejection outputs |
| [ML-DSA](../crates/cm-mldsa/tests/data/README.md) | 1,020 | Key generation, signing and verification |
| [SLH-DSA](../crates/cm-slhdsa/tests/data/README.md) | 912 | Key generation, signing and verification across all twelve parameter sets |
| [AES](../crates/cm-aesgcm/tests/data/README.md) | 2,138 | Block cipher tests for all three key sizes |
| [AES-GCM](../crates/cm-aesgcm/tests/data/README.md) | 2,250 | All three key sizes, 96-bit nonces, 128-bit tags and 577 altered inputs |

Both signature suites exercise the public and internal interfaces. They skip
315 HashML-DSA and 456 HashSLH-DSA cases. ML-KEM encapsulation and
decapsulation, ML-DSA signing and SLH-DSA key generation use both the original
and `-tr1` vectors for FIPS 203, 204 and 205 respectively.

Other checks cover

- SHA-256, SHA-512, HMAC, SHA-3 and SHAKE using NIST CAVP vectors.
- Six empty-message ML-DSA signatures from OpenSSL 4.0.3.
- Invalid lengths, keys, signatures and contexts, random generator failures,
  and the signing attempt limit.
- AES-GCM buffer preservation on tag failure and counter carries against
  Apple CryptoKit reference tags at 4,064, 4,065, 1,048,544 and 1,048,545 bytes.

Package archives include public API tests, unit tests and smaller fixtures.
The large AES-GCM and signature vector suites run only from the repository.

### Historical OpenSSL comparisons

These separate runs compared outputs byte for byte. All comparisons matched.

| Run | Random cases | Comparisons | Coverage |
| --- | ---: | ---: | --- |
| OpenSSL 3.5.9 and 4.0.3 for empty messages | 3,000 | 16,500 | Keys from seeds, both signing modes, encapsulation and implicit rejection |
| OpenSSL 4.0.3 after the signing attempt limit | 1,200 | 16,200 | Added rejection of altered signatures and wrong contexts |
| SLH-DSA with OpenSSL 4.0.3 | 330 | 5,280 | All twelve sets, keys from seeds, both signing modes, messages up to 70 KB, altered signatures and wrong contexts |
| AES-GCM with OpenSSL 4.0.3 | 900 | 6,888 | All three key sizes, messages up to 400 KB, altered ciphertexts, associated data and tags |

## Production readiness

Do not use these crates to protect production data. The test suite checks
functional behavior. The following reviews are still pending.

| Decision | Evidence still needed |
| --- | --- |
| Independent review | An independent cryptographer's assessment of the release commit, scope, findings and verification of fixes. The earlier self-review does not qualify. |
| Target-specific assurance | Independent sign-off covering side-channel behavior and secret handling for each intended CPU, compiler and release configuration. The earlier limited timing checks are insufficient. |
| Deployment | Runtime results on the actual targets, stack budgets and a review of the application's random generator, key storage, nonce allocation, replay protection and recovery process. |
| Regulated use | If FIPS validation is required, confirm a [NIST validation certificate](https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules) covering the module and configuration. This project claims no certificate. |
