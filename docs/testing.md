# Testing and verification

Run commands from the repository root with Rust 1.85 or newer.

- [Local checks](#local-checks)
- [Continuous integration](#continuous-integration) and [nightly checks on macOS](#nightly-checks-on-macos)
- [Weekly leak check](#weekly-leak-check)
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
test and build dependencies. The second compares the files of the parameter
sets, allowing for different titles, names and sizes.

Run the main checks locally with stable Rust, Clippy and rustfmt installed.

```sh
cargo fmt --all -- --check
cargo fmt --manifest-path examples/local/Cargo.toml -- --check
rustfmt --edition 2024 --check crates/*/tests/common/vectors.rs crates/*/src/api.rs crates/*/src/checked.rs crates/*/src/seed.rs scripts/leak-check/src/*.rs
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo clippy --manifest-path examples/local/Cargo.toml --all-targets --frozen -- -D warnings
cargo clippy --manifest-path scripts/leak-check/Cargo.toml --all-targets --frozen -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --locked --offline
cargo test --workspace --locked --offline
cargo test --manifest-path scripts/leak-check/Cargo.toml --release --frozen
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

### Weekly leak check

An attacker may be able to measure how long an operation takes or which memory
addresses it uses. Neither should reveal a secret. The source avoids jumps and
addresses that depend on secrets, but the compiler can add them. A new Rust
version can do that to unchanged source.

The [weekly workflow](../.github/workflows/weekly.yml) looks for them in the
compiled code for x86-64, ARM64, RISC-V (RV32IM) and Cortex-M0. The last two
have no conditional move instruction, so compilers add jumps there more often.

The workflow requests a run on Mondays at 02:47 Manila time (Sundays at
18:47 UTC) on the default branch, and also runs on pull requests that change
the source of a crate. It uses stable Rust at five optimization levels and
with fat LTO. GitHub [turns off scheduled workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)
in a public repository after 60 days without activity, so look for a recent
run before each release.

The [test program](../scripts/leak-check/src/main.rs) marks keys, messages
and random bytes as secret. On x86-64 and ARM64, [Valgrind](https://valgrind.org)
follows the marks and reports each jump and memory address that depends on
them. For the two chips, a [simulator](../scripts/leak-check/src/check/simulator/mod.rs)
does the same. On RISC-V, it also reports each division of or by a secret,
because its duration can depend on the numbers. Any place in the crates
outside the [list of harmless ones](../scripts/leak-check/src/check/allowed.rs)
fails the check. Every run also contains a leak on purpose and fails if it is
missed.

The check has two parts.

| Command | Code for | Needs |
| --- | --- | --- |
| `sh scripts/check-leaks.sh computer` | x86-64 or ARM64, whichever the computer has | Linux and Valgrind |
| `sh scripts/check-leaks.sh chips` | RISC-V and Cortex-M0 | `addr2line` from GNU Binutils, and the Rust targets `riscv32im-unknown-none-elf` and `thumbv6m-none-eabi` |
| `sh scripts/check-leaks.sh` | Both | All of these |

On macOS, use Docker.

```sh
docker run --rm --volume "$PWD:/src:ro" --workdir /src --env CARGO_TARGET_DIR=/tmp/target rust:1 \
    sh -c 'apt-get update && apt-get install --yes valgrind &&
        rustup target add riscv32im-unknown-none-elf thumbv6m-none-eabi &&
        sh scripts/check-leaks.sh'
```

A failure names the source line. When the compiler has merged the code of
several lines, it says "after" and names the last line before the jump. If an
attacker may know the value there, add the line to the list and give the
reason. Otherwise hide the value from the compiler, as `hide_mask` does in
[`field.rs`](../crates/cm-mldsa/src/math/field.rs), and release a new version.

The check has limits.

- Builds for other processors need their own check before each release.
- The simulator follows the instruction manuals. It is not a real chip.
- It covers three of the twelve SLH-DSA sets, which together use every hash
  function. In the simulator, only SHA2-192f signs, because a signature takes
  billions of instructions.
- It covers optimized builds, not debug builds.
- It does not see effects inside the processor, such as instructions that take
  longer for some values, speculative execution or power use.

### Continuous integration coverage

| Check | Coverage |
| --- | --- |
| Release tests | Stable Rust on Linux and macOS (x86-64 and ARM64), and Windows (x86-64 and i686 MSVC) |
| Local application | Kernel randomness, login, recovery, manifest signatures, ordered records and simultaneous requests on macOS and Linux |
| Compatibility | Rust 1.85.0 release tests and stable Rust debug tests on Linux x86-64 |
| WebAssembly runtime | Library unit tests on 32-bit `wasm32-wasip1` using Node.js |
| Cross-builds only | `wasm32v1-none`, `x86_64-pc-windows-gnu`, `thumbv7em-none-eabi` |
| Leak check | Jumps and memory addresses that depend on secrets, in optimized builds for x86-64, ARM64, RISC-V and Cortex-M0 (weekly) |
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
| Target-specific assurance | Independent sign-off covering side-channel behavior and secret handling for each intended CPU, compiler and release configuration. The weekly leak check and the earlier limited timing checks are insufficient. |
| Deployment | Runtime results on the actual targets, stack budgets and a review of the application's random generator, key storage, nonce allocation, replay protection and recovery process. |
| Regulated use | If FIPS validation is required, confirm a [NIST validation certificate](https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules) covering the module and configuration. This project claims no certificate. |
