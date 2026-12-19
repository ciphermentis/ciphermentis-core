# Local CipherMentis example

This example uses disposable keys and synthetic data on macOS or Linux.
It has its own Cargo workspace with four local path dependencies. The
example needs no network, OpenSSL, external Rust packages or hosted service.
The cryptographic libraries remain experimental.

From the repository root, run

```sh
cargo run --manifest-path examples/local/Cargo.toml --release --frozen
cargo test --manifest-path examples/local/Cargo.toml --release --frozen
```

## What the example does

[One adapter](src/random.rs) implements the four existing `CryptoRng`
traits. It reads exactly the requested number of bytes from the operating
system's `/dev/random` device. An open or read failure stops the operation.
The device may block. See the [Apple kernel random generator](https://support.apple.com/guide/security/seca0c73a75b/web)
and the [Linux random device manual](https://man7.org/linux/man-pages/man4/random.4.html).
Other platforms need their own trusted random source.

[The application](src/main.rs) demonstrates two separate uses.

1. Generate ML-DSA-65 and SLH-DSA-SHA2-192s keys. Sign a public manifest
   with each key, verifying each signature against the expected public key
   before returning it. Check that changing the context or manifest fails.
2. Establish a fresh secret with ML-KEM-768 for one AES-256-GCM operation.
   Demonstrate that the wrong associated data leaves the buffer encrypted.
   Authenticate the correct header and ciphertext before reading plaintext.

The tests also check a wrong verifying key and a failed random device.
The application keeps the keys in one process and prints no key material.

## Workflow tests

The [scenarios](src/scenarios) compile only in the test build. They model
application decisions that the four primitive libraries leave to the caller.

| Workflow | What the tests check |
| --- | --- |
| Login | Bind the attempt to the account, service, context and registered key. Reject expired challenges and consume a valid proof once across four concurrent requests. |
| Backup and recovery | Wrap both private seeds under a separate AES key. Check the account and version, modified records and a wrong wrapping key. Use restored keys for an earlier ciphertext and a new signature. |
| Release manifest | Require both ML-DSA and SLH-DSA signatures over identical bytes. Reject missing signatures and mixed releases. |
| Ordered messages | Serialize the [ordered record format](../../docs/integration.md#payload-management). Check the 4,450-byte overhead, payloads from empty to 1 MiB, malformed lengths, wrong keys, changed fields, failed authentication and retries. |
| Delivery state | Reject zero, duplicates and stale records, restore the sequence number from bytes, and exercise concurrent delivery and the last possible sequence number. |

Run `sh scripts/test-scenarios.sh 10` from the repository root to run the
library tests once and the application tests ten times. Each round starts
a new process with fresh keys. The script stops at the first failed command.
For one focused check, use a test name filter, for example

```sh
cargo test --manifest-path examples/local/Cargo.toml --release --frozen scenarios::payload
```

## Limits

Both ends use CipherMentis code. A successful round trip establishes local
agreement. Keep the NIST test vectors for an independent source of expected
bytes. Test fixtures supply trusted registrations, a simulated clock and
in-memory state. The 1 MiB cap is specific to the tests. Durable storage,
crash recovery, multi-host coordination and network transport remain
outside the example. The [repository
guide](../../docs/testing.md#production-readiness) covers the review and
deployment work still required.
