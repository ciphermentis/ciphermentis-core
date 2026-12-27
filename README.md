# ciphermentis-core

Four dependency-free `no_std` Rust crates for post-quantum signatures,
key encapsulation, and authenticated encryption.

> **Experimental. Do not use in production.** Independent cryptographic
> review and timing checks on target hardware are pending.
> [Review requirements](docs/testing.md#production-readiness) · [Report a security issue](SECURITY.md)

## Crates

| Crate | Purpose | Standard |
| --- | --- | --- |
| [`cm-mldsa`](crates/cm-mldsa) | Sign and verify messages with ML-DSA | FIPS 204 |
| [`cm-slhdsa`](crates/cm-slhdsa) | Create and verify hash-based signatures with SLH-DSA | FIPS 205 |
| [`cm-mlkem`](crates/cm-mlkem) | Establish a shared secret with ML-KEM | FIPS 203 |
| [`cm-aesgcm`](crates/cm-aesgcm) | Encrypt and authenticate data with AES-GCM | FIPS 197, SP 800-38D |

## Quick start

Use **Rust 1.85+**. From the repository root, build and test all four crates.

```sh
cargo build --workspace --release --locked --offline
cargo test --workspace --release --locked --offline
```

On macOS or Linux, run the [local example](examples/local) to sign a
manifest and encrypt a message using disposable keys.

```sh
cargo run --manifest-path examples/local/Cargo.toml --release --frozen
```

All four crates are on [crates.io](https://crates.io). For example, run
`cargo add cm-aesgcm` in your application to add AES-GCM. Supply a secure
random generator through the crate’s `CryptoRng` trait.

## Guides

- [Integration](docs/integration.md) covers parameter sets, login, key recovery, encrypted messages, and long-term data.
- [Testing](docs/testing.md) covers local checks, CI, nightly runs, the weekly leak check, and test vectors.
- [Research reports](docs/integration.md#research) cover each algorithm and its standard.

## License

Choose [Apache 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT).
[NIST test vectors](NOTICE) retain NIST’s terms.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this work by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.
