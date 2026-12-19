# Reporting a security issue

Use this process to report a security concern about `cm-aesgcm`,
`cm-mldsa`, `cm-mlkem` or `cm-slhdsa`.

## Report privately

Use a known private contact for a maintainer or the **Report a vulnerability**
button on the [repository advisories page](https://github.com/ciphermentis/ciphermentis-core/security/advisories)
when available. If neither option is available,
[open an issue](https://github.com/ciphermentis/ciphermentis-core/issues/new)
with only this request.

> Please provide a private contact for a security report.

Keep technical details out of public issues, pull requests and CI logs.
Send technical details only through a private channel.
Never send real keys, credentials or customer data, even privately.

## What to send privately

- The crate name, version or commit, and relevant parameter set.
- The Rust version, target, build profile and any relevant compiler options.
- Expected and observed behavior, potential impact and a minimal example
  using synthetic inputs if one is available.
- A private way to reach you and whether you want public credit.

## Affected versions

All four crates are [experimental](docs/testing.md#production-readiness).
Reports about the current `main` branch are welcome. Once releases start,
security fixes will target the latest 0.x minor line of each affected crate.
Older versions have no guaranteed backports.
