# 0001: Minimal dependencies; rustls with ring, webpki-roots, mvl; everything else in-tree

**Status:** Accepted · **Date:** 2026-09-26

## Context

sluis exists to reduce the risk of third-party code. A supply chain proxy that itself pulls in a large transitive dependency tree would undercut its own purpose and make it a high-value target: compromise one of its dependencies and every build in the organization is exposed.

Generating code has become cheap. Much of what a proxy needs (an HTTP/1.1 server and client for plain GET traffic, S3 request signing, string rewriting of registry URLs) is a few hundred lines that can be written, audited once and owned. Cryptography and TLS are the exception: hand-written crypto is never acceptable.

## Decision

Direct runtime dependencies are limited to:

| Crate | Purpose | Note |
|---|---|---|
| `rustls` | TLS 1.2/1.3, server and client, mTLS | Built with the **`ring`** crypto provider, not the default `aws-lc-rs` (maintained by AWS, C/CMake build). |
| `ring` | SHA-256 for content addressing, SHA-512 for npm integrity, HMAC-SHA256 for S3 SigV4, Ed25519 for signed snapshots | Already pulled in by rustls. |
| `webpki-roots` | Mozilla's root store, compiled in, for upstream TLS | No dependency on the OS trust store. |
| `mvl` (from [mvl-rust](https://github.com/mvl-lang/mvl-rust)) | Attribute facade and IFC types (`Tainted`, labels) | Git dependency; not on crates.io. The one dependency that bypasses sluis (`replace-with` only covers crates-io): no quarantine, cache, offline mode, kill switch or audit recall, and integrity rests on the commit hash. Its transitive crates.io dependencies do go through sluis. Way out: publish on crates.io ([mvl-rust#123](https://github.com/mvl-lang/mvl-rust/issues/123)), then drop `allow-git` in `deny.toml` and the `[[allow_source]]` entries in `sluis-policy.toml` (#25). |
| `db-core` (row and column tables, from [t-rust-db/db-core](https://github.com/t-rust-db/db-core)) | The server's derived query index (ADR-0019); every process's log tables, local or in S3 (ADR-0023) | The row index is server only, never on a proxy; the log tables are in every binary. Pinned by tag, `default-features = false`, bringing only `memmap2`. Qualifies because it is a pure-Rust row table with one writer, used for the same jobs in FRANK; the index is rebuilt from signed files and never decides a release, so a flaw in it misleads a report, not the gate. Admitted once spike 007 confirms its dependency tree (no async runtime, no C build, no TLS or arrow/parquet stack). |

Everything else is written in-tree:

- **HTTP/1.1** server and client on `std` threads, no async runtime. Registry protocols are GET-heavy, and a thread per connection is sufficient at team scale. Chunked transfer encoding, keep-alive and request limits must be handled and tested explicitly.
- **S3** access through hand-written SigV4 signing over the in-tree HTTP client, tested against Garage.
- **Registry URL rewriting** (npm `dist.tarball`, PyPI file URLs, cargo `config.json`) as host replacement on the raw bytes, without a JSON parser.
- **Configuration** as a small, explicit format parsed in-tree.

Dev-dependencies (property testing, test fixtures) are allowed but go through the same review.

Every dependency is audited with `cargo-deny` (licences, advisories, sources) and `cargo-vet`. Adding a runtime dependency requires a new ADR.

## Consequences

- The in-tree HTTP code is ours to maintain and harden: request smuggling, header limits, slow clients. The server faces the public internet (ADR-0007), so this is a requirement from the first line, with a fuzz target per parser.
- No async runtime means a hard ceiling on concurrent connections per process. That's acceptable for a downstream and for an organization's server at first; if the server needs more, that is a later ADR.
- The audit scope includes build-time dependencies, not only what ends up in the binary: ring's build pulls in `cc`, `shlex` and `find-msvc-tools` to compile C and assembly (spike 001, finding 10).
- rustls uses trait objects internally. Our TLS glue lives in one boundary module (`src/tls/`) that is explicitly exempt from the `rust-limit` "no `dyn`" rule; see ADR-0004.
