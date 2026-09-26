# 0004: Upstream bytes are Tainted; only hash verification makes them Verified

**Status:** Accepted · **Date:** 2026-09-26

## Context

The most important invariant in sluis is simple to state: **nothing is served or cached unless its hash has been verified.** A code review can miss a path that violates it; a type system can't. [mvl-rust](https://github.com/mvl-lang/mvl-rust) offers compile-time checks for exactly this kind of property, as Rust attributes checked by `cargo mvl`.

## Decision

sluis uses the mvl-rust tools as a build gate (`cargo mvl check` in CI):

| Tool | Rule in sluis |
|---|---|
| **rust-ifc** | Bytes received from upstream or from another sluis are wrapped as `Tainted`. Exactly one function family may relabel them, the hash verification, declared with `#[mvl::relabel(from = "Tainted", to = "Verified", audit)]`. The cache `put` and the serve path accept only `Verified` bytes. Serving unverified bytes is a compile-time violation. Snapshots and fact sidecars follow the same pattern: `Tainted` until their Ed25519 signature is checked. |
| **rust-effect** | Policy evaluation declares no effects (`#[mvl::effect()]`): no network, file system or clock. The current time is passed in as a value. Network, file-system and clock effects are declared at the edges only. |
| **rust-total** | Every parser of untrusted input (index files, packuments, simple API pages, go module paths, URLs, HTTP requests) is `#[mvl::total]`: it returns an error on hostile input and never panics. |
| **rust-refine** | Preconditions such as "a SHA-256 digest is 32 bytes" and "a cache path has no `..` segment" are declared with `#[mvl::requires]` and proven where possible. |
| **rust-limit** | No `unsafe`, no `dyn`, no explicit lifetimes beyond `'static`/`'_`. Storage is `enum Backend { Fs, S3 }`; the clock is a generic parameter, not a trait object. |

**One boundary module.** `src/tls/` wraps rustls, which uses trait objects internally. It is the only module exempt from `rust-limit`, and the exemption is explicit in the Makefile. Every other module calls its safe, concrete wrapper functions.

`#![forbid(unsafe_code)]` applies crate-wide.

## Consequences

- The core security claim ("nothing unverified is served") becomes machine-checked evidence, suitable as AAE evidence.
- mvl-rust v1 recognizes syntactically local facts only (no call graph, no dataflow). The IFC design must therefore keep relabeling explicit and local, which is good practice anyway.
- mvl-rust is a git dependency on a repo we control; its version is pinned in `Cargo.lock`.
