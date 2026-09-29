# 0004: Upstream bytes are Tainted; only verification and release move them on

**Status:** Accepted · **Date:** 2026-09-26

## Context

The most important invariants in sluis are simple to state: **nothing is stored unless its hash has been verified, and nothing is served downstream unless it has been released.** A code review can miss a path that violates them; a type system can't. [mvl-rust](https://github.com/mvl-lang/mvl-rust) offers compile-time checks for exactly this kind of property, as Rust attributes checked by `cargo mvl`.

## Decision

sluis uses the mvl-rust tools as a build gate (`cargo mvl check` in CI):

| Tool | Rule in sluis |
|---|---|
| **rust-limit** | No `unsafe`, no `dyn`, no explicit lifetimes beyond `'static`/`'_`. Storage is `enum Backend { Fs, S3 }`; the clock is a generic parameter, not a trait object. Whole-file and attribute-free — nothing to opt in per function, it runs on everything. |
| **rust-total** | Every parser of untrusted input (index files, packuments, simple API pages, go module paths, lockfiles, URLs, HTTP requests) is `#[mvl::total]`: it returns an error on hostile input and never panics. The server faces the public internet (ADR-0007). |
| **rust-refine** | Preconditions such as "a SHA-256 digest is 32 bytes" and "a cache path has no `..` segment" are declared with `#[mvl::requires]` and proven where possible. |
| **rust-effect** | Policy evaluation (the baseline in layer 2, team rules in layer 3) declares no effects (`#[mvl::effect()]`): no network, file system or clock. The current time is passed in as a value. Network, file-system and clock effects are declared at the edges only. |
| **rust-ifc** | Three labels, one per layer boundary (ADR-0003). Bytes received from upstream or from another sluis are **`Tainted`**. Only hash verification may relabel them to **`Verified`**: `#[mvl::relabel(from = "Tainted", to = "Verified", audit)]`. Only the quarantine release decision may relabel `Verified` to **`Released`**. The stores accept only `Verified`; the downstream serve path accepts only `Released`. Serving unverified or unreleased bytes is a compile-time violation. Snapshots and fact records follow the same pattern: `Tainted` until their Ed25519 signature is checked. |

The table is in dependency order, matching the order `cargo mvl check`
itself runs the five tools internally: `rust-limit` isn't a peer of the
other four, it's their precondition. It has no attribute to opt in with
because it doesn't check a property of annotated code — it checks that the
code is inside the subset the other four tools' proofs assume they're
reasoning about (no `unsafe`, no `dyn Trait`, no non-`'static`/`'_`
explicit lifetimes). If `rust-limit` hasn't already passed, a pass from
`rust-total`/`rust-refine`/`rust-effect`/`rust-ifc` isn't meaningful
evidence. Running `cargo mvl check` (as `make mvl-check` does) is sufficient
— it sequences them correctly on its own; this only matters if a tool is
ever invoked standalone (`cargo mvl total ...`), where `rust-limit` must be
run first and separately.

**One boundary module.** `http/tls.rs` in `sluis-core` wraps rustls, which uses trait objects internally. Every other module calls its safe, concrete wrappers. Because the module's own code writes no `dyn`, it passes `rust-limit` as it stands; should it ever need an exemption, that exemption is made explicit in the Makefile.

`#![forbid(unsafe_code)]` applies crate-wide.

## Consequences

- The core security claims ("nothing unverified is stored, nothing unreleased is served") become machine-checked evidence, suitable as AAE evidence.
- mvl-rust v1 recognizes syntactically local facts only (no call graph, no dataflow). Relabeling must therefore stay explicit and local, which is good practice anyway.
- mvl-rust is a git dependency on a repo we control; its version is pinned in `Cargo.lock`.
