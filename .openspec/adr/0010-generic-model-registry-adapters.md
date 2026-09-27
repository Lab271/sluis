# 0010: A generic artifact model, and one adapter per registry

**Status:** Accepted · **Date:** 2026-09-27

## Context

Every registry sluis serves expresses the same concepts in its own way. The spikes made the pattern concrete:

| Concept | cargo | npm | PyPI (later) | Go (later) |
|---|---|---|---|---|
| Publish time | `pubtime` in the sparse index (spike 003) | `time` map, full packument only (spike 002) | `upload_time` | `Time` in `.info` |
| Native hash | `cksum`, SHA-256 of the `.crate` | `integrity`, SHA-512 | file SHA-256 | `h1:`, over the zip's contents |
| Where the artifact is | `dl` in `config.json` | `dist.tarball`, left unchanged (spike 002) | file URL | `.zip` |
| Lockfile | `Cargo.lock` | `package-lock.json` | `uv.lock` | `go.sum` |
| Install-time code | `build.rs` | lifecycle scripts | build hooks, `.pth` files | none |

If the gates, the quarantine, the artifact record, the delay rule and the lockfile audit were written against each registry's format, every new registry would touch all of them, and every gate would exist four times.

## Decision

**One generic model, and one adapter per registry that translates between that model and the registry's native protocol.**

**The generic model** (`sluis-core`, `model`) holds what every layer above the protocol works with:

- **Artifact identity:** registry, package name, version, and sluis's own SHA-256 of the bytes (spec 001, Req 14).
- **Native hashes** alongside, per ecosystem.
- **Publish time** from upstream metadata, and **first-seen time** recorded by the gate.
- **Facts:** advisories, typosquat score, install-time code, licence (E4, E10).
- **Release state:** quarantined, released, recalled, blocked (ADR-0003), and the IFC labels `Tainted`, `Verified`, `Released` (ADR-0004).
- **Lockfile entries:** name, version, native hash, source, for the audit.

**A registry adapter** (`sluis-core`, `registry/<name>`) is the only code that knows a registry's format. Each adapter provides the same operations:

1. **Parse upstream metadata** into model versions, each with its publish time and native hash.
2. **Render metadata downward** as a view of the released set, in the registry's native format (for the delay rule: without versions still in quarantine, with a new ETag).
3. **Map request paths** to model operations (metadata or artifact) and back to upstream paths.
4. **Verify an artifact** against its native hash.
5. **Parse lockfiles** into model lockfile entries for the audit.
6. **Describe client configuration** for `sluis setup`, as data; the CLI writes it.
7. **Recognize install-time code** in an artifact (from E10).

Adapters are **pure translation**: they parse and render, and perform no network, file-system or clock effects (ADR-0004). Fetching, storing and policy happen in the layers, against the model only.

**Dispatch without `dyn`.** The set of registries is closed and known at compile time, so it's an enum, `Registry { Cargo, Npm, … }`, and each operation is a `match` over it. That fits `rust-limit` (no trait objects) and makes adding a registry a compiler-guided change: every `match` that lacks the new variant fails to compile.

## Structure

The layout follows Rust 2018 module style: a `name.rs` file next to a `name/` directory, **never `mod.rs`**. The two test crates use cargo's convention for multi-file tests, `tests/<target>/main.rs`, which is a crate root rather than a `mod.rs`. The clippy lint `mod_module_files` is set to `deny` in the workspace lints, and `make lint` also fails on any `mod.rs` file.

```
Cargo.toml                    # workspace, and the root package `sluis` (the binary)
src/                          # the sluis binary: CLI, commands, wiring of the layers
  main.rs
  cli.rs, cli/                # dev, server, proxy, setup, offline, prefetch, audit
crates/sluis-core/src/        # the library
  lib.rs
  model.rs, model/            # the generic artifact model
  registry.rs                 # the Registry enum and the dispatch of every operation
  registry/
    cargo.rs, cargo/          # sparse index, crate downloads, Cargo.lock, client config
    npm.rs, npm/              # packuments, tarballs, package-lock.json, client config
                              # (pypi.rs, pypi/ and go.rs, go/ follow in M3)
  upstream.rs, upstream/      # layer 1
  gate.rs, gate/              # layer 2
  downstream.rs, downstream/  # layer 3
  http.rs, http/              # server, client, parsers, limits, timeouts
  hash.rs, store.rs, store/, refusal.rs, dirs.rs (XDG), json.rs
tests/
  unit/main.rs, unit/*.rs     # `make test-unit`: fast and offline; per layer and per registry
  integration/main.rs, integration/*.rs  # `make test-integration`: real clients against real registries
  mcdc/obligations.json       # E1-S9
  spike/                      # throwaway spikes, kept as reference
```

Adding a registry means: a new `Registry` variant, a new `registry/<name>.rs` and `registry/<name>/`, and new test modules under `tests/unit/` and `tests/integration/`. Nothing in the layers, the gates or the audit changes.

## Consequences

- Every gate, the quarantine, the record and the audit are written once, against the model.
- A registry quirk (a missing `pubtime`, abbreviated metadata without times, a lockfile that records the proxy's address) is handled in one adapter and documented there.
- The model is the contract; changing it touches every adapter, so it needs the same care as the protocol between layers (spec 002, Req 18).
- Unit tests in `tests/unit/` exercise the public API of `sluis-core`; adapters are pure, so their parse and render functions are tested directly with recorded metadata.
