# 0006: Two binaries, one workspace

**Status:** Accepted · **Date:** 2026-09-26

## Context

sluis has two roles (ADR-0003): a local proxy on every developer machine and CI runner, and one central server per organization. They share most of their code (HTTP, registry protocols, verification, snapshots) but differ in what they do, where they run, who operates them and what they may touch: central talks to upstream and holds signing keys, the local proxy must never do either.

## Decision

Two binaries in one cargo workspace:

| Crate | Kind | Role |
|---|---|---|
| `sluis-core` | library | HTTP, registry protocols, verification (`Tainted` → `Verified`), store, snapshot format, policy evaluation |
| `sluis` | binary | The local proxy plus the developer CLI: `sluis run`, `sluis setup` / `--undo`, `sluis offline`, `sluis prefetch` |
| `sluis-central` | binary | The organization server: upstream fetching, facts, policy per team, store, signing of snapshots and sidecars |

## Consequences

- The local binary doesn't contain central's code paths, so it can't talk to upstream or sign anything by accident. Its attack surface and size stay small.
- Each binary is packaged and versioned for its own audience: developers install `sluis`, operators deploy `sluis-central`.
- The protocol between them lives in `sluis-core`, so both sides are always built against the same definition.
