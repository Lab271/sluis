# 0017: Go: internal modules never reach the public side; no typosquat list

**Status:** Accepted · **Date:** 2026-10-03 · **Issue:** #163

## Context

E6 wave B brings OSV advisories, exclusions, internal namespaces and the typosquat score to Go. The first two reuse what the other registries have: OSV's `Go` ecosystem is read as semver (`v` prefix, pre-releases, pseudo-versions and `+incompatible` as build metadata), and an exclusion range is written as npm writes ranges, with or without the `v`. Two things are Go's own.

## Decision

1. **A Go namespace is a module path prefix** (`corp.example/`), compared as Go compares paths: case-sensitively and by element (`corp.example` holds `corp.example/tools`, not `corp.example.evil/x`). A module in one is fetched from its internal registry only, for its `list`, `.info`, `.mod` and `.zip`, and **the public checksum database is never asked about it**: a lookup would tell sum.golang.org the name, and could answer for it. sluis answers such a lookup with a 404 of its own. This overlaps `GOPRIVATE`; the difference is that `GOPRIVATE` is the developer's setting, on one machine, and the namespace is the policy's, for everyone behind the server.
2. **No most-downloaded list for the typosquat score.** A module path is a URL under a host the author chooses, proxy.golang.org publishes no download counts, and a list from another source would be unofficial and would age. The delay rule (ADR-0016), OSV's malware advisories and the checksum database are what stand between a look-alike path and a build. Revisit if pkg.go.dev's import counts become usable as a source.

## Consequences

- **An internal Go module is held to the hash of its first fetch** (amended, #173). Neither the public database nor an internal Go proxy (Athens, Artifactory) publishes a hash for it, so no published hash can verify it. The gate computes the `h1:` of the first fetch from the internal registry and keeps it in the artifact's signed record as the native hash; every later fetch of that version is verified against it, so a registry that changes a published version is refused as an integrity mismatch, on every proxy behind the server. Layer 3 is told which hash the gate holds the artifact to (`Sluis-Native`) and checks the bytes against it.
- **`go.sum` is the independent check.** The project's `go.sum` is where Go itself keeps the hash of a private module, so it is compared with the record: `sluis prefetch` refuses bytes that don't match it, and `sluis audit --server` fails a `go.sum` whose hash differs from the one the server released. Trust on first use has one gap, as in Go itself: a registry that serves bad bytes on the very first fetch, with no `go.sum` yet, is believed.
- **go must not ask the public database about an internal module either.** sluis answers its lookup with a 404 that says so; the developer sets `GONOSUMDB` for the namespace (not `GOPRIVATE`, which also sends go around sluis to the module's own host).
- **The typosquat score is off for Go**, and says so in the spec rather than silently.
