# 0017: Go: internal modules never reach the public side; no typosquat list

**Status:** Accepted · **Date:** 2026-10-03 · **Issue:** #163

## Context

E6 wave B brings OSV advisories, exclusions, internal namespaces and the typosquat score to Go. The first two reuse what the other registries have: OSV's `Go` ecosystem is read as semver (`v` prefix, pre-releases, pseudo-versions and `+incompatible` as build metadata), and an exclusion range is written as npm writes ranges, with or without the `v`. Two things are Go's own.

## Decision

1. **A Go namespace is a module path prefix** (`corp.example/`), compared as Go compares paths: case-sensitively and by element (`corp.example` holds `corp.example/tools`, not `corp.example.evil/x`). A module in one is fetched from its internal registry only, for its `list`, `.info`, `.mod` and `.zip`, and **the public checksum database is never asked about it**: a lookup would tell sum.golang.org the name, and could answer for it. sluis answers such a lookup with a 404 of its own. This overlaps `GOPRIVATE`; the difference is that `GOPRIVATE` is the developer's setting, on one machine, and the namespace is the policy's, for everyone behind the server.
2. **No most-downloaded list for the typosquat score.** A module path is a URL under a host the author chooses, proxy.golang.org publishes no download counts, and a list from another source would be unofficial and would age. The delay rule (ADR-0016), OSV's malware advisories and the checksum database are what stand between a look-alike path and a build. Revisit if pkg.go.dev's import counts become usable as a source.

## Consequences

- **An internal Go module is refused, not served, for now.** Its zip has no published hash to be checked against: the public database doesn't hold it, and an internal Go proxy (Athens, Artifactory) publishes none. sluis serves nothing it hasn't verified (ADR-0004), so it refuses the artifact and says why. Dependency confusion is closed (the public side is never asked); using the internal module through sluis needs a source of its hash, which is a follow-up (trusting the first fetch from the internal registry and holding every later fetch to it, or reading the project's `go.sum`).
- **The typosquat score is off for Go**, and says so in the spec rather than silently.
