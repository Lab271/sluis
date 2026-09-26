# Plan

sluis is built **from working to working**: every MVP is a system that works end to end against the real registries and that somebody could actually use. Rust (cargo) goes deep before any other language goes wide, and the central server becomes real (still running locally) before the second language arrives.

**Four milestones, nine epics, six MVPs.** Epics become GitHub issues with the `epic` label; their stories become sub-issues that cite spec requirements (`Refs: 001/Req-3`).

| Milestone | Epics | MVP at the end |
|---|---|---|
| **M1: Local, for Rust** | E1 Local proxy, E2 Local cache and offline | **MVP 1** cargo through sluis · **MVP 2** cached, verified, offline |
| **M2: Central, run locally** | E3 Central core, E4 First protection | **MVP 3** central verifies and stores · **MVP 4** compromised versions stay out |
| **M3: More languages** | E5 JavaScript, E6 Python, E7 Go | **MVP 5** four languages, all protected |
| **M4: Shared and sovereign** | E8 Facts and SBOM, E9 Shared and sovereign operation | **MVP 6** one central for the organization: knows what came in, survives upstream |

## Topology from day one

The local proxy always talks to a central, never to upstream (spec 001, Req 6), from the first commit. In M1 that central is a **light, temporary pass-through** running on the same machine; in M2 it becomes the real thing, still on localhost. So there's no direct mode to remove later, and every test exercises the final shape: `cargo → sluis → sluis-central → crates.io`.

## Assumptions to confirm

- **Publishing is out of scope for v1.** The `api` field in cargo's `config.json` stays empty (spike 001, finding 8).
- **Plain HTTP between local and central until M4.** Both run on loopback until central leaves the laptop; mTLS arrives with the shared deployment in E9.

---

## M1: Local, for Rust

### E1: Local proxy (straight through)

*Stories:*

1. **Workspace and binaries.** `sluis-core` (library), `sluis` (local), `sluis-central` (server) (ADR-0006). Makefile gates and CI: `test`, `lint`, `fmt`, `deny`, `vet`, `mvl-check`.
2. **HTTP core.** The spike's server, client, parsers and chunked decoding carried into `sluis-core`, with `#[mvl::total]` parsers, request limits and **fail-fast timeouts** so a stall never hangs a build (finding 11).
3. **Cargo sparse protocol in `sluis`.** Local `config.json` (`dl` back to sluis, no `api`), index and download routes, conditional requests passed through.
4. **Light central.** `sluis-central` as a temporary pass-through to crates.io, running on localhost. `sluis` forwards to it instead of to upstream.
5. **`sluis setup` / `sluis setup --undo`** for cargo, restoring the previous configuration byte for byte.
6. **Errors that explain.** Every refusal or upstream failure returns a body that says why, because that text is what cargo shows the developer (finding 16).

> **MVP 1: cargo through sluis.** After `sluis setup`, `cargo build` on a real project resolves through `sluis` and the light central against crates.io, and all gates pass in CI.

### E2: Local cache, integrity and offline

*Stories:*

1. **Content-addressed cache** in `sluis`, digest re-checked on every read.
2. **Verification against the index.** Every crate is checked against the index `cksum` before it's cached or served; `Tainted` becomes `Verified` only there (ADR-0004, finding 7).
3. **Test server for adversarial cases.** A temporary local server, started by tests, that serves a genuine index entry with a tampered crate, a forced 404 or 502, or a stall (ADR-0005).
4. **Offline mode and `sluis prefetch`.** Finding 12 makes this natural for cargo: with a lockfile and a warm cache, cargo needs nothing.
5. **Local protection.** Per-user token and `Host` header check (spec 001, Req 5).

> **MVP 2: cached, verified, offline.** A project builds on a plane after `sluis prefetch`, and a tampered crate from the test server is refused by `sluis` before cargo sees it.

## M2: Central, run locally

### E3: Central core

*Stories:*

1. **Fetch once, verify, store.** `sluis-central` fetches from crates.io, verifies against the **upstream** index before storing, and keeps artifacts in a filesystem store.
2. **Upstream keep-alive**, so central doesn't pay a TLS handshake per request (finding 9).
3. **Serve from the store.** Repeat requests from any local proxy are answered from central's store.
4. **Audit log.** `sluis` records what it served and uploads it to central in batches.
5. **The artifact record.** A database as the source of truth for every stored artifact (hashes, package URL, origin, licence, cached-at time), with a CycloneDX sidecar generated next to each artifact and signed by central. This is the foundation the gates in E4 and the facts in E8 write into.
6. **Periodic re-verification** of stored artifacts against their recorded hashes.

> **MVP 3: central verifies and stores.** Two local proxies on one machine resolve through one local central; the second fetch of a crate costs crates.io nothing; a tampered upstream crate is refused by central; every stored crate has a signed CycloneDX sidecar.

### E4: First protection

*Stories:*

1. **Security baseline** loaded from a policy file in git.
2. **Delay rule by index filtering.** cargo picks "latest" itself from the index, so central serves index files without versions younger than the delay, with a changed ETag.
3. **Exclusion list**, with a small admin interface: package name and optional version range, with reason and timestamp.
4. **Dependency-confusion guard.** A name in an internal namespace never resolves upstream.
5. **Vulnerabilities from OSV.dev.** Malware advisories (`MAL-`) always block; CVEs above the baseline severity threshold block. Batch queries at fetch time, recorded in the artifact record and the sidecar.
6. **Rescans.** Stored artifacts are re-queried when advisories change, so a new CVE or malware advisory blocks what's already cached.
7. **Signed policy snapshots**, pulled by `sluis` with conditional GET; fail closed after 10 minutes; rollback rejected (ADR-0002).

> **MVP 4: compromised versions stay out.** A crate version published yesterday is invisible to cargo under a 3-day delay (the Axios versions were gone after 18 hours), an excluded crate and a crate with a malware advisory can't be resolved, an internal crate name never resolves from crates.io, a new advisory blocks an already-cached crate, and a local proxy with a stale snapshot stops resolving new crates. **The core goal is reached for Rust.**

## M3: More languages

Each language arrives with M1 and M2 already in place: cache, verification, offline, central store, artifact records and every gate from E4. What each epic adds is the protocol, the language's integrity anchor, how the delay rule filters its metadata, and how its install-time code is recognized.

### E5: JavaScript (npm, pnpm, yarn, bun)

*Stories:* spike 002 (npm packument URL rewriting, which cargo didn't need thanks to `dl`), scoped packages and abbreviated metadata, `dist.integrity` as the integrity anchor, delay rule by filtering packument versions and `dist-tags`, lifecycle scripts (`preinstall`, `install`, `postinstall`) recorded as install-time code, `sluis setup` for npm.

### E6: Python (uv, pip)

*Stories:* PEP 503 and PEP 691 simple API, PEP 658/714 metadata files, file URL rewriting, file hashes as the integrity anchor, delay rule by filtering files, build hooks and **`.pth` files** recorded as install-time code (the LiteLLM case), `sluis setup` for uv and pip.

### E7: Go

*Stories:* GOPROXY protocol, `/sumdb/` proxying so Go no longer depends on `sum.golang.org` directly, `sluis setup` for go.

> **MVP 5: four languages, all protected.** `cargo build`, `npm ci`, `uv sync`, `pip install` and `go mod download` on real projects all resolve through local and central, with the delay rule and exclusions in force.

## M4: Shared and sovereign

### E8: Facts and SBOM

*Stories:*

1. **The remaining facts.** Typosquat score (edit distance against the most popular names per registry), install-time code across all four languages, OpenSSF Scorecard, licence, and a **risk score** combining maintenance, CVE history and origin.
2. **Fact snapshots**, signed and pulled like policy snapshots, so every local proxy knows the facts behind a refusal.
3. **SBOM enrichment.** An API that takes a build-time SBOM (from Syft or cdxgen) and returns, per component, whether it came through sluis and with which facts.
4. **Blast radius and history.** "X@Y is malicious: which teams, machines and builds pulled it, and when?" and "was it already known to be bad when we cached it?", from the audit log and the artifact records.
5. **CVE correlation with what's deployed.** A new advisory is matched against the SBOMs of deployed applications, so a team knows within hours whether it's affected.
6. **Retro-check after offline use.** Everything served while offline is checked against the latest snapshots on reconnect.

### E9: Shared and sovereign operation

*Stories:*

1. **mTLS between local and central**, with client certificates that map to a team; no certificate, no connection.
2. **Per-team endpoints** `/t/<team>/` and **stricter-only team rules**, rejected at load when they would loosen the baseline (ADR-0003).
3. **Keep what's used forever**; an upstream deletion is a signal, not a delete (spec 002, Req 7).
4. **Kill switch** per upstream, host and jurisdiction (spec 002, Req 8).
5. **Exit drill in CI:** the full suite with every public upstream cut. Crates.io, like the Nix binary cache, is served from AWS S3 behind Fastly (finding 6).
6. **S3 backend**, tested against Garage.
7. **Packaging and deployment:** Nix and a container image; central on two real hosts; observability; guidance for CI runners (ephemeral runners use the platform cache keyed by lockfile hash, with cache writes restricted to trusted branches; persistent runners keep a local cache).

> **MVP 6: one central for the organization, knows what came in, survives upstream.** Teams resolve through a shared, redundant central over mTLS with their own stricter policy; for any component the security team can say who pulled it, when, and what was known about it then; a new CVE reaches the affected teams within hours; and with every upstream cut, every project whose dependencies were used before still builds.

## Later

- Wider mirror scope: container images (OCI), CI actions, git sources of direct dependencies, the Nix binary cache (spec 002, Req 11).
- Break glass through the gate (spec 002, Req 9): an approved expedite skips only the delay, never integrity or advisories.
- Maintainer and publisher change detection between versions.
- Sandboxed behavioral analysis of packages.
- Maven and NuGet.
- Physical team gateways for segregated networks.

## Testing across the plan

Every MVP is tested against the **real** registries with the real clients (ADR-0005). From E1 on, `sluis` and `sluis-central` run natively on the same machine in the end-to-end tests. The temporary local test server (E2, story 3) covers what the real upstream can't produce on demand. Central moves into a container in E9.
