# Plan

sluis is built **from working to working**: every epic ends with a system that works end to end against the real registries and that somebody could actually use. We go from MVP to MVP, one registry deep before any registry wide. Rust (cargo) comes first and gets full protection before JavaScript, Python and Go are added.

The plan is a ladder. Each rung names what works when it's done and what's new compared to the rung below. Epics become GitHub issues with the `epic` label; their sub-issues cite spec requirements (`Refs: 001/Req-3`).

## Assumptions to confirm

- **The temporary local server** means both: `sluis-central` running as a temporary process on the developer's laptop until it has a real home, and a small test server started by tests for cases the real upstream can't produce (a tampered crate, a forced 404, 502 or stall).
- **Direct mode.** In MVP 1 and 2 the local proxy talks to upstream directly. From MVP 3 it talks to central only (spec 001, Req 6); direct mode stays as an explicit `--direct` flag for solo development, off by default.
- **Publishing is out of scope for v1.** The `api` field in cargo's `config.json` stays empty (spike 001, finding 8).

## The ladder

### M1: Rust

#### MVP 1: sluis for cargo

The spike promoted into a real product structure.

- Cargo workspace: `sluis-core` (shared), `sluis` (local binary), `sluis-central` (binary, empty for now) (ADR-0007).
- `sluis` serves cargo's sparse index and downloads, passing through to crates.io, as spike 001 did.
- `sluis setup` / `sluis setup --undo` for cargo.
- The in-tree HTTP code carries over from the spike with `#[mvl::total]` parsers, request limits and **fail-fast timeouts** (finding 11).
- Makefile gates and CI: `test`, `lint`, `fmt`, `deny`, `vet`, `mvl-check`.

**Done when:** a developer runs `sluis setup` and `cargo build` on a real project resolves through `sluis` against crates.io, and all gates pass in CI.

#### MVP 2: Cache, integrity and offline

- Content-addressed local cache; digest re-checked on every read.
- Every crate is verified against the upstream index `cksum` before it's cached or served. `Tainted` becomes `Verified` only in the verification function (ADR-0004, finding 7).
- Offline mode and `sluis prefetch`. Finding 12 makes this cheap for cargo: with a lockfile and a warm cache, cargo needs nothing.

**Done when:** a project builds on a plane after `sluis prefetch`, and a tampered crate served by the test server is refused by `sluis`, before cargo ever sees it.

#### MVP 3: Central

- `sluis-central` fetches from crates.io, verifies and stores (filesystem backend), and serves teams under `/t/<team>/`.
- `sluis` talks to central only, over mTLS with a client certificate. Direct mode becomes `--direct`.
- Upstream keep-alive on central (finding 9). Error bodies that say why a request failed (finding 16).
- Local protection: per-user token and `Host` check.
- Central runs as a temporary local process first, then on one real host.

**Done when:** two developers' laptops resolve through one central, the second fetch of a crate costs crates.io nothing, and a connection without a certificate is refused at the handshake.

#### MVP 4: First protection

- The security baseline, loaded from a policy file in git.
- **Delay rule by index filtering.** cargo picks "latest" itself from the index, so central serves index files without versions younger than the delay, and changes the ETag accordingly.
- Exclusion list and malware advisories (OSV `MAL-`).
- Signed, versioned policy snapshots, pulled by `sluis` with conditional GET; fail closed after 10 minutes; rollback rejected (ADR-0002).
- Audit logs uploaded in batches.

**Done when:** a crate version published yesterday is invisible to cargo under a 3-day delay, an excluded crate can't be resolved, and a local proxy with a stale snapshot stops resolving new crates. **The core goal is reached for Rust:** compromised new versions don't get in.

### M2: More registries

Each registry is its own MVP and arrives with the protection from MVP 4 from its first day.

#### MVP 5: JavaScript (npm, pnpm, yarn, bun)

- Starts with **spike 002**: npm's packument carries `dist.tarball` URLs that must be rewritten (cargo didn't need this, thanks to `dl`).
- Scoped packages, abbreviated metadata, `dist.integrity` (SHA-512) as the integrity anchor.
- Delay rule by filtering packument versions and `dist-tags`.

**Done when:** `npm ci` on a real project resolves through local and central, with the delay rule and exclusions in force.

#### MVP 6: Python (uv, pip)

- PEP 503 and PEP 691 simple API, PEP 658/714 metadata files, file URL rewriting.
- Delay rule by filtering files from the simple API response.

**Done when:** `uv sync` and `pip install` on a real project resolve through local and central, with the same protection.

#### MVP 7: Go

- GOPROXY protocol plus `/sumdb/` proxying, so Go no longer depends on `sum.golang.org` directly.

**Done when:** `go mod download` on a real project resolves through local and central, with no request to Google's checksum database.

### M3: Depth

#### MVP 8: Full facts and team policy

- The fact factory: CVE (OSV) with severity thresholds, typosquat score, install-time code, OpenSSF Scorecard, publish time, licence.
- Signed CycloneDX sidecars; rescans when advisories change; signed fact snapshots.
- Stricter-only team rules, rejected at load when they would loosen the baseline (ADR-0003).
- Retro-check after offline use; blast-radius query.

**Done when:** a new CVE above a team's threshold blocks an already-cached artifact for that team within one snapshot interval, and the security team can list every consumer of a given version.

### M4: Sovereign and operable

#### MVP 9: Survives upstream, runs for real

- Keep what's used forever; an upstream deletion is a signal, not a delete (spec 002, Req 7).
- Kill switch per upstream, host and jurisdiction (spec 002, Req 8).
- **Exit drill in CI:** the full suite with every public upstream cut. Findings 6 and the NixOS analysis make this concrete: crates.io, like the Nix binary cache, is served from AWS S3 behind Fastly.
- S3 backend, tested against Garage.
- Packaging (Nix, container image), redundant central, observability.

**Done when:** with every upstream cut, every project whose dependencies were used before still builds, and central runs on two hosts.

### Later

- Wider mirror scope: container images (OCI), CI actions, git sources of direct dependencies, the Nix binary cache (spec 002, Req 11).
- Break glass through the gate (spec 002, Req 9).
- Physical team gateways for segregated networks.

## Testing across the ladder

Every MVP is tested against the **real** registries with the real clients, plus a **temporary local test server** for what the real upstream can't produce on demand (ADR-0006). From MVP 3 on, the end-to-end tests run `sluis` and `sluis-central` natively on the same machine; from MVP 9 central also runs in a container.
