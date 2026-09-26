# Plan

sluis is built **from working to working**: every MVP is a system that works end to end against the real registries and that somebody could actually use. Rust (cargo) goes deep before any other language goes wide, and the gate becomes real before the second language arrives.

**Four milestones, twelve epics, six MVPs.** Epics become GitHub issues with the `epic` label; their stories become sub-issues that cite spec requirements (`Refs: 001/Req-3`).

| Milestone | Epics | MVP at the end |
|---|---|---|
| **M1: All layers in one process, for Rust** | E1 Straight through, E2 Downstream cache and offline | **MVP 1** cargo through sluis · **MVP 2** cached, verified, offline |
| **M2: The gate, for Rust** | E3 Quarantine core, E4 First protection | **MVP 3** the gate verifies, records and keeps · **MVP 4** compromised versions stay out |
| **M3: More languages** | E5 JavaScript, E6 Python, E7 Go | **MVP 5** four languages, all protected |
| **M4: Shared and sovereign** | E8 Facts, SBOM and team rules, E9 Control plane and management, E10 Public server and sovereignty, E11 CI/CD, E12 Human access and SSO (in parallel with E10 and E11) | **MVP 6** one public server for the organization, every CI job behind it |

## Topology from day one

sluis is three layers: upstream, gate, downstream (ADR-0003), in one binary (ADR-0006). From the first commit, a native tool talks to layer 3 on loopback, layer 3 talks to layer 2, and only layer 1 talks to the registry: `cargo → downstream → gate → upstream → crates.io`. In M1 all three run in one `sluis dev` process with the gate as a pass-through; in M2 the gate becomes real and the layers split into `sluis server` and `sluis proxy`, still on one machine; in M4 the server goes public.

## Assumptions to confirm

- **Publishing is out of scope for v1.** The `api` field in cargo's `config.json` stays empty (spike 001, finding 8).
- **Plain HTTP between the layers until M4.** They run on loopback until the server leaves the machine. The control plane, configuration files and enrollment by one-time code arrive in E9, mTLS with the public server in E10, the OIDC exchange for CI jobs in E11, and human access beyond the configuration files (private access, local accounts, Okta SSO) in E12.

---

## M1: All layers in one process, for Rust

### E1: Straight through

*Stories:*

1. **Workspace and binary.** `sluis-core` (library) and `sluis` (binary), with the layers as cargo features `upstream`, `gate`, `downstream` (ADR-0006). Makefile gates and CI: `test`, `lint`, `fmt`, `deny`, `vet`, `mvl-check`.
2. **HTTP core, built to face the internet.** The spike's server, client, parsers and chunked decoding carried into `sluis-core`, with `#[mvl::total]` parsers, header and body limits, **fail-fast timeouts** (a stall must never hang a build, finding 11) and a first fuzz target.
3. **Cargo in layer 3.** The sparse index and downloads on loopback, a local `config.json` (`dl` back to sluis, no `api`), conditional requests passed through.
4. **Layers 1 and 2 as pass-through.** `sluis dev` runs all three layers in one process; layer 1 fetches from crates.io, layer 2 releases everything for now. The layers talk through the same protocol they'll use across machines.
5. **`sluis setup` / `sluis setup --undo`** for cargo, with what it changed recorded under `$XDG_STATE_HOME/sluis` so undo restores it byte for byte. All sluis files follow XDG.
6. **Errors that explain.** Every refusal or upstream failure returns a body that says why, because that text is what cargo shows the developer (finding 16).

> **MVP 1: cargo through sluis.** After `sluis setup`, `cargo build` on a real project resolves through `sluis dev` against crates.io, and all gates pass in CI.

### E2: Downstream cache and offline

*Stories:*

1. **Content-addressed store** in `$XDG_CACHE_HOME/sluis`, digest re-checked on every read.
2. **Verification against the index.** Every crate is checked against the index `cksum` before it's stored or served; `Tainted` becomes `Verified` only there (ADR-0004, finding 7).
3. **Test server for adversarial cases.** A temporary local server, started by tests, that serves a genuine index entry with a tampered crate, a forced 404 or 502, or a stall (ADR-0005).
4. **Offline mode and `sluis prefetch`.** Finding 12 makes this natural for cargo: with a lockfile and a warm cache, cargo needs nothing.
5. **Local protection.** Per-user token and `Host` header check (spec 001, Req 5).

> **MVP 2: cached, verified, offline.** A project builds on a plane after `sluis prefetch`, and a tampered crate from the test server is refused before cargo sees it.

## M2: The gate, for Rust

### E3: Quarantine core

*Stories:*

1. **Split the layers.** `sluis server` (layers 1 and 2) and `sluis proxy` (layer 3) as separate processes on one machine, over plain HTTP on loopback. `sluis dev` keeps working.
2. **Layer 1 mirror.** Fetch once, keep a raw mirror, upstream keep-alive (finding 9). **Keep what's used forever**; an upstream deletion is a signal, not a delete (spec 002, Req 7).
3. **Quarantine.** Every artifact enters quarantine on first fetch and is released when integrity checks out against the **upstream** index. Metadata served downward is built from the released set only.
4. **The artifact record.** A database as the source of truth for every stored artifact (hashes, package URL, origin, licence, cached-at time, quarantine state), with a CycloneDX sidecar generated next to each artifact and signed by the server.
5. **Periodic re-verification** of stored artifacts against their recorded hashes.
6. **Audit log.** Each downstream records what it served and uploads it to the server in batches.

> **MVP 3: the gate verifies, records and keeps.** Two downstreams on one machine resolve through one server; the second fetch of a crate costs crates.io nothing; a tampered upstream crate never leaves quarantine; every stored crate has a signed sidecar; a crate unpublished upstream still resolves.

### E4: First protection

*Stories:*

1. **Security baseline** loaded from a policy file in git.
2. **Delay rule as quarantine period.** cargo picks "latest" itself from the index, so the gate serves index files without versions younger than the delay, with a changed ETag.
3. **Exclusion list**, managed with `sluis admin` on the server's machine: package name and optional version range, with reason and timestamp. The web interface with SSO follows in E9.
4. **Dependency-confusion guard.** A name in an internal namespace never resolves upstream.
5. **Vulnerabilities from OSV.dev.** Malware advisories (`MAL-`) always block; CVEs above the baseline threshold block. Batch queries at fetch time, recorded in the artifact record and the sidecar.
6. **Rescans and recall.** Stored artifacts are re-queried when advisories change; a new advisory recalls an artifact that was already released and cached.
7. **Kill switch** per upstream, host and jurisdiction (spec 002, Req 8): known versions keep resolving from the mirror, new ones aren't fetched.
8. **Signed snapshots** of policy and release state, pulled by every downstream with conditional GET; fail closed after 10 minutes; rollback rejected (ADR-0002).
9. **Lockfile audit.** `sluis audit` checks every locked name, version and checksum in `Cargo.lock` against the latest snapshot and fails on anything recalled, excluded or blocked, even when everything is cached.
10. **Dogfooding in CI.** sluis's own CI builds through `sluis dev`, running all three layers inside the job: the store restored per lockfile hash, `sluis audit` before the build. CI gets the delay rule, advisories, exclusions and the lockfile audit from this MVP on, without a public server; E11 turns it into the shared model.

> **MVP 4: compromised versions stay out.** A crate version published yesterday is invisible to cargo under a 3-day delay (the Axios versions were gone after 18 hours); an excluded crate and a crate with a malware advisory can't be resolved; an internal crate name never resolves from crates.io; a new advisory recalls an already-cached crate and `sluis audit` flags the lockfile; a downstream with a stale snapshot stops resolving new crates; sluis's own CI builds through sluis. **The core goal is reached for Rust.**

## M3: More languages

Each language arrives with M1 and M2 already in place: cache, verification, offline, quarantine, artifact records, every gate from E4 and the lockfile audit. What each epic adds is the protocol, the language's integrity anchor, how the delay rule filters its metadata, how its install-time code is recognized, and its lockfile format.

### E5: JavaScript (npm, pnpm, yarn, bun)

*Stories:* spike 002 (npm packument URL rewriting, which cargo didn't need thanks to `dl`), scoped packages and abbreviated metadata, `dist.integrity` as the integrity anchor, delay rule by filtering packument versions and `dist-tags`, lifecycle scripts (`preinstall`, `install`, `postinstall`) recorded as install-time code, `package-lock.json` (and pnpm, yarn lockfiles) in the audit, `sluis setup` for npm.

### E6: Python (uv, pip)

*Stories:* PEP 503 and PEP 691 simple API, PEP 658/714 metadata files, file URL rewriting, file hashes as the integrity anchor, delay rule by filtering files, build hooks and **`.pth` files** recorded as install-time code (the LiteLLM case), `uv.lock` and hash-pinned requirements in the audit, `sluis setup` for uv and pip.

### E7: Go

*Stories:* GOPROXY protocol, `/sumdb/` proxying so Go no longer depends on `sum.golang.org` directly, `go.sum` in the audit, `sluis setup` for go.

> **MVP 5: four languages, all protected.** `cargo build`, `npm ci`, `uv sync`, `pip install` and `go mod download` on real projects all resolve through the gate, with quarantine, exclusions, advisories and the lockfile audit in force.

## M4: Shared and sovereign

### E8: Facts, SBOM and team rules

*Stories:*

1. **The remaining facts.** Typosquat score (edit distance against the most popular names per registry), install-time code across all four languages, OpenSSF Scorecard, licence, and a **risk score** combining maintenance, CVE history and origin.
2. **Fact snapshots**, signed and pulled like the policy snapshots, so every downstream knows the facts behind a refusal.
3. **Team rules in layer 3.** Stricter-only rules evaluated in every downstream as a pure function over facts; a rule that would loosen the baseline is rejected at load (ADR-0003). A **team deployment** is a layer 3 on its own machine, which laptops and CI of that team can stack on.
4. **SBOM enrichment.** An API that takes a build-time SBOM (from Syft or cdxgen) and returns, per component, whether it came through sluis and with which facts.
5. **Blast radius and history.** "X@Y is malicious: which teams, machines and builds pulled it, and when?" and "was it already known to be bad when we cached it?", from the audit log and the artifact records.
6. **CVE correlation with what's deployed.** A new advisory is matched against the SBOMs of deployed applications, so a team knows within hours whether it's affected.
7. **Retro-check after offline use.** Everything served while offline is checked against the latest snapshots on reconnect.

### E9: Control plane and management

The server gets its control plane next to the one-way data plane (ADR-0008), managed through configuration files and the CLI on the server itself (access level 0). This is enough to run a shared server; human access over the network follows in E12.

*Stories:*

1. **Two planes.** The proxy port is one-way and read-only (`GET`/`HEAD` for artifacts, metadata and snapshots, no cookies, no HTML). The management port (443) takes every state change: machine calls (enrollment, OIDC exchange, audit-log upload) and, from E12, human access. Separate limits and threads.
2. **Configuration files as the source of truth.** The baseline, exclusions, kill switch, CI trust configuration and later accounts and identity-provider settings as files on the server (in git); reload on `SIGHUP` or restart with a logged diff and a new snapshot.
3. **Admin API and `sluis admin`** on the server itself, writing to the configuration files, and a thin server-rendered web interface on the same API, without a JavaScript framework, reachable on loopback only until E12.
4. **Enrollment by one-time code.** `sluis admin enroll --for <name>` issues a code; `sluis login --code` exchanges it for a short-lived client certificate.
5. **The security team's workplace:** quarantine (what's waiting, why, until when), incidents (recalls, integrity failures, affected teams and builds), exclusions, the kill switch, **break-glass approvals with a second approver**, audit-log search, reports.
6. **Notifications.** A recall or a new advisory that affects a team reaches it by webhook, mail or chat.

### E10: Public server and sovereignty

*Stories:*

1. **mTLS on the public proxy port** for laptops, persistent CI runners and team deployments, with the certificates enrolled through E9 (one-time code) or E12 (Okta), and revocation. No anonymous access, metadata included (ADR-0007).
2. **Hardened for the internet.** Early rejection, rate limits per identity, slow-client protection, a fuzz target per parser, and a **security review** of both listeners before the first public deployment.
3. **Slim downstream build** (`--features downstream`) as the distributed laptop and CI binary; optional hosted team tenants for systems that can't run sluis.
4. **Exit drill in CI:** the full suite with every public upstream cut. Crates.io, like the Nix binary cache, is served from AWS S3 behind Fastly (finding 6).
5. **S3 backend**, tested against Garage.
6. **Operations:** Nix and container packaging, the server as two instances at an EU host with DDoS protection and a 1 to 10 Gbit uplink, observability. No CDN (ADR-0007, capacity).

### E11: CI/CD

Every CI job runs its own downstream (ADR-0007). This epic turns the standalone `sluis dev` in CI from E4 into the shared model behind the public server; the CI trust configuration is managed through the management port (E9).

*Stories:*

1. **OIDC token exchange** for CI jobs (GitHub Actions, GitLab CI, Forgejo): a trust configuration per platform (issuer, audience, allowed claims), short-lived tokens, claims recorded in the audit log. No long-lived secret in CI.
2. **`sluis ci`.** Verify own binary, exchange OIDC, restore the store, start on loopback, configure the job's tools, audit the lockfiles, bulk-fetch what's missing, wait until ready.
3. **Bulk fetch by lockfile.** A downstream sends its lockfile once and the server streams every missing artifact back in one response, so a distant CI runner pays one round trip instead of hundreds (ADR-0007, capacity). `sluis prefetch` uses the same path.
4. **Cache handling.** Cache sluis's store keyed by the lockfile hash, never cargo's registry or its equivalents; restore on every run, save only from trusted branches; build output only from trusted branches.
5. **Packaging.** A GitHub Action, a GitLab CI component and a Forgejo action, each pinned by commit SHA, and a container image pinned by digest, all from our own code hosting. Persistent runners run `sluis proxy` with mTLS instead.
6. **Bypass detection.** Required-workflow guidance per CI platform, an SBOM check before merge or deploy ("did every component come through sluis?"), and egress rules for self-hosted runners.
7. **Latency where it's measured.** A read-through layer 3 near distant runners, only if CI measurements show the bulk fetch isn't enough.

### E12: Human access and SSO

Human access to the control plane over the network, in the cascade of ADR-0008: each level includes the ones below, and the configuration files from E9 stay the fallback. This epic runs in parallel with E10 and E11: the public server and CI need only the machine calls from E9, not human login.

*Stories:*

1. **Level 1: private human access.** Human access bound to loopback or a private network, reached over an SSH tunnel or VPN; machine calls stay reachable.
2. **Browser hardening** for the web interface: sessions, CSRF protection, strict security headers (CSP, HSTS). The CLI uses bearer tokens, never cookies.
3. **Level 2: local accounts.** Username and password (PBKDF2 from ring), a one-time code (TOTP) required for admin roles, rate limiting and lockout; accounts and roles in the configuration files.
4. **Level 3: Okta SSO through OIDC.** Authorization code flow with PKCE in the browser, device flow for `sluis login` and `sluis admin`; OIDC discovery and JWT validation with ring and a small in-tree JSON parser. Other identity providers follow the same standard.
5. **Roles from Okta groups**, and **enrollment through Okta**: `sluis login` issues the short-lived client certificate after the device flow; offboarding in Okta stops renewal.
6. **Security review of the human surface**, per access level, before it's exposed beyond a private network.

> **MVP 6: one public server for the organization, every CI job behind it.** Any CI system and any developer reach the server without a VPN, authenticated by mTLS or OIDC; developers enroll and the security team works through Okta SSO, with local accounts, private access and the configuration files as fallbacks; every CI job runs `sluis ci` with its lockfiles audited; teams apply their own stricter rules in their downstreams; for any component the security team can say who pulled it, when, and what was known about it then; a new CVE reaches the affected teams within hours; and with every upstream cut, every project whose dependencies were used before still builds.

## Later

- Wider mirror scope: container images (OCI), CI actions, git sources of direct dependencies, the Nix binary cache (spec 002, Req 11).
- Maintainer and publisher change detection between versions.
- Sandboxed behavioral analysis of packages.
- Maven and NuGet.

## Testing across the plan

Every MVP is tested against the **real** registries with the real clients (ADR-0005). In M1 the end-to-end tests run `sluis dev`; from E3 they run `sluis proxy` and `sluis server` natively on the same machine, and `sluis dev` as well. The temporary local test server (E2, story 3) covers what the real upstream can't produce on demand. The server moves into a container with mTLS in E10, and CI jobs authenticate with OIDC in E11.
