# Plan

sluis is built **from working to working**: every MVP is a system that works end to end against the real registries and that somebody could actually use.

sluis is **a developer tool first**. A developer resolves through sluis; the lockfile records each artifact's hash; every later install, in CI or on another machine, gets exactly those bytes. So protecting the moment of resolution protects everything downstream of it, and CI is covered by **auditing lockfiles**, not by proxying every download. Sharing a server, a CI proxy, LLM advice and containers are value added on top.

Rust (cargo) and JavaScript (npm) go first, together: Rust because its protocol is the cleanest to get the architecture right, JavaScript because that's where the big attacks happen, and because two ecosystems from the start keep the gate from being shaped around one.

**Five milestones, fifteen epics, eleven MVPs.** Epics become GitHub issues with the `epic` label; their stories become sub-issues that cite spec requirements (`Refs: 001/Req-3`). Every MVP names a **value signal**: the thing to measure to know it's delivering.

| Milestone | Epics | MVPs |
|---|---|---|
| **M1: Local, for Rust and JavaScript** | E1 Straight through, E2 Cache, universal hashes and offline, E2b Standalone audit | **MVP 1** cargo and npm through sluis · **MVP 2** cached, verified, offline · **MVP 2b** every CI job audits its lockfile |
| **M2: The gate, for Rust and JavaScript** | E3 Quarantine core, E4 Protection and audit | **MVP 3** the gate verifies and keeps · **MVP 4** compromised versions stay out, on laptops and in CI |
| **M3: More languages** | E5 Python, E6 Go | **MVP 5** four languages protected |
| **M4: Shared** | E7 Control plane, machine side, E8 Shared server, E7b Management, E9 Human access, users and statistics, SSO last | **MVP 6** one server for the organization, on its own network · **MVP 7** public, with SSO |
| **M5: Added value** | E10 Facts and SBOM, E11 CI/CD proxy, E12 LLM regeneration advisor, E13 Containers (OCI) | **MVP 8** every team and CI job behind sluis · **MVP 9** sluis advises what to regenerate · **MVP 10** containers through sluis |

## Topology from day one

sluis is three layers: upstream, gate, downstream (ADR-0003), in one binary (ADR-0006). From the first commit, a native tool talks to layer 3 on loopback, layer 3 talks to layer 2, and only layer 1 talks to the registry: `cargo → downstream → gate → upstream → crates.io`. In M1 all three run in one `sluis dev` process, with the gate verifying every artifact but releasing everything (the quarantine arrives in E3); in M2 the gate becomes real and the layers split into `sluis server` and `sluis proxy`, still on one machine; in M4 the server is shared, first on the organization's own network, then publicly.

## Assumptions to confirm

- **Publishing is out of scope for v1.** The `api` field in cargo's `config.json` stays empty (spike 001, finding 8); internal packages come from an internal upstream (E4).
- **Plain HTTP between the layers until M4.** They run on loopback until the server leaves the machine, and every request between them carries the per-user token (E2, story 6). The control plane starts minimal in E3 (machine calls only) gets its machine side in E7 and its management side in E7b; mTLS arrives in E8, human access over the network in E9, the OIDC exchange for CI jobs in E11.

---

## M1: Local, for Rust and JavaScript

### E1: Straight through

**Done:** epic #15, released as v0.1.0.

*Stories:*

1. **Workspace, binary and folder structure.** The root package `sluis` (binary) and `crates/sluis-core` (library), with the layers as cargo features `upstream`, `gate`, `downstream` (ADR-0006), and the structure of ADR-0010: the generic `model`, a `registry` section with one entry per registry (`cargo`, `npm`), the layers, and `tests/unit` and `tests/integration`. Rust 2018 module style, no `mod.rs`, enforced by clippy's `mod_module_files` lint. Makefile gates and CI: `test`, `lint`, `fmt`, `deny`, `vet`, `mvl-check`.
2. **HTTP core.** The spike's server, client, parsers and chunked decoding carried into `sluis-core`, with `#[mvl::total]` parsers, header and body limits, **fail-fast timeouts** (a stall must never hang a build, finding 11). Fuzz targets follow separately (#13), and internet-grade hardening in E8.
3. **Cargo in layer 3,** as the `registry/cargo` adapter (ADR-0010). The sparse index and downloads on loopback, a local `config.json` (`dl` back to sluis, no `api`), conditional requests passed through.
4. **npm in layer 3,** as the `registry/npm` adapter. Packuments served unchanged for `registry.npmjs.org` tarballs, so npm's `replace-registry-host` routes them through sluis and lockfiles stay portable (spike 002, finding 3); scoped packages; the full packument fetched upstream, since only it carries publish times. A small in-tree JSON parser, `#[mvl::total]`.
5. **Layers 1 and 2 as pass-through.** `sluis dev` runs all three layers in one process; layer 1 fetches from crates.io and the npm registry, layer 2 releases everything for now. The layers talk through the same protocol they'll use across machines.
6. **`sluis setup` / `sluis setup --undo`** for cargo and npm, with what it changed recorded under `$XDG_STATE_HOME/sluis` so undo restores it byte for byte. All sluis files follow XDG.
7. **Errors that explain.** Every refusal or upstream failure returns a body that says why, because that text is what cargo and npm show the developer (finding 16).
8. **MC/DC obligations.** `cargo-mvl-mcdc` extracts every multi-condition decision in `crates/*/src` into a committed snapshot; tagged unit tests discharge them; `make test-mcdc` gates `make test` on the discharge result (ADR-0011).

> **MVP 1: cargo and npm through sluis.** After `sluis setup`, `cargo build` and `npm ci` on real projects resolve through `sluis dev`, and all gates pass in CI.
> *Value signal:* every package a developer installs is visible in one log.

### E2: Cache, universal hashes and offline

**Done:** epic #35, released as v0.2.0.

*Stories:*

1. **Universal hashes** (#37). Every artifact is identified by sluis's own SHA-256 of its bytes, and every native hash is recorded alongside: cargo's SHA-256 `cksum`, npm's SHA-512 `integrity`, later PyPI's SHA-256 and Go's `h1:` (computed over the module zip's contents). One identity across languages; each lockfile checked with its own hash.
2. **Content-addressed store** (#38) in `$XDG_CACHE_HOME/sluis`, digest re-checked on every read; a digest is served only when current metadata or a lockfile references it.
3. **Verification against the upstream-published hash** (#39) before anything is stored or served; `Tainted` becomes `Verified` only there (ADR-0004, finding 7).
4. **Test server for adversarial cases** (#36). A temporary local server, started by tests, that serves genuine metadata with a tampered artifact, a forced 404 or 502, or a stall (ADR-0005).
5. **Offline mode and `sluis prefetch`** (#40). Finding 12 makes this natural: with a lockfile and a warm cache, the package manager needs nothing.
6. **Local protection** (#41). Per-user token and `Host` header check (spec 001, Req 5).

> **MVP 2: cached, verified, offline.** A project builds on a plane after `sluis prefetch`, and a tampered artifact from the test server is refused before the package manager sees it.
> *Value signal:* builds that succeed offline; artifacts refused for integrity.

Decisions made along the way, which later epics build on:

- **Each layer waits 5 s longer than the one behind it**, so a stalled registry's explanation from layer 1 reaches the package manager instead of a timeout from an outer layer.
- **Offline, the lockfile is the trust anchor.** `sluis prefetch` records each locked artifact's hash in `$XDG_STATE_HOME/sluis`, never in the cache, so a restored CI cache can't bring its own permission to serve a blob. Layer 3 keeps a copy of the metadata it serves, for cargo, which reads index files even with a lockfile.
- **The per-user token is required by the server's listeners**, so no layer's loopback port is a way around the authentication of the server. The proxy itself asks no program on the machine for one (#496).

### E2b: Standalone audit (pulled forward from E4)

**Done:** epic #56, released as v0.3.0.

The standalone half of E4's stories 10 and 11, pulled forward on 28 Sep 2026 (epic #56). It protects every CI job right away, including teams that don't run sluis yet, and needs no quarantine, server or signing. E4 reuses its policy format and its OSV code.

*Stories:*

1. **Lockfile readers** for `Cargo.lock` and `package-lock.json`, in the registry adapters. Non-registry sources (cargo git and path, npm git and file) are flagged, not skipped.
2. **A minimal policy file** in git: delay, exclusion list, CVE threshold, and an allowlist for non-registry sources with reasons. E4's baseline and exclusion list reuse this format.
3. **OSV advisories**, online (batch query, then details per ID) or from the offline bulk data. The offline mode sends no dependency list to anyone. `MAL-` always fails.
4. **Publish age and hash cross-check** against the registries: cargo's `pubtime` and `cksum`, npm's `time` and `integrity`.
5. **The `sluis audit` CLI**: every failure explains itself, one summary line on success, JSON for machines, and exit codes that separate findings from "couldn't run".
6. **In CI**: sluis's own CI runs it first (ADR-0007); snippets for GitHub and Forgejo Actions.

> **MVP 2b: every CI job audits its lockfile.** `sluis audit --standalone` fails a pull request that brings in a version younger than the delay, an excluded package, a package with a malware advisory, or a locked hash that differs from the registry's; sluis's own CI runs it first.
> *Value signal:* CI jobs that fail the audit; young or malicious versions caught before merge.

## M2: The gate, for Rust and JavaScript

Both ecosystems carry publish times in the metadata the gate fetches anyway: cargo's sparse index has a `pubtime` per version (spike 003, #4), npm's full packument a `time` map (spike 002). So the delay rule needs no extra source.

### E3: Quarantine core

Before the stories: ADR-0012 on where the artifact record lives (#46, done: the signed sidecar is the record, no database), and the optimisation spike (#17), moved here from the end of E2 because it informs the layer-1 mirror.

*Stories:*

1. **Split the layers.** `sluis server` (layers 1 and 2) and `sluis proxy` (layer 3) as separate processes on one machine, over plain HTTP on loopback. `sluis dev` keeps working.
2. **Protocol compatibility** between the layers. Every request has carried the protocol version since E1 (`Sluis-Protocol`); now a downstream and a server of adjacent versions keep working together, and an incompatible pair refuses with an explanation.
3. **A minimal control plane** next to the read-only data plane (ADR-0008): only machine calls for now (policy reload, SBOM review). E7 completes it.
4. **Layer 1 mirror.** Fetch once, keep a raw mirror, upstream keep-alive (finding 9). **Keep what's used**, and an upstream deletion is a signal, not a delete (spec 002, Req 7). **Recall overrides retention:** a recalled or blocked artifact is kept but never served (the Go module mirror kept a backdoor available for three years).
5. **Quarantine.** Every artifact enters quarantine on first fetch and is released when integrity checks out against the upstream-published hash. Metadata served downward is built from the released set only.
6. **The artifact record.** The CycloneDX sidecar next to each artifact is its record, signed by the server: hashes, package URL, origin, licence, first-seen time, quarantine state. No database: the sidecar is rewritten and re-signed at every change, and the server builds its in-memory index from the sidecars at startup (ADR-0012).
7. **Periodic re-verification** of stored artifacts against their recorded hashes.
8. **Logs as tables.** Every log is a db-core column table (ADR-0023). The gate logs each download and who got it in `downloads`; a downstream keeps what it served in its own `served` table, which stays on its machine.

> **MVP 3: the gate verifies and keeps.** Two downstreams on one machine resolve through one server; the second fetch costs the registry nothing; a tampered upstream artifact never leaves quarantine; every stored artifact has a signed sidecar; a package unpublished upstream still resolves.
> *Value signal:* fetches served from the mirror instead of upstream; artifacts kept that upstream has since removed.

### E4: Protection and audit

*Stories:*

1. **Security baseline** loaded from a policy file in git. A first signing key for snapshots and sidecars, generated and stored on the server; management and rotation follow in E7.
2. **Delay rule as quarantine period.** Package managers pick "latest" themselves from metadata, so the gate serves index files and packuments without versions younger than the delay, with a changed ETag. Publish time from cargo's `pubtime` in the index (spike 003) and npm's `time` map in the full packument (spike 002); where a registry doesn't provide one, the time the gate first saw the version.
3. **Exclusion list**, managed with `sluis admin` on the server's machine: package name and optional version range, with reason and timestamp. The web interface follows in E9.
4. **Internal upstream and the dependency-confusion guard.** Internal packages resolve from an internal registry configured as a second upstream; a name in an internal namespace never resolves from a public registry.
5. **Advisories from OSV.dev.** Malware advisories (`MAL-`) always block; CVEs above the baseline threshold block. Batch queries at fetch time, recorded in the artifact record and the sidecar. The gate also **answers `npm audit`** (`/-/npm/v1/security/advisories/bulk`) from this data, instead of sending the dependency list to the public registry (spike 002, finding 8).
6. **Typosquat score** (edit distance against the most popular names in each registry), in the baseline: three of the four known pinned-then-malicious cases were look-alike packages (faster_log, boltdb-go, flatmap-stream).
7. **Rescans and recall.** Stored artifacts are re-queried when advisories change; a new advisory recalls an artifact that was already released and cached. Recall is the answer to malware that stays undetected for months, which the delay rule can't catch (faster_log: 4 months on crates.io; event-stream: about 2.5 months on npm).
8. **Kill switch** per upstream, host and jurisdiction (spec 002, Req 8): known versions keep resolving from the mirror, new ones aren't fetched. **Exit drill** in the test suite: everything already used still builds with every upstream cut.
9. **Signed snapshots** of policy and release state, pulled by every downstream with conditional GET; fail closed after 10 minutes; rollback rejected (ADR-0002). **Retro-check after offline use** against the latest snapshot on reconnect.
10. **Lockfile audit, server mode.** The standalone mode arrives earlier, in E2b. `sluis audit` checks every locked name, version and hash in `Cargo.lock` and `package-lock.json` (plus pnpm and yarn lockfiles) and fails on anything recalled, excluded, blocked, younger than the delay, or not known to the gate. It flags cargo git dependencies, which bypass every registry, and container image references without a digest in Dockerfiles, compose files and Kubernetes manifests. **Standalone mode** works without a server: against OSV, publish age and the exclusion list from the policy repository.
11. **CI protected through the audit.** `sluis audit` as a CI step for every team. Pinned lockfiles mean CI installs exactly what developers resolved through sluis; the audit catches what was recalled since, and what a pull request or a dependency bot brought in without sluis (ADR-0007). sluis's own CI runs it first.
12. **Developer onboarding.** Install, `sluis setup`, what a refusal means and what to do about it, in a short guide.

> **MVP 4: compromised versions stay out, on laptops and in CI.** A version published yesterday is invisible under a 3-day delay; an excluded package, a package with a malware advisory and a look-alike name are refused; an internal name never resolves from a public registry; a new advisory recalls an already-cached artifact, and `sluis audit` fails every lockfile that pins it, in CI too. **The core goal is reached for Rust and JavaScript.**
> *Value signal:* versions held in quarantine; recalls that reached a real lockfile; CI jobs that fail the audit.

## M3: More languages

Each language arrives with M1 and M2 already in place. What each epic adds is the protocol, the language's native hash, how the delay rule filters its metadata, how its install-time code is recognized, and its lockfile format for the audit.

### E5: Python (uv, pip)

*First, done:* ADR-0014 on `uv.lock` portability. File URLs must be rewritten, which puts sluis's address into the lockfile (spike 004, finding 1); the decision is a fixed loopback index URL, no TLS interception, hash-pinned requirements as the portable form, and an audit that judges by name, version and file hash.

*Stories:* PEP 503 and PEP 691 simple API, PEP 658/714 metadata files, file URL rewriting, file hashes as the native hash, delay rule by filtering files by `upload-time` (always present, so no fallback: spike 004), build hooks and **`.pth` files** recorded as install-time code (the LiteLLM case), `uv.lock` (sluis or canonical URLs), hash-pinned requirements and `pylock.toml` in the audit, `sluis setup` for uv and pip (fixed index URL, a warning when `--port` differs from the default), and a test that `uv sync --frozen` from a sluis-written lockfile goes through the gate.

### E6: Go

*Done (v0.13.0 to v0.15.0, ADR-0015, ADR-0016, ADR-0017):* the GOPROXY protocol with the token in the URL path, `h1:` computed over the module zip's contents, **`/sumdb/` proxying** with sluis proving every lookup itself (signature, inclusion in the signed tree, consistency), the delay rule from index.golang.org's first-served time (`.info` `Time` is a commit time an author can set), OSV advisories, exclusions, internal module paths, `go.sum` and `replace` in the audit, `sluis setup` for go, prefetch and offline, and the exit drill. *Open:* internal Go modules have no hash to be verified against (#173).

> **MVP 5: four languages protected.** `cargo build`, `npm ci`, `uv sync`, `pip install` and `go mod download` on real projects all resolve through the gate, with quarantine, advisories, exclusions and the lockfile audit in force.
> *Value signal:* share of the organization's projects whose lockfiles pass the audit.

## M4: Shared

### E7: Control plane, machine side

The control plane from E3 gets what a shared server needs (ADR-0008), managed through configuration files and the CLI on the server itself (access level 0): the split between the two planes, configuration reload, enrollment and keys. The human side, the admin API, the web interface and the security team's workplace, follows in E7b, after E8, so a shared server runs sooner.

*Stories:*

1. **Two planes.** The proxy port is one-way and read-only (`GET`/`HEAD` for artifacts, metadata and snapshots, no cookies, no HTML). The management port (443) takes every state change: machine calls and, from E9, human access. Separate limits and threads.
2. **Configuration files as the source of truth.** The baseline, exclusions, kill switch, CI trust configuration and, later, accounts and identity-provider settings as files on the server (in git); reload by `sluis server reload` (a control-plane call; ADR-0008) or restart, with a logged diff and a new snapshot.
3. **Enrollment by one-time code.** `sluis admin enroll --for <name>` issues a code; `sluis login --code` exchanges it for a short-lived client certificate. *Done (#139, ADR-0028): a 6-hour single-use invitation, an intermediate CA on the server, a 7-day certificate the proxy renews, revocation live.*
4. **Key management and rotation** for the snapshot and sidecar signing key and the client-certificate CA: generation, protected storage, scheduled rotation with overlap so downstreams trust old and new keys during the switch, and a documented procedure for a compromised key. (The Nix binary cache's signing key has most likely never been rotated since 2015.)

### E8: Shared server

*First,* the server dogfooded on a real Linux box over an SSH tunnel (#178): no code needed, and it finds what breaks on a real machine before E8 makes the server exposable. *Storage* stays on the filesystem (ADR-0012), which is enough for MVP 6: S3 (story 5) waits until two instances must share one store (story 6), and its Garage tests (ADR-0005 level 4) move with it. The egress proof (level 5) can be a network namespace on Linux CI, a container only where one is needed.

*Stories:*

1. **mTLS on the proxy port** for laptops, persistent CI runners and team deployments, with certificates enrolled through E7 (one-time code) or E9 (Okta), and revocation. No anonymous access, metadata included (ADR-0007). *Done (v0.22.0) with certificates issued by hand* (docs/mtls.md, ADR-0008): both listeners, a CRL noticed without a restart, the proxy pinning sluis's CA. Enrollment issues the same certificates later; a public server certificate is #208, a key in a keystore #209.
2. **On the organization's own network first**, then public: the same server, exposure as configuration.
3. **Hardened for the internet.** Early rejection, rate limits per identity, slow-client protection, a fuzz target per parser, and a **security review of both listeners** before the first public exposure (the human surface is reviewed in E9).
4. **Backup and restore** of the store, the artifact records, the configuration and the keys, with a tested restore: retention is only a promise if it survives the loss of a server.
5. **S3 backend**, tested against Garage.
6. **Operations:** Nix and container packaging, the server as two instances at an EU host with DDoS protection and a 1 to 10 Gbit uplink, observability. No CDN (ADR-0007, capacity).
7. **Team rules in layer 3.** Stricter-only rules evaluated in every downstream as a pure function over facts (the baseline facts from E4 first, the extended facts from E10 when they arrive); a rule that would loosen the baseline is rejected at load (ADR-0003). **Team deployments**: a layer 3 on its own machine that a team's laptops and CI stack on; optionally hosted by the server as a tenant for systems that can't run sluis.
8. **Rollout.** `sluis setup` distributed at scale (device management), onboarding per team, and a migration path from direct registry access.

> **MVP 6: one server for the organization, on its own network.** Developers across teams resolve through one shared server over mTLS, each team with its own stricter rules; the second developer to need a package costs the registry nothing; a recall reaches every machine that cached it; the server survives being restored from backup.
> *Value signal:* share of developers resolving through the shared server; registry traffic saved.

### E7b: Management (after E8)

The rest of the control plane from E7, once a shared server exists to manage. Until then, the security team works through the configuration files and `sluis admin` on the server: MVP 6 has no quarantine view, no incident view and no break-glass approvals.

*Stories:*

1. **Admin API and `sluis admin`** on the server itself, writing to the configuration files, and a thin server-rendered web interface on the same API, without a JavaScript framework, on loopback until E9.
2. **The security team's workplace:** quarantine (what's waiting, why, until when), incidents (recalls, integrity failures, affected machines and builds, the blast radius), exclusions, the kill switch, **break-glass approvals with a second approver**, audit-log search, reports.
3. **Notifications.** A recall or a new advisory that affects a team reaches it by webhook, mail or chat.

### E9: Human access, users and statistics; SSO last

Human access to the control plane over the network, in the cascade of ADR-0008: each level includes the ones below, and the configuration files from E7 stay the fallback. Re-scoped by #259: the portal's user management, per-user information and statistics come first, and SSO comes last.

*Stories:*

1. **Private human access** (level 1). Bound to loopback or a private network, reached over an SSH tunnel or VPN; machine calls stay reachable.
2. **Browser hardening** for the web interface: sessions, CSRF protection, strict security headers (CSP, HSTS). The CLI uses bearer tokens, never cookies.
3. **User management.** Accounts and roles in the portal (level 2): username and password (PBKDF2 from ring), a one-time code (TOTP) required for admin roles, rate limiting and lockout. The configuration files stay the fallback.
4. **Per-user information and statistics** in the portal: packages found, installed and quarantined, and what each user has been served or refused, from the log tables.
5. **Security review of the human surface**, per access level, before it's exposed beyond a private network.
6. **Okta SSO through OIDC** (level 3, last). Authorization code flow with PKCE in the browser, device flow for `sluis login` and `sluis admin`; OIDC discovery and JWT validation with ring and the in-tree JSON parser. Other identity providers follow the same standard. (The sign-in is built, ADR-0025; this story keeps the wider scope.)
7. **Roles from Okta groups**, and **enrollment through Okta**, last: `sluis login` issues the short-lived client certificate after the device flow; offboarding in Okta stops renewal.

> **MVP 7: public, with SSO.** Any developer reaches the server without a VPN, enrolled through Okta; the security team works through SSO, with local accounts, private access and the configuration files as fallbacks.
> *Value signal:* developers enrolled through SSO; time from joining to a first resolve through sluis.

## M5: Added value

### E10: Facts and SBOM

*Stories:*

1. **The remaining facts.** Install-time code across all four languages (npm lifecycle scripts, Python build hooks and `.pth` files, Rust `build.rs`), OpenSSF Scorecard, licence, and a **risk score** combining maintenance, CVE history and origin (it drives the regeneration advice in E12); new facts become available to team rules (E8) as they arrive.
2. **Fact snapshots**, signed and pulled like the policy snapshots, so every downstream knows the facts behind a refusal.
3. **SBOM enrichment.** An API that takes a build-time SBOM (from Syft or cdxgen) and returns, per component, whether it came through sluis and with which facts; it **feeds Dependency-Track** for correlation with deployed applications, instead of rebuilding that.
4. **History.** "Was it already known to be bad when we cached it?", from the artifact records.

### E11: CI/CD proxy

The audit already protects CI (E4). This epic adds what only a proxy in the job gives: survival when upstream is gone, speed, and one identity per job (ADR-0007).

*Stories:*

1. **OIDC token exchange** for CI jobs (GitHub Actions, GitLab CI, Forgejo): a trust configuration per platform (issuer, audience, allowed claims), short-lived tokens, claims recorded in the audit log. No long-lived secret in CI.
2. **`sluis ci`.** Verify own binary, exchange OIDC, restore the store, start on loopback, configure the job's tools, audit the lockfiles, bulk-fetch what's missing, wait until ready.
3. **Bulk fetch by lockfile.** A downstream sends its lockfile once and the server streams every missing artifact back in one response, so a distant runner pays one round trip instead of hundreds. `sluis prefetch` uses the same path.
4. **Cache handling.** Cache sluis's store keyed by the lockfile hash, never the package manager's own cache; restore on every run, save only from trusted branches; build output only from trusted branches.
5. **Packaging.** A **slim downstream build** (`--features downstream`); a GitHub Action, a GitLab CI component and a Forgejo action, each pinned by commit SHA, and a container image pinned by digest, all from our own code hosting. Persistent runners run `sluis proxy` with mTLS.
6. **Bypass detection.** Required-workflow guidance per CI platform, an SBOM check before merge or deploy ("did every component come through sluis?"), and egress rules for self-hosted runners.
7. **Latency where it's measured.** A read-through layer 3 near distant runners, only if CI measurements show the bulk fetch isn't enough.

> **MVP 8: every team and CI job behind sluis.** Every CI job runs `sluis ci` and keeps building with every upstream cut; every component in a build's SBOM is traceable to sluis, with its facts, and Dependency-Track knows which deployed applications are affected by a new advisory.
> *Value signal:* CI jobs through `sluis ci`; builds that succeed during an upstream outage.

### E12: LLM regeneration advisor

sluis knows the risk side of every dependency; an LLM coding agent knows the code side. Together they decide what's worth replacing with generated, owned code, as sqlite-rs did when 180 vendored lines replaced a 50,000-line dependency (ADR-0009).

*Two steps.* **v1** needs no part of E10: it answers from what a laptop already holds. **v2** adds E10's facts. Epic #384.

*Stories:*

1. **`sluis mcp`** (ADR-0030). An MCP server in layer 3, started by the user's own MCP client over stdio, read-only, with no login and no port of its own. Access is the OS user's access to sluis's local state; a machine that is not enrolled is told to run `sluis login`. No call to the server's control plane.
2. **What v1 provides per project:** the dependency graph with transitive weight, from the lockfiles; per component its publish age, licence, yanked state, whether the snapshot withdrew it, and how often it is used (from the `served` log).
3. **Regeneration candidates.** A ratio the agent completes with what it sees in the code: a small used surface, a large transitive tree and little maintenance make a candidate.
4. **Regeneration tickets** with an AAE evidence requirement: tests that show the generated code behaves like the part of the dependency it replaces.
5. **Output sanitising.** Structured fields only; upstream free text (descriptions, advisory summaries) is quoted or left out, so a package cannot instruct the agent.
6. **Data classification** of what `sluis mcp` exposes, per ADR-0009: a dependency list reveals a technology stack; a project can switch it off.
7. **v2, after E10 (#185):** per component its advisory and malware history, Scorecard, install-time code, size, release frequency and risk score, read from the signed fact snapshot (E10 story 2), still with no server call; candidates are ranked with the risk score.

> **MVP 9: sluis advises what to regenerate.** A coding agent, asked about a project, names its regeneration candidates with the reasons from sluis's facts and opens tickets with an evidence requirement. v1 reasons from local data only; v2 adds advisory history and the risk score.
> *Value signal:* dependencies replaced by generated code; transitive dependencies removed.

### E13: Containers (OCI)

OCI images are content-addressed by nature, carry the same mutable-reference risk as package versions (tags), and are the largest artifacts a build pulls, from registries that are mostly non-EU.

*Stories:*

1. **Spike: build or integrate.** Serve OCI from sluis itself, or put an existing registry (Zot, CNCF Distribution; Harbor for comparison) behind sluis's policy, and what each means for the dependency policy (ADR-0001).
2. **Pull-through for Docker Hub, ghcr.io and quay.io**, with the same quarantine, retention, recall and kill switch.
3. **Delay for new tags** and digest pinning: a tag moved within the delay isn't followed.
4. **Facts for images:** signatures (cosign/Sigstore), provenance (SLSA attestations), attached SBOMs, and advisories from an image scanner run in isolation, since a scanner is supply chain too.
5. **Capacity.** Revisit the estimate in ADR-0007: image traffic likely dominates.

> **MVP 10: containers through sluis.** `docker pull` and CI image pulls resolve through sluis; a tag moved yesterday isn't followed; a recalled image digest fails the audit of every manifest that references it.
> *Value signal:* image traffic served from sluis; image references pinned by digest.

## Later

**The long-term direction: the first stopgap when a provider pulls the plug.** Language registries come first because builds depend on them daily, but the same model (a mirror of what's used, quarantine, recall, a kill switch per upstream) applies to every download an organization depends on. Candidates, each a spike first:

- **OS packages:** Debian and Ubuntu (`apt`), Fedora and RHEL (`dnf`), Alpine (`apk`).
- **The Nix binary cache**, whose cache.nixos.org lives in one AWS region behind a US CDN on a sponsorship renewed year to year.
- Toolchains (`rustup`, `nvm`, Python builds) and other large binary downloads.

Also later:

- Wider mirror scope: CI actions and git sources of direct dependencies (spec 002, Req 11).
- Maintainer and publisher change detection between versions.
- Sandboxed behavioral analysis of packages.
- Maven and NuGet.

## Testing across the plan

Every MVP is tested against the **real** registries with the real clients (ADR-0005). In M1 the end-to-end tests run `sluis dev`; from E3 they run `sluis proxy` and `sluis server` natively on the same machine, and `sluis dev` as well. The temporary local test server (E2, story 4) covers what the real upstream can't produce on demand. The server moves into a container with mTLS in E8, and CI jobs authenticate with OIDC in E11.
