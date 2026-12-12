# Vision

## The problem

Every build pulls code from strangers. A Rust project fetches crates from crates.io, a JavaScript project from npm, a Python project from PyPI, a Go project through Google's module proxy. The attacks of the past years used exactly that path: a hijacked maintainer account publishing a poisoned new version (event-stream, ua-parser-js), a backdoor hidden in build tooling (xz), a repointed CI tag (tj-actions), look-alike names and internal names published publicly.

March 2026 showed the pattern at scale: five credential-stealing attacks in twelve days by one actor. **Axios** (about 100 million weekly downloads) got two poisoned versions from a hijacked maintainer account, which installed a remote access trojan through an npm `postinstall` hook and were live for **18 hours**. **LiteLLM** on PyPI shipped a `.pth` file, which Python executes on every interpreter start without any import. **Trivy**, a security scanner, was itself the attack vector through a repointed GitHub Actions tag. What they share: mutable references, automatic execution at install time, and trust in exactly the tools meant to protect you. The artifacts that do arrive come from a handful of public services, and those services are themselves a dependency. Spike 001 found that crates.io serves its index and crates from AWS S3 behind Fastly, the same pattern as the NixOS binary cache. The code is open source; the distribution is not sovereign.

## What sluis is

sluis is a **sovereign software supply chain proxy**, and it is **a developer tool first**. Its core is five things (#259):

1. **It serves your packages.** A proxy for the native tools, which stay as they are, configured by `sluis setup` and restored by `sluis setup --undo`.
2. **It keeps them on your premises.** A cache on your own servers, so builds keep working when an upstream doesn't.
3. **It quarantines what's compromised.** Evaluation is explicit, and the delay is the primary mechanism: new versions wait before they're let through. Advisories, the security baseline and the typosquat check decide when a version is quarantined for good; integrity is verified, and known malware and excluded packages are refused.
4. **Only vetted machines get it.** A local proxy over mTLS, enrolled with a registration token. A quarantine destroys the bytes on the machine too.
5. **One portal runs it.** User management, statistics and per-user information. SSO comes last.

*Secondary:* typosquat scoring, audit and lockfile scanning, the MCP advisor, SBOM output, the kill switch per upstream, offline mode and the policy rule backlog.

**Why the developer comes first: hashes and pinning.** A developer resolves through sluis, and the lockfile records each artifact's hash. Every later install, in CI or on a colleague's machine, gets exactly those bytes, whichever registry they come from: the package manager checks them against the lockfile. (For Python, keeping lockfiles portable while resolving through sluis is still an open design question, see spike 004.) So protecting the moment of resolution protects everything downstream of it. CI is then covered by **auditing its lockfiles** rather than proxying its downloads, and a shared server, a CI proxy, LLM advice and containers are value added on top.

*Sluis* is Dutch for a canal lock. A lock holds a boat in its chamber, checks the level, lets it through under control, and keeps the land dry when the water outside rises.

## How it works

sluis is **three layers** (ADR-0003). Each layer is a registry to the layer below it, caches what passes through, and on a miss asks the layer directly above, never one further up.

```
 1 UPSTREAM    fetch from the public registries · raw mirror · kill switch
 2 GATE        QUARANTINE → gates → RELEASED ⇄ recall on rescan · facts once · security baseline
 3 DOWNSTREAM  native protocols on 127.0.0.1 · cache · offline · team rules · lockfile audit
```

- **Layer 1, upstream**, is the only part that talks to the outside world. It keeps everything that was ever used and can cut any upstream.
- **Layer 2, the gate**, is a **quarantine**. Every artifact enters it on first fetch and is released only when integrity checks out, the delay has passed and no advisory stands against it. A rescan can **recall** a released artifact. What layer 2 serves downward is a view of the released set only.
- **Layer 3, downstream**, is what the native tools talk to, always on loopback. It caches, works offline, fails fast, applies the team's rules and audits lockfiles.

**One binary** runs any combination of layers (ADR-0006): `sluis dev` runs all three in one process for development, tests and solo use; `sluis server` runs layers 1 and 2 for the organization; `sluis proxy` runs layer 3 on laptops and in team deployments, and `sluis ci` inside CI jobs that use the CI proxy. A slim downstream-only build follows from the same code when it's needed. Layer 3 keeps its files where XDG says: configuration in `~/.config/sluis`, the store in `~/.cache/sluis`, state in `~/.local/state/sluis`, and the per-user token in `~/.local/share/sluis`.

**The server is public** (ADR-0007): any CI system and any developer can use it without a VPN, but never anonymously, and it only talks to sluis. Long-lived downstreams authenticate with mTLS; CI jobs exchange their platform's OIDC token for a short-lived one, so no secret is stored in CI. Native tools never reach the server themselves. Content only ever flows one way, on a read-only data plane; everything that changes state goes through a separate control plane (ADR-0008). People reach it in a cascade each deployment chooses from: configuration files on the server (always there, and the emergency route), private access only, local accounts with one-time codes, or SSO, Okta first. The security team manages quarantine, exclusions, the kill switch and incidents there; developers enroll their laptops with `sluis login`, which issues a short-lived client certificate. If Okta is unavailable, builds keep working and every lower level still works.

The security model, in the order decisions are made:

- **Default allow, quarantine, recall.** There's no allowlist and no human approval per package, because most compromises are new versions of packages already in use. The controls that stop them are automatic, and a recall reaches what's already cached.
- **Facts once, in the gate.** Layer 2 does the expensive, objective work once per artifact version, and enforces the security baseline, which the security team owns.
- **Team rules in every downstream, stricter only.** A team may only tighten the baseline, so layer 3 can apply team rules itself: on laptops, in CI jobs, in a team's own deployment. A tampered downstream can at worst skip its own extra rules; it can never get past the baseline. A layer-3 instance is single-tenant; a team deployment is simply a layer 3 on its own machine, and the server can host one as a tenant for systems that can't run sluis.
- **Pull, not push** (ADR-0002). Policy, release state and facts reach every downstream as signed, versioned snapshots that are polled. A downstream that can't refresh for 10 minutes stops resolving anything new. Offline mode is explicit, for building on a plane.

## sluis in CI

**First, the audit.** Every CI job runs `sluis audit`: it checks every locked name, version and hash against the gate and fails the job on anything recalled, excluded, blocked, younger than the delay, or not known to the gate. It downloads nothing and needs no cache, no proxy and, in standalone mode, no server.

- **Why that's enough to start:** pinned lockfiles mean CI installs what developers resolved through sluis. What pinning can't cover is what changed since, and that's what the audit catches.
- **Malware that stays hidden for months is real.** `faster_log` and `async_println` were malicious on crates.io for four months in 2025; `event-stream` 3.3.6 on npm for about two and a half months in 2018; a backdoored `boltdb-go` module for more than three years; xz-utils 5.6 for one to two months. The delay rule can't catch these. A recall does, and the audit makes every lockfile that pins a recalled version fail.
- **Lockfiles also change without sluis:** a pull request, or a dependency bot that resolves directly against a public registry. Those versions are unknown to the gate, and the audit says so.
- It also flags what bypasses every registry: cargo git dependencies, and container images referenced without a digest.

**Then, as added value, the CI proxy.** `sluis ci` runs a downstream inside the job, for survival when an upstream is gone, speed, and one identity per job: it verifies its own binary, exchanges the job's OIDC token, restores its store from the CI platform's cache, starts on `127.0.0.1`, configures the job's tools, audits the lockfiles, and bulk-fetches what's missing in one request.

- **Cache sluis's store, not the package manager's.** The store re-checks every hash on read and only serves digests that a fresh index, or the project's own lockfile, references, so a poisoned CI cache entry is rejected or never used. Caches are saved only from trusted branches.
- **Bootstrap is supply chain too.** `sluis ci` is pinned by commit SHA or image digest, never by a mutable tag: that's how the Trivy action was hijacked.
- **Bypass is detected.** Required workflows make the step mandatory, the build's SBOM is checked against sluis before merge or deploy, and self-hosted runners block the public registries at their egress firewall.

## sluis and coding agents

sluis knows the risk side of every dependency: its advisory and malware history, project health, install-time code, size and transitive weight, and how widely it's used. A coding agent knows the code side: which functions of a dependency a project actually calls. **`sluis mcp`** (ADR-0009) brings them together. It's a local, read-only MCP server in the downstream that a coding agent asks which dependencies are worth replacing with generated, owned code. A small used surface, a high risk and a large transitive tree make a candidate, as when sqlite-rs replaced a 50,000-line dependency with 180 vendored lines. The agent opens regeneration tickets that require evidence: tests showing the generated code behaves like the part it replaces. What `sluis mcp` exposes follows the project's data classification, because a dependency list reveals a technology stack.

## How bad packages are found

The gate (layer 2) runs every check once per artifact version, stores the result as facts, and keeps the artifact in quarantine until the baseline gates pass. The gates, in the order a request meets them:

| Gate | What it catches | How |
|---|---|---|
| **Exclusion list** | Anything the security team has blocked | Name and version range, with reason and timestamp, set through a small admin interface |
| **Dependency-confusion guard** | An internal package name published publicly | A name in an internal namespace never resolves upstream |
| **Delay rule** | Poisoned new versions, which are usually pulled within hours or days | The quarantine period: "latest" resolves to the newest version at least *N* days old. A 3-day delay would have kept the Axios versions out: they were gone after 18 hours. |
| **Malware advisories** | Known malicious packages | OSV `MAL-` advisories; always blocking, for every team |
| **Vulnerabilities** | Known CVEs above a threshold | [OSV.dev](https://osv.dev/): one open database for every ecosystem we serve, with a batch query API and no vendor lock-in, and faster than NVD, which is CVE-only. Stored artifacts are **rescanned** when advisories change, so a new CVE blocks what's already cached. |
| **Typosquat score** | Look-alike names | Edit distance against the most popular names in that registry |
| **Install-time code** | Code that runs without being called | npm lifecycle scripts (`postinstall`), Python build hooks and **`.pth` files**, Rust `build.rs` |
| **Project health** | Unmaintained or weakly protected projects | OpenSSF Scorecard (maintenance, 2FA, CI hygiene) combined into a risk score with CVE history and origin |
| **Integrity** | Same version, different bytes: a compromised registry, CDN or connection | The upstream-published hash (cargo `cksum`, npm `dist.integrity`, PyPI file hashes, Go checksum database) checked before storing. A hard gate, never warn-and-log. Stored artifacts are re-verified periodically. |

sluis doesn't embed third-party scanners. Trivy showed that a scanner is supply chain too; sluis uses open advisory data and its own, small checks.

**Deferred to after v1:** detection of a change of maintainer or publisher between versions (how several real incidents started, but it needs identity history across versions), and sandboxed behavioral analysis of packages.

## SBOM: ground truth per artifact

sluis knows exactly which bytes entered the organization, from where, when, and what was known about them at that moment. It records that; it doesn't try to replace build-time SBOM tools.

- **One CycloneDX sidecar per artifact**, next to it in the store (`package.tgz.cdx.json`): hashes, licence, package URL (purl), origin, and the vulnerabilities known at fetch time. CycloneDX rather than SPDX, because its component model fits one self-contained record per artifact. Sidecars are signed by the server.
- **The sidecar is the source of truth**, with no database behind it (ADR-0012). It holds the artifact's current state and facts: when it was cached, whether it's quarantined, released, recalled or blocked, typosquat, install-time code and Scorecard signals, dependency-confusion flags. What needs history, such as who recalled it and who fetched what, when, is in append-only logs.
- **Application SBOMs stay with the build.** Tools like Syft or cdxgen produce them from the resolved lockfile; sluis enriches them by lookup: which of these components came through sluis, and with which facts.
- **Questions only sluis can answer:** "X@Y turned out to be malicious; which teams, machines and builds pulled it, and when?" (the blast radius), and "was it already known to be bad when we cached it?"
- **Correlation with what's deployed:** when a new CVE arrives, match it against the SBOMs of deployed applications, so a team knows within hours whether it's affected.

This makes sluis the organization's single source of truth for third-party artifacts: the gate that blocks unapproved sources and the record that makes SBOMs, risk scoring and CVE correlation possible.

## What the spike taught us

Spike 001 put cargo through a pass-through proxy against the real crates.io and tested the failure paths. Its findings shape the design:

- **Integrity is anchored in the index.** cargo verifies each crate against the index `cksum` and refuses a tampered one (tested with one flipped byte). So the gate must verify every artifact against the **upstream** index before storing it, and must never serve an index it didn't build from its own verified, released set. The same holds for npm (`dist.integrity`) and PyPI (file hashes).
- **The delay rule works by filtering the index.** cargo chooses "latest" itself from the index, so holding back a new version means serving an index without it (and a changed ETag), not redirecting a request. The same applies to npm packuments and PyPI's simple API.
- **With a lockfile and a warm cache, cargo makes no requests at all.** Only resolving touches the index. Offline mode is therefore natural for cargo, and the server's availability matters most for fresh machines and updates. The flip side: a recalled crate would be built from cargo's cache unnoticed, which is why downstreams audit lockfiles.
- **A hanging proxy is worse than a missing one.** A stalled proxy blocks cargo for about 90 seconds; a missing one fails in seconds. sluis must fail fast and never hang a build.
- **Error bodies are the user interface.** When sluis refuses something, the text it returns is what the developer reads in cargo's error. It must say why: upstream down, kill switch, delay, exclusion, policy.
- **cargo accepts plain HTTP on loopback**, and conditional requests pass through cleanly as `304`. The loopback leg needs no TLS; the leg to the server needs mTLS or a token, and the server needs upstream keep-alive, because a new TLS handshake per request costs 30 to 140 ms.
- **Build-time code is supply chain too.** Even two direct dependencies (rustls, webpki-roots) bring build-time crates that run a C compiler. The audit scope includes build dependencies, not just the binary.

## Principles

- **From working to working.** Every step ends with a system that works against the real registries (see [plan.md](plan.md)). Rust and JavaScript go deep before any other ecosystem goes wide.
- **The safest Rust we can write.** Minimal dependencies (ADR-0001): TLS and crypto from rustls with ring, everything else written in-tree. Security properties are checked at compile time with mvl-rust (ADR-0004): upstream bytes are `Tainted` until hash verification makes them `Verified`, policy evaluation has no effects, parsers never panic, and there is no `unsafe`.
- **Generation over libraries.** Writing a small, audited implementation is often cheaper than trusting an external maintainer forever. sluis applies to itself what it enforces for others.
- **Public, never anonymous.** The server is reachable from anywhere without a VPN, talks only to sluis, and knows who asked for every byte.
- **Sovereign by construction.** Everything sluis needs runs on infrastructure you choose. Nothing in it phones home, and its own supply chain is as small as we can make it.
- **Real upstreams in tests** (ADR-0005), with a temporary local test server only for the cases the real world can't produce on demand.

## Scope

**In, in this order** (see [plan.md](plan.md)): Rust and JavaScript (npm, pnpm, yarn, bun) together, locally and then with the gate and the lockfile audit, which already protects CI; then Python (uv, pip) and Go (including the checksum database); then a shared server, first on the organization's own network and then public with SSO; and team rules come with the shared server; and finally the added value: facts and SBOM, the CI proxy, the regeneration advisor for coding agents, and containers.

**Out of scope for v1:**

- Publishing: sluis proxies fetches; publishing goes to an internal registry directly.
- Per-package human approval by default (a team may opt in).
- Sandboxed behavioral analysis of packages, and maintainer or publisher change detection.
- Generating application SBOMs: that's the build's job; sluis enriches them.
- CI actions, git source mirrors and the Nix binary cache: planned, after v1. Containers (OCI) have their own epic, after the first four languages.
- Maven and NuGet: the same model applies, after the first four.

## Why it matters beyond one organization

sluis is a working piece of a larger position: that European organizations can build and run software without depending on a few non-EU services, and that assurance makes AI-generated code trustworthy enough to prefer generating over importing. A supply chain proxy that keeps building when upstream is cut, and whose own security claims are machine-checked, is that position made concrete.
