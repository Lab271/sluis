# Vision

## The problem

Every build pulls code from strangers. A Rust project fetches crates from crates.io, a JavaScript project from npm, a Python project from PyPI, a Go project through Google's module proxy. The attacks of the past years used exactly that path: a hijacked maintainer account publishing a poisoned new version (event-stream, ua-parser-js), a backdoor hidden in build tooling (xz), a repointed CI tag (tj-actions), look-alike names and internal names published publicly. The artifacts that do arrive come from a handful of public services, and those services are themselves a dependency. Spike 001 found that crates.io serves its index and crates from AWS S3 behind Fastly, the same pattern as the NixOS binary cache. The code is open source; the distribution is not sovereign.

## What sluis is

sluis is a **sovereign software supply chain proxy**. Every package a developer or CI runner installs passes through it, and it makes three promises:

1. **Compromised packages don't get in.** Integrity is verified, new versions wait before they're let through, and known malware and excluded packages are refused.
2. **Builds keep working when upstream doesn't.** What a build has used is kept, each upstream can be cut, and a laptop builds offline.
3. **Developers barely notice.** The native tools stay as they are, with one line of configuration each.

*Sluis* is Dutch for a canal lock. A lock holds a boat in its chamber, checks the level, lets it through under control, and keeps the land dry when the water outside rises.

## How it works

Two binaries (ADR-0006):

- **`sluis`** runs on every developer machine and CI runner. It speaks the native registry protocols on a loopback port, keeps a content-addressed cache, works offline, and talks only to central.
- **`sluis-central`** runs once per organization. It is the only component that talks to the public registries. It fetches each artifact once, verifies it, computes its facts, stores it, and serves each team under its own path with the team's policy applied.

The security model, in the order decisions are made:

- **Default allow, automatic gates, retroactive block** (ADR-0003). There's no allowlist and no human approval per package, because most compromises are new versions of packages already in use. The controls that stop them are automatic.
- **Facts once, policy per team.** Central does the expensive, objective work once: hashes, CVE and malware advisories, typosquat score, install-time code, project health, publish time, licence. Each team's policy is a pure function over those facts.
- **Stricter only.** The security team owns the baseline. Teams may only tighten it; a rule that would loosen it is rejected when it's loaded.
- **Pull, not push** (ADR-0002). Policy and facts reach every machine as signed, versioned snapshots that are polled. A machine that can't refresh for 10 minutes stops resolving anything new. Offline mode is explicit, for building on a plane.

## What the spike taught us

Spike 001 put cargo through a pass-through proxy against the real crates.io and tested the failure paths. Its findings shape the design:

- **Integrity is anchored in the index.** cargo verifies each crate against the index `cksum` and refuses a tampered one (tested with one flipped byte). So central must verify every artifact against the **upstream** index before storing it, and must never serve an index it didn't get from upstream or from its own verified store. The same holds for npm (`dist.integrity`) and PyPI (file hashes).
- **The delay rule works by filtering the index.** cargo chooses "latest" itself from the index, so holding back a new version means serving an index without it (and a changed ETag), not redirecting a request. The same applies to npm packuments and PyPI's simple API.
- **With a lockfile and a warm cache, cargo makes no requests at all.** Only resolving touches the index. Offline mode is therefore natural for cargo, CI with committed lockfiles barely needs the proxy, and central's availability matters most for fresh machines and updates.
- **A hanging proxy is worse than a missing one.** A stalled proxy blocks cargo for about 90 seconds; a missing one fails in seconds. sluis must fail fast and never hang a build.
- **Error bodies are the user interface.** When sluis refuses something, the text it returns is what the developer reads in cargo's error. It must say why: upstream down, kill switch, delay, exclusion, policy.
- **cargo accepts plain HTTP on loopback**, and conditional requests pass through cleanly as `304`. The local leg needs no TLS; the central leg needs mTLS and upstream keep-alive, because a new TLS handshake per request costs 30 to 140 ms.
- **Build-time code is supply chain too.** Even two direct dependencies (rustls, webpki-roots) bring build-time crates that run a C compiler. The audit scope includes build dependencies, not just the binary.

## Principles

- **From working to working.** Every step ends with a system that works against the real registries (see [plan.md](plan.md)). Rust goes deep before any other registry goes wide.
- **The safest Rust we can write.** Minimal dependencies (ADR-0001): TLS and crypto from rustls with ring, everything else written in-tree. Security properties are checked at compile time with mvl-rust (ADR-0004): upstream bytes are `Tainted` until hash verification makes them `Verified`, policy evaluation has no effects, parsers never panic, and there is no `unsafe`.
- **Generation over libraries.** Writing a small, audited implementation is often cheaper than trusting an external maintainer forever. sluis applies to itself what it enforces for others.
- **Sovereign by construction.** Everything sluis needs runs on infrastructure you choose. Nothing in it phones home, and its own supply chain is as small as we can make it.
- **Real upstreams in tests** (ADR-0005), with a temporary local test server only for the cases the real world can't produce on demand.

## Scope

**In, in this order:** Rust, then JavaScript (npm, pnpm, yarn, bun), then Python (uv, pip), then Go (including the checksum database). Then full facts and team policy, and finally sovereignty and operations: retention, kill switches, the exit drill, S3 storage, redundant central.

**Out of scope for v1:**

- Publishing: sluis proxies fetches; publishing goes to an internal registry directly.
- Per-package human approval by default (a team may opt in).
- Sandboxed behavioral analysis of packages.
- Container images, CI actions, git source mirrors and the Nix binary cache: planned, after v1.

## Why it matters beyond one organization

sluis is a working piece of a larger position: that European organizations can build and run software without depending on a few non-EU services, and that assurance makes AI-generated code trustworthy enough to prefer generating over importing. A supply chain proxy that keeps building when upstream is cut, and whose own security claims are machine-checked, is that position made concrete.
