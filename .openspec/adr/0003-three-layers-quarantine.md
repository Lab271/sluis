# 0003: Three layers: upstream, gate (quarantine), downstream

**Status:** Accepted · **Date:** 2026-09-26 · **Amended:** #259 (the delay is the primary quarantine; the quarantine states) · **See also:** `.openspec/state-model.md` (the states and transitions together, checked with Z3)

## Context

sluis has to keep compromised packages out of builds. Most real compromises are **new versions of packages already in use** (event-stream, ua-parser-js, xz, Axios in March 2026), not new packages, so a human approving every new package mostly slows developers down. Scanning is expensive and objective; policy is cheap and differs per team. And clients live everywhere: laptops, persistent CI runners, ephemeral CI jobs, segregated networks.

An earlier design split sluis into a "local" and a "central" component. That named deployments, not responsibilities, and forced the question of which box does what. Responsibilities are clearer.

## Decision

**sluis is three layers.** Each layer is a registry to the layer below it: it speaks the native protocol (plus sluis extensions for facts and snapshots), rewrites metadata URLs to point at itself, and caches. On a miss it asks the layer directly above, never one further up.

**Layer 1, upstream.** Fetches from the public registries and from internal ones, keeps a raw mirror of everything that was ever used, and honors the kill switch per upstream, host and jurisdiction. It's the only layer that talks to the outside world.

**Recall overrides retention.** Keeping what was used is what lets builds survive an upstream that disappears, but a mirror that keeps everything also keeps what turns out to be malicious. The Go module mirror kept a backdoored typosquat of BoltDB available for more than three years after the source repository was cleaned up. So retention and serving are separate: a recalled or blocked artifact stays in the mirror as evidence and is **never served**, however long it's kept.

**Layer 2, gate.** Every artifact enters **quarantine** on first fetch and is released only when the gates pass:

```
fetched ──▶ QUARANTINED ──(integrity ✓, delay expired, no advisory)──▶ RELEASED
                ▲                                                        │
                └──────────── recalled (new advisory on rescan) ◀────────┘
                                          └──▶ BLOCKED (malware, exclusion)
```

- The **delay is the primary quarantine mechanism**: "latest" resolves to the newest version at least *N* days old. Advisories, the security baseline and the typosquat check are how a version is quarantined for good. Break glass (secondary, spec 002 Req 9) is early release: it skips the delay, never integrity or advisories.
- **Quarantine states.** `recalled` is reversible (released ⇄ recalled). `blocked` is permanent: once a version is blocked it never goes back, except through the secondary exception path (early release, or the breaking class), each with one named approver and a log entry. The breaking class is named here but not yet defined; its definition is open.
- **Re-validation is a recall**: rescans move a released artifact back to quarantine or to blocked.
- Layer 2 computes **facts once** per artifact version (hashes, advisories, typosquat score, install-time code, project health, publish time, licence), stores them as signed records, and enforces the **security baseline**, which the security team owns.
- Metadata served downward is **a view of the released set**: index files, packuments and simple API pages are built from released versions only. That's how the delay rule works for clients that pick "latest" themselves (spike 001, finding 2).
- Layer 2 is **team-agnostic**.

**Layer 3, downstream.** Serves the native tools on loopback, keeps a content-addressed cache, works offline, fails fast, audits lockfiles, and applies **team rules**.

- Team rules are **stricter only**. The security baseline is already enforced by layer 2; a team may add a longer delay, a lower CVE threshold, licence limits, or opt-in approval for new packages, never loosen anything. A rule that would loosen the baseline is rejected when it's loaded.
- Evaluation is a **pure function** of facts, policy and the current time passed in as a value (ADR-0004).
- **A layer-3 instance is single-tenant**: one team policy, one cache, one upstream. Multi-tenancy is composition, not logic inside layer 3.
- Stacking is harmless: a laptop's layer 3 with team rules on top of a team layer 3 with the same rules filters twice, and stricter-only means that can never let anything extra through.

**Where team rules run.** In every layer 3: on laptops, in CI jobs (`sluis ci`, ADR-0007), and in optional **team deployments**, a layer 3 on its own machine for a team that needs locality (a segregated or customer network, heavy CI near the runners). A team layer can also be **hosted by the server** as a tenant, for systems that genuinely can't run sluis themselves; that's an option, not the default.

**Data plane and control plane.** Content moves through the layers on a **data plane** that is one way and read-only: downward from upstream through the gate to the downstreams, `GET` and `HEAD` only, never changing state. Everything that changes state, from enrollment, CI token exchange and a policy reload to every human action, goes through a separate **control plane** (ADR-0008). A downstream that is compromised can therefore only read.

## Consequences

- One place scans; the second request for an artifact costs nothing.
- The server (layers 1 and 2) never needs to know about teams, which keeps it small and its public surface narrow.
- A tampered or buggy layer 3 can at worst skip its own extra restrictions; it can never get past the baseline.
- The server is a single logical point for resolving *new* artifacts. Every layer 3 keeps working from its cache, and the server must run redundantly.
