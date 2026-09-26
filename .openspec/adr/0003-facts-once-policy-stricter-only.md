# 0003: Facts once centrally; security baseline, teams only tighten; two components

**Status:** Accepted · **Date:** 2026-09-26

## Context

The goal of sluis is to keep compromised packages out of builds. Most real compromises are **new versions of packages already in use** (event-stream, ua-parser-js, xz, the tj-actions tag hijack), not new packages. A human approving every new package mostly slows developers down and does little against that threat.

Scanning is expensive and objective: hashing, CVE lookup, typosquat scoring, install-script detection, project health. Policy is cheap and differs per team: a team building for a regulated customer wants stricter rules than a prototyping team. Doing the expensive part once and the cheap part per team gives both consistency and autonomy.

## Decision

**Default allow, automatic gates, retroactive block.** There is no allowlist and no per-package approval by default.

**Facts are computed once, on central.** When any team first requests an artifact, central fetches it from upstream, verifies its hash and computes its facts:

- hashes (and whether they match the upstream-published hash)
- vulnerabilities (OSV.dev), including malware advisories (`MAL-`)
- typosquat score against the most popular names in that registry
- install-time code (npm lifecycle scripts, Python build hooks, Rust `build.rs`)
- OpenSSF Scorecard, where available
- upstream publish time
- licence

Facts are stored as a **signed CycloneDX sidecar** next to the artifact. Facts change over time: central rescans stored artifacts against new advisory data and publishes signed fact updates (ADR-0002). A newly discovered CVE therefore blocks already-cached artifacts, under each team's policy, without rescanning.

**Policy is layered, stricter only.**

- The **security team owns the baseline**: the delay (cooling-off period for new versions), CVE thresholds, the malware rule, integrity, dependency-confusion protection for internal namespaces, and the kill switch per upstream.
- A **team may only add stricter rules**: a longer delay, a lower CVE threshold, licence restrictions, or an opt-in "new packages need approval".
- Policy is declarative, kept in git and changed by pull request. Evaluation is a **pure function** of facts and policy (ADR-0004), so it is deterministic, cheap and fully testable.
- The effective policy of a team is the baseline combined with the team's rules. A team rule that would loosen the baseline is rejected when the policy is loaded, not silently ignored.

**Two components.** Because team policy is data, central evaluates it per team under `/t/<team>/...`. There is no separate team server. A physical team gateway is only needed for segregated networks (for example a customer environment); it speaks the same protocol to central as a local proxy does.

## Consequences

- One place scans; the second team asking for a package costs nothing.
- The delay rule splits cleanly: the publish time is a fact, the number of days is policy.
- Teams can't weaken security, and the security team doesn't have to approve every team's choices.
- Central is a single logical point of failure for resolving *new* artifacts. Cached artifacts keep working locally (ADR-0002), and central itself must be deployed redundantly.
