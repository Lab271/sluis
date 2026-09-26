---
domain: central
version: 0.1.0
status: draft
date: 2026-09-26
---

# 002: Central

Central is the organization's single server: it computes facts once, applies the security baseline plus each team's stricter rules, stores every artifact once, and is the only component that talks to upstream (ADR-0003). Paths in `**Implementation:**` and `**Tests:**` are planned.

### Requirement 1: Fact factory [MUST]

On the first request for an artifact, central SHALL fetch it from upstream, verify its bytes against the upstream-published hash before storing them, and compute its facts: vulnerabilities and malware advisories (OSV.dev), typosquat score, install-time code, OpenSSF Scorecard where available, upstream publish time, and licence. Facts SHALL be stored as a CycloneDX sidecar signed by central.

**Implementation:** `src/central/facts.rs`, `src/central/fetch.rs`

#### Scenario: hash mismatch is never stored

- GIVEN the fake upstream serves bytes that don't match its published hash
- WHEN a team requests the artifact
- THEN central stores nothing, refuses the request, and records an integrity incident

**Tests:** `tests/component/central_fetch.rs::hash_mismatch_refused`

#### Scenario: facts are computed once

- GIVEN two teams request the same new artifact
- WHEN both requests complete
- THEN the fake upstream received exactly one download request, and both teams got results based on the same signed sidecar

**Tests:** `tests/component/central_facts.rs::computed_once`

### Requirement 2: Fact refresh [MUST]

Central SHALL rescan stored artifacts against new advisory data and publish signed fact updates as snapshots (ADR-0002).

**Implementation:** `src/central/rescan.rs`

#### Scenario: a new CVE blocks a cached artifact

- GIVEN a cached artifact that passed a team's policy
- WHEN a new advisory above that team's threshold appears and the rescan runs
- THEN the next fact snapshot marks it, and the team's endpoint refuses it

**Tests:** `tests/component/central_facts.rs::new_cve_blocks_cached`

### Requirement 3: Stricter-only policy [MUST]

The effective policy for a team SHALL be the security baseline combined with the team's own rules. A team rule that would loosen the baseline SHALL be rejected when the policy is loaded. Policy evaluation SHALL be a pure function of facts, policy and the current time passed in as a value (ADR-0004).

**Implementation:** `src/policy/load.rs`, `src/policy/eval.rs`

#### Scenario: a loosening rule is rejected

- GIVEN a baseline delay of 3 days
- WHEN a team policy sets a delay of 1 day
- THEN loading fails with an error naming the rule, and the previous policy stays in force

**Tests:** `tests/unit/policy_load.rs::loosening_rejected`

#### Scenario: a stricter rule applies to that team only

- GIVEN team A sets a delay of 14 days and team B has no rule
- WHEN both request a version published 5 days ago
- THEN team A is refused and team B is served

**Tests:** `tests/component/central_policy.rs::stricter_team_rule`

### Requirement 4: Baseline gates [MUST]

The baseline SHALL support these gates, each evaluated from facts: the delay rule (minimum age of a version), malware advisories, a CVE severity threshold, typosquat score, install-time code, dependency confusion (internal namespace names never resolve upstream), and an exclusion list.

**Implementation:** `src/policy/gates.rs`

#### Scenario: a version younger than the delay is not resolved as latest

- GIVEN a package whose newest version is 1 day old and the delay is 3 days
- WHEN a client resolves the latest version
- THEN it receives the newest version that is at least 3 days old

**Tests:** `tests/component/central_policy.rs::delay_rule_latest`

#### Scenario: a malware advisory blocks every team

- GIVEN an artifact with an OSV `MAL-` advisory
- WHEN any team requests it
- THEN central refuses it, regardless of team rules

**Tests:** `tests/component/central_policy.rs::malware_blocks_all`

#### Scenario: dependency confusion is blocked

- GIVEN the internal namespace `@sbp/` and a public package `@sbp/utils` upstream
- WHEN a client requests `@sbp/utils`
- THEN central never resolves it from upstream

**Tests:** `tests/component/central_policy.rs::dependency_confusion`

### Requirement 5: Per-team endpoints and authentication [MUST]

Central SHALL serve each team under `/t/<team>/` and SHALL require a client certificate that maps to that team. A connection without a valid certificate SHALL be refused during the TLS handshake.

**Implementation:** `src/central/routes.rs`, `src/tls/server.rs`

#### Scenario: no certificate, no connection

- GIVEN central requires client certificates
- WHEN a client connects without one
- THEN the TLS handshake fails and no HTTP request is processed

**Tests:** `tests/component/central_tls.rs::no_client_cert_refused`

#### Scenario: a certificate can't reach another team

- GIVEN a certificate issued for team A
- WHEN it requests `/t/team-b/cargo/index/config.json`
- THEN central responds 403

**Tests:** `tests/component/central_tls.rs::cross_team_refused`

### Requirement 6: Storage with sidecars [MUST]

Central SHALL store every artifact once, keyed by registry, name, version and digest, in a filesystem or S3-compatible backend, with its signed fact sidecar next to it.

**Implementation:** `src/store/mod.rs`, `src/store/fs.rs`, `src/store/s3.rs`

#### Scenario: the same suite passes on both backends

- GIVEN the component suite
- WHEN it runs once against the filesystem backend and once against Garage
- THEN both runs pass with identical results

**Tests:** `tests/component/store.rs::fs_and_s3_equivalent`

### Requirement 7: Survives upstream [MUST]

Central SHALL keep every artifact that a build has used, together with the metadata needed to resolve it, for as long as it's referenced. An upstream removal SHALL be treated as a signal, not a delete: removals for security reasons enter the exclusion list; other removals are kept and flagged for review.

**Implementation:** `src/central/retention.rs`

#### Scenario: an unpublished package keeps building

- GIVEN a fixture package that builds have used
- WHEN the fake upstream unpublishes it
- THEN clients still resolve and download it, and central flags it for review

**Tests:** `tests/component/central_retention.rs::unpublish_is_signal`

### Requirement 8: Kill switch per upstream [MUST]

Central SHALL allow the security team to cut an upstream per registry, per host or per jurisdiction. While cut, known versions SHALL keep resolving from the store and new versions SHALL NOT be fetched.

**Implementation:** `src/central/killswitch.rs`

#### Scenario: builds survive a cut upstream

- GIVEN every upstream is cut
- WHEN the end-to-end suite runs for projects whose dependencies are stored
- THEN every build succeeds, and a request for a version that isn't stored fails with a kill-switch error

**Tests:** `tests/e2e/killswitch.rs::all_upstreams_cut`

### Requirement 9: Break glass through the gate [SHOULD]

Central SHOULD support an expedite request that, after approval by the security team, skips only the delay rule for one artifact version. Every other gate SHALL still apply, and the decision SHALL be logged.

**Implementation:** `src/central/breakglass.rs`

#### Scenario: expedite still checks integrity

- GIVEN an approved expedite for a version with a hash mismatch
- WHEN a client requests it
- THEN central still refuses it

**Tests:** `tests/component/central_policy.rs::breakglass_keeps_gates`

### Requirement 10: Blast radius query [SHOULD]

From uploaded audit logs, central SHOULD answer which teams, machines and builds fetched a given artifact version, and when.

**Implementation:** `src/central/blast.rs`

#### Scenario: find every consumer of a compromised version

- GIVEN audit logs from three local proxies
- WHEN the security team queries a version
- THEN central lists every fetch of it, with team, machine, time and snapshot version

**Tests:** `tests/component/central_blast.rs::consumers_of_version`

### Requirement 11: Wider mirror scope [MAY]

Central MAY mirror container images (OCI), CI actions, the git sources of direct dependencies (into Forgejo), and the Nix binary cache, under the same retention and kill-switch rules. This is out of scope for the first release.

**Implementation:** _planned_
