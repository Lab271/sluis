---
domain: server
version: 0.2.0
status: draft
date: 2026-09-26
---

# 002: Server (layers 1 and 2)

The server is layer 1 (upstream) and layer 2 (gate) of sluis (ADR-0003), run as `sluis server` or inside `sluis dev` (ADR-0006). Layer 1 is the only part that talks to the public registries; it keeps what was used and honors the kill switch. Layer 2 is a quarantine: it computes facts once, enforces the security baseline, and serves downward only what it released. The states and transitions are in `.openspec/state-model.md`. The server is team-agnostic, public, never anonymous, and talks only to sluis downstreams (ADR-0007). Each requirement links its code in `**Implementation:**` and each scenario its tests in `**Tests:**`; `(planned)` marks what is not built yet (ADR-0024, `make assurance`).

### Requirement 1: Quarantine intake and integrity [MUST]

On the first request for an artifact on the data plane, layer 1 SHALL fetch it from upstream and layer 2 SHALL place it in quarantine. The bytes SHALL be verified against the upstream-published hash (cargo index `cksum`, npm `dist.integrity`, PyPI file hashes, the Go checksum database) before they're stored; a mismatch is never stored. Metadata served downward SHALL be built from the released set only.

**Implementation:** `crates/sluis-core/src/gate.rs`, `crates/sluis-core/src/verified.rs` (integrity and the Released label), `crates/sluis-core/src/book.rs` (the state of each artifact), `crates/sluis-core/src/filter.rs` (metadata from the released set)

#### Scenario: hash mismatch is never stored

- GIVEN the temporary test server serves a genuine index entry with a tampered crate
- WHEN a downstream requests the crate
- THEN nothing is stored, the request is refused with an integrity error, and an integrity incident is recorded

**Tests:** `tests/integration/gate.rs::hash_mismatch_refused`, `tests/integration/quarantine.rs::hash_mismatch_refused`

#### Scenario: a Go module is verified against a proven checksum database record

- GIVEN the test server serves a module, and a checksum database that signs its tree heads with a key of its own
- WHEN a Go client requests the module's zip and `go.mod`
- THEN both are served only because their computed `h1:` hashes equal the record, which layer 1 proved: the head is signed with the database's key, the record is in the head's tree, and the head extends the latest one accepted
- AND a tampered zip, a head signed with another key, and a record not in the tree are each refused, and nothing is stored

**Implementation:** `crates/sluis-core/src/registry/go/sumdb.rs` (the proof), `crates/sluis-core/src/registry/go/h1.rs` (the hash), `crates/sluis-core/src/upstream.rs` (the lookup is answered only once proven)

**Tests:** `tests/integration/go.rs::a_zip_and_a_go_mod_come_through_once_their_hashes_match_the_database`, `tests/integration/go.rs::a_tampered_zip_is_refused_and_not_stored`, `tests/integration/go.rs::a_forged_lookup_is_refused_and_its_module_is_not_served`, `tests/unit/sumdb.rs::a_record_that_is_not_in_the_signed_tree_is_refused`, `tests/unit/sumdb.rs::a_rewritten_log_is_caught_whatever_the_size_of_its_new_head`

#### Scenario: a held version is missing from the metadata

- GIVEN one version of a package is held in quarantine, forced by the test server
- WHEN cargo or npm resolves the package
- THEN the index line and the packument omit that version, its ETag has changed, and `cargo update` and `npm install` resolve the previous version

**Tests:** `tests/integration/quarantine.rs::a_held_version_is_missing_from_cargos_index_and_cargo_update_resolves_the_previous_one`, `tests/integration/quarantine.rs::a_held_version_is_missing_from_the_npm_packument_and_npm_install_resolves_the_previous_one`

#### Scenario: fetched once

- GIVEN two downstreams request the same new artifact
- WHEN both requests complete
- THEN upstream received exactly one download request

**Tests:** `tests/integration/gate.rs::fetched_once`

### Requirement 2: Rescan and recall [MUST]

The gate SHALL rescan stored artifacts when advisory data changes and SHALL recall a released artifact (state `recalled`: kept, never served, reversible) when a new advisory applies. Spec 004 has the rescan rules. Recalls SHALL appear in the next release-state snapshot.

**Implementation:** `crates/sluis-core/src/rescan.rs`

#### Scenario: a new advisory recalls a cached artifact

- GIVEN a released artifact that downstreams have cached
- WHEN a malware advisory for it appears and the rescan runs
- THEN the next snapshot marks it recalled, and downstreams refuse it and fail lockfile audits that contain it

**Tests:** `tests/integration/recall.rs::advisory_recalls_cached`

### Requirement 3: Security baseline [MUST]

The gate SHALL enforce the security baseline, loaded from a policy file kept in git, and nothing else: it holds no team rules (team rules live in downstreams, spec 001, Req 9). Evaluation SHALL be a pure function of facts, policy and the current time passed in as a value (ADR-0004).

**Implementation:** `crates/sluis-core/src/policy/baseline.rs`

#### Scenario: the baseline is the same for every client

- GIVEN two downstreams of different teams
- WHEN both request a version the baseline blocks
- THEN the gate refuses it for both, before any team rule is involved

**Tests:** `tests/integration/baseline.rs::baseline_for_everyone`

### Requirement 4: Baseline gates [MUST]

The baseline SHALL support these gates: the **delay rule** as the quarantine period (a version is released only when it's at least *N* days old, and metadata downward omits younger versions with a changed ETag; publish time from the registry's metadata, cargo's `pubtime` in the index and npm's `time` map in the full packument, PyPI's file `upload-time`, and for Go the time index.golang.org first listed the version, not `.info`'s `Time`, which is the commit time an author can set; falling back to the time the gate first saw the version where a registry doesn't provide one, and for Go while the index is not yet read); an **exclusion list**, maintained through `sluis admin`, which edits the policy file (an admin API is planned, Req 16) (package, optional version range, reason, timestamp); **dependency confusion** (a name in an internal namespace never resolves from a public registry, only from the internal upstream, Req 20); **malware advisories** from OSV.dev (`MAL-`), always blocking; **vulnerabilities** from OSV.dev above a severity threshold; and a **look-alike check** (edit distance of at most `typosquat_distance` against the most popular names in that registry), which holds a look-alike for review until the policy allows the name rather than blocking it; Go has no such list (ADR-0017), and its exclusion ranges are written as npm writes them, with or without the `v`.

**Implementation:** `crates/sluis-core/src/policy/baseline.rs`, `crates/sluis-core/src/gate.rs`, `src/cli/admin.rs`, `crates/sluis-core/src/registry/go/index.rs` (Go's publish time, ADR-0016)

#### Scenario: a version younger than the delay isn't visible

- GIVEN a crate whose newest version is 1 day old and a delay of 3 days
- WHEN cargo resolves the latest compatible version
- THEN it gets the newest version that is at least 3 days old

**Tests:** `tests/integration/gates.rs::delay_hides_young_version`

#### Scenario: a Go version the index says is young is left out, whatever `.info` says

- GIVEN a module with `v1.0.0` (older than the feed) and `v1.1.0` first listed by the index an hour ago, whose `.info` `Time` is years ago, and a delay of 3 days
- WHEN go asks for the module's `list` and `@latest`, and for `v1.1.0` directly
- THEN `list` names only `v1.0.0`, `@latest` is `v1.0.0`, and the `.info`, `.mod` and `.zip` of `v1.1.0` are refused naming the delay, while those of `v1.0.0` are served

**Tests:** `tests/integration/go.rs::a_version_published_an_hour_ago_is_left_out_and_latest_is_the_one_before`, `tests/integration/go.rs::listing_a_module_with_hundreds_of_versions_is_one_fast_request`, `tests/unit/goindex.rs::the_table_says_when_holds_it_and_nothing_until_it_is_complete`

#### Scenario: dependency confusion is blocked

- GIVEN the internal namespace prefix `acme-`, no internal registry serving `acme-tools`, and a public crate `acme-tools` on crates.io
- WHEN a downstream requests `acme-tools`
- THEN the gate never resolves it from upstream

**Tests:** `tests/integration/internal_upstream.rs::dependency_confusion`

### Requirement 5: Public, never anonymous [MUST]

The server SHALL be reachable over the public internet and SHALL refuse every unauthenticated request, metadata included. Long-lived downstreams SHALL authenticate with a client certificate (a missing one fails the TLS handshake); CI jobs SHALL authenticate with a short-lived token obtained by exchanging the job's OIDC token, whose claims are recorded. Unauthenticated requests SHALL be rejected after reading only the request line and minimal headers. The HTTP layer SHALL enforce header and body limits, timeouts, slow-client protection and rate limits per identity.

**Implementation:** `crates/sluis-core/src/http/tls.rs`, `crates/sluis-core/src/http/limits.rs`, `src/identity/oidc.rs` (planned)

#### Scenario: no certificate, no connection

- GIVEN the server requires client certificates on its mTLS listener
- WHEN a client connects without one
- THEN the TLS handshake fails and no HTTP request is processed

**Tests:** `tests/unit/identity.rs::no_client_cert_refused`

#### Scenario: an OIDC exchange for a CI job

- GIVEN a CI job with a valid OIDC token from a trusted issuer and allowed claims
- WHEN `sluis ci` exchanges it
- THEN it receives a token valid for minutes, and the audit log records the job's organization, repository and branch

**Tests:** (planned)

#### Scenario: anonymous metadata is refused

- GIVEN no credential
- WHEN a request for `/cargo/index/config.json` arrives
- THEN the server responds 401 without evaluating the path

**Tests:** `tests/unit/identity.rs::anonymous_metadata_refused`

### Requirement 6: Storage and the artifact record [MUST]

The server SHALL store every artifact once, content-addressed, in a filesystem or S3-compatible backend. The signed sidecar SHALL be the source of truth for each artifact's record: a CycloneDX document next to the artifact, signed by the server, holding its hashes, package URL, origin, licence, first-seen and publish times, facts and current state (quarantined, released, recalled or blocked), rewritten and re-signed at every change. There SHALL be no database as the source of truth; history of state changes SHALL be kept in the decision log (ADR-0012). The server MAY keep a db-core row table as a derived query index (planned, ADR-0019: today the book is an in-memory map rebuilt from the sidecars) of the sidecars, logs and OSV data: rebuildable at any time, written by the server alone, never consulted by the gate (ADR-0019). Stored artifacts SHALL be re-verified periodically against their recorded hashes.

**Implementation:** `crates/sluis-core/src/mirror.rs` (blobs), `crates/sluis-core/src/record.rs` (the sidecar), `crates/sluis-core/src/book.rs` (writing, re-signing, the index), `crates/sluis-core/src/keys.rs`, `crates/sluis-core/src/reverify.rs`

#### Scenario: the same suite passes on both backends

- GIVEN the end-to-end suite
- WHEN it runs once against the filesystem backend and once against Garage
- THEN both runs pass with identical results

**Tests:** `scripts/e2e-container.sh`

#### Scenario: a sidecar for every stored artifact

- GIVEN a crate that passed quarantine
- WHEN its store entry is inspected
- THEN a CycloneDX sidecar with its hashes, purl, origin and licence sits next to it, with a valid server signature

**Tests:** `tests/integration/record.rs::sidecar_for_every_stored_artifact`

#### Scenario: a tampered sidecar isn't served

- GIVEN a stored artifact whose sidecar is edited by hand
- WHEN a downstream requests the artifact, or the server restarts
- THEN the artifact is held and the sidecar is reported as an integrity incident

**Tests:** `tests/integration/record.rs::a_tampered_sidecar_is_not_served`, `tests/integration/record.rs::an_unsigned_sidecar_at_startup_is_an_incident_and_the_artifact_stays_held`

#### Scenario: re-verification catches a modified blob

- GIVEN a stored blob is modified on disk
- WHEN the re-verification job runs
- THEN the artifact is back in quarantine with an incident recorded, and the modified bytes are never served

**Tests:** `tests/integration/record.rs::reverify_catches_tamper`

### Requirement 7: Survives upstream [MUST]

Layer 1 SHALL keep every artifact a build has used, together with the metadata needed to resolve it, for as long as it's referenced. An upstream removal SHALL be treated as a signal, not a delete: removals for security reasons enter the exclusion list; other removals are kept and flagged for review. **Recall overrides retention:** a recalled or blocked artifact SHALL stay in the mirror as evidence and SHALL NOT be served, however long it's kept (ADR-0003).

**Implementation:** `crates/sluis-core/src/mirror.rs`, `crates/sluis-core/src/upstream.rs`

#### Scenario: an unpublished crate keeps building

- GIVEN a crate that builds have used
- WHEN the temporary test server stands in for an upstream that no longer serves it
- THEN downstreams still resolve and download it, and the server flags it for review

**Tests:** `tests/integration/retention.rs::unpublished_crate_keeps_building`

#### Scenario: a recalled artifact is kept but never served

- GIVEN a crate that builds have used and that is later recalled after a malware advisory
- WHEN a downstream requests it, and when an operator inspects the mirror
- THEN the request is refused with the advisory named, and the artifact is still in the mirror, marked recalled

**Tests:** `tests/integration/retention.rs::recalled_kept_never_served`

### Requirement 8: Kill switch per upstream [MUST]

Layer 1 SHALL allow the security team to cut an upstream per registry, per host or per jurisdiction. While cut, known versions SHALL keep resolving from the mirror and new versions SHALL NOT be fetched, with a refusal body naming the kill switch.

**Implementation:** `crates/sluis-core/src/upstream.rs`, `crates/sluis-core/src/policy.rs`

#### Scenario: builds survive a cut upstream

- GIVEN every upstream is cut
- WHEN the end-to-end suite runs for projects whose dependencies are stored
- THEN every build succeeds, and a request for a version that isn't stored fails with a kill-switch error

**Tests:** `tests/integration/killswitch.rs::all_upstreams_cut`, `tests/integration/pypi.rs::the_exit_drill_installs_with_the_index_cut`, `tests/integration/go.rs::the_exit_drill_builds_with_the_proxy_cut`

### Requirement 9: Exception path [SHOULD]

The delay is the primary quarantine (ADR-0003). The gate SHOULD support two secondary exceptions, each with one named approver and a reason, each writing a `decisions` log entry, and neither skipping integrity or advisories: (a) early release, which releases a quarantined version before its delay has passed; (b) the breaking class, which lets a blocked version through. Every other gate SHALL still apply. The breaking class is named but not yet defined; its definition is open. What exists is the exception that lifts a `blocked` version with one named approver and a reason (`sluis server release --exception-approved-by`, spec 005 Req 9). Early release, the breaking class and the second approver are planned.

**Implementation:** (planned)

#### Scenario: an early release still checks integrity

- GIVEN an approved early release for a version with a hash mismatch
- WHEN a downstream requests it
- THEN the gate still refuses it

**Tests:** (planned)

### Requirement 10: Blast radius, history and SBOM [SHOULD]

From its `downloads` log table, where the gate records each artifact it hands out and to whom (the client certificate's fingerprint, its CA's fingerprint and its enrolment over mTLS, else anonymous, and never an address; ADR-0023, ADR-0036), and from the artifact records, the server SHOULD answer which machines, CI jobs and builds fetched a given artifact version and when, and whether it was already known to be bad when it was cached. It SHOULD answer, per package URL, whether it came through sluis and with which facts: today `GET /-/sluis/review?purls=…` on the data plane, which the client calls with a list of package URLs, so the server never receives the SBOM itself. Taking a build-time SBOM and feeding Dependency-Track with enriched SBOMs, so new advisories are correlated with deployed applications there rather than in sluis, is planned (spec 003, Req 11).

**Implementation:** `crates/sluis-core/src/servedlog.rs` and `crates/sluis-core/src/http/server.rs` (the downloads log and who asked), `crates/sluis-core/src/review.rs` (reading SBOMs and package URLs, the findings), `crates/sluis-core/src/gate.rs::review_answer` (GET /-/sluis/review?purls=… on the data plane, #268), `src/cli/sbom.rs` (sluis sbom check reads the SBOM and asks in batches); the blast-radius query is planned (#216)

#### Scenario: the gate logs who downloads

- GIVEN a downstream that fetches two artifacts, a `HEAD`, an index and a missing artifact through the gate
- WHEN the gate's `downloads` table is read
- THEN it holds exactly the two artifacts, in order, each with the caller's identity (anonymous on a plain listener), the package URL and the hash of the bytes handed out, and no address

**Tests:** `tests/integration/record.rs::the_gate_logs_each_download_without_the_callers_address`, `tests/integration/mtls.rs::a_proxy_resolves_through_a_server_over_mtls`

#### Scenario: the users of a component are counted by enrolment

- GIVEN `downloads` rows of one enrolment over two renewed certificates, a certificate without an enrolment and a row from before #472
- WHEN the users of the component are counted
- THEN the enrolment counts once, the certificate once and the old row by its name

**Tests:** `tests/unit/request_identity.rs::the_users_of_a_component_are_counted_by_enrolment`

#### Scenario: find every consumer of a compromised version

- GIVEN downloads by three downstreams, one of them a CI job
- WHEN the security team queries a version
- THEN the server lists every fetch of it, with machine or job identity, time and snapshot version

**Tests:** (planned)

#### Scenario: a component that bypassed sluis

- GIVEN a build SBOM with one component that sluis never served
- WHEN it's submitted for enrichment
- THEN that component is marked as not having come through sluis

**Tests:** `tests/integration/sbom.rs::an_sbom_is_reviewed_against_what_the_server_knows`, `tests/unit/review.rs::what_fails_and_what_warns`

#### Scenario: a developer's SBOM is reviewed

- GIVEN a server that released one package and recalled another, both fetched through a proxy, so the gate logged who downloaded them
- WHEN a developer runs `sluis sbom check` on a CycloneDX SBOM listing those two, a package that never came through sluis and a Maven package
- THEN the recalled package and the unknown one fail (exit 1) naming why, the Maven package is reported as not checked, and the released one shows its state, first-seen time, the advisories then and now, and its one user

**Tests:** `tests/integration/sbom.rs::an_sbom_is_reviewed_against_what_the_server_knows`, `tests/integration/sbom.rs::an_sbom_that_came_entirely_through_sluis_passes`

### Requirement 11: Wider mirror scope [MAY]

Layer 1 MAY mirror CI actions, the git sources of direct dependencies (into Forgejo), and the Nix binary cache, under the same retention, recall and kill-switch rules. This is out of scope for the first release. Container images (OCI) are planned as their own epic (plan, E13) and will get their own requirements after its build-or-integrate spike.

**Implementation:** (planned)

### Requirement 12: The remaining facts [SHOULD]

The gate SHOULD compute, once per artifact version, beyond the baseline facts of Req 4: install-time code, OpenSSF Scorecard where available, licence, upstream publish time, and a risk score combining maintenance, CVE history and origin. Facts SHALL be recorded in the artifact record, so downstreams can apply team rules over them. Built today: the publish time, licence and yanked flag (`facts.rs`), and install-time code for PyPI (sdists and `.pth` files, spec 004 Req 8); npm lifecycle scripts and Rust `build.rs` (spec 004 Req 9), Scorecard, the risk score and signed fact snapshots are planned.

**Implementation:** `crates/sluis-core/src/facts.rs`

#### Scenario: a .pth file is recorded as install-time code

- GIVEN a Python wheel that contains a `.pth` file
- WHEN it passes through quarantine
- THEN its record marks install-time code, naming the file

**Tests:** `tests/integration/facts.rs::pth_file_detected`

### Requirement 13: Snapshots [MUST]

The server SHALL publish a signed (Ed25519), versioned snapshot with a monotonically increasing sequence number, holding the withdrawn set (recalled and blocked artifacts) and a digest of the policy in force,  served as static, cacheable metadata with `ETag` for conditional polling (ADR-0002). What a snapshot holds, and how release state is asked for per package, is ADR-0013; spec 006 Req 6 covers signing, rollback and staleness.

**Implementation:** `crates/sluis-core/src/snapshot.rs`

#### Scenario: an unchanged snapshot costs one small request

- GIVEN a downstream holding the latest snapshot
- WHEN it polls with `If-None-Match`
- THEN the server responds 304 with no body

**Tests:** `tests/integration/snapshot.rs::unchanged_is_304`

### Requirement 14: Two listeners [MUST]

The server SHALL separate a **data plane** on a dedicated proxy port from a **control plane** on the control port (default `127.0.0.1:7273`; the gate's data plane is 7272, the proxy's 7271 and the web pages 7274 and 7275), with separate limits and threads (ADR-0008). Port 443 for a public control plane is the intended deployment, behind a reverse proxy, not something the server binds. The data plane SHALL be one-way and read-only: it SHALL accept only `GET` and `HEAD` for artifacts, metadata and snapshots, SHALL NOT set cookies or serve HTML, and SHALL change no server state. Every state change SHALL go through the control plane: machine calls (enrollment, built with `enroll-ca` set: `GET /control/v1/enroll/ca`, `POST /control/v1/enroll` and `POST /control/v1/renew`, ADR-0028; the OIDC exchange for CI jobs, planned; policy reload, built: `POST /control/v1/reload`); an SBOM review is a read, so it is a `GET` on the data plane (#268) and human access at the deployment's access level (Req 15). Browser sessions SHALL use CSRF protection and strict security headers; the CLI SHALL use bearer tokens (planned: no browser session or bearer token exists yet).

**Implementation:** `crates/sluis-core/src/control.rs`, `crates/sluis-core/src/http/server.rs`, `crates/sluis-core/src/protocol.rs`, `crates/sluis-core/src/gate.rs::handle`

#### Scenario: a flood on one port doesn't starve the other

- GIVEN the management port is saturated with requests
- WHEN a downstream fetches an artifact on the proxy port
- THEN it's served within its normal latency

**Tests:** `tests/integration/listeners.rs::flood_does_not_starve`

#### Scenario: a flood on the proxy port doesn't starve the management port

- GIVEN the proxy port is saturated with connections
- WHEN a client asks for a policy reload on the management port
- THEN it's accepted promptly

**Tests:** `tests/integration/listeners.rs::data_plane_flood_does_not_starve_control`

#### Scenario: the data plane refuses writes

- GIVEN a downstream with a valid client certificate
- WHEN it sends a `POST`, `PUT` or `DELETE` to the proxy port
- THEN the server responds 405 and no state changes

**Tests:** `tests/integration/listeners.rs::data_plane_refuses_writes`

#### Scenario: the data plane sets no cookies and serves no HTML

- GIVEN a registry that answers with `Set-Cookie` and an HTML body
- WHEN a downstream fetches through the proxy port
- THEN the answer carries no cookie, is labelled plain text, and has `X-Content-Type-Options: nosniff`

**Tests:** `tests/integration/listeners.rs::data_plane_sets_no_cookies_and_serves_no_html`

### Requirement 15: Access cascade, enrollment and roles [MUST]

The server SHALL support four levels of human access, chosen per deployment, each including the levels below it (ADR-0008): **(0)** configuration files on the server as the single source of truth, with `sluis admin` on the server itself and reload on `sluis server reload` (a control-plane call) or restart, logging a diff and publishing a new signed snapshot, and refusing a file that doesn't parse with its line while the configuration in force stays; **(1)** human access to the control plane bound to loopback or a private network only; **(2)** local accounts with password (PBKDF2-HMAC-SHA256) and a time-based one-time code, required for admin roles, with rate limiting and lockout; **(3)** SSO through OIDC, Okta first, with the authorization code flow with PKCE in the browser and the device flow for the CLI. Machine calls (enrollment, the OIDC exchange, SBOM review, policy reload) SHALL be available regardless of the level. Enrollment SHALL issue a short-lived client certificate, through a one-time enrollment code at levels 0 to 2 and through SSO at level 3. Roles (security admin, security analyst, team lead, auditor, developer and CI) SHALL come from the configuration files for local accounts and from identity-provider groups under SSO.

**Implementation:** `crates/sluis-core/src/policy/watch.rs::Watched::reload`, `crates/sluis-core/src/control.rs::ControlPlane::reload`, `src/cli/server.rs::reload`, `crates/sluis-core/src/enroll.rs` (invitations), `crates/sluis-core/src/enroller.rs` (redeem, renew), `crates/sluis-core/src/enrolled.rs` (the client's side), `src/cli/enrolling.rs`, `src/cli/login.rs`, `src/identity/local.rs` (planned), `src/identity/sso.rs` (planned), `src/identity/roles.rs` (planned)

#### Scenario: emergency change through the configuration files

- GIVEN the identity provider is unreachable
- WHEN an operator edits the kill-switch file on the server and runs `sluis server reload`
- THEN the upstream is cut, the reload is logged with a diff, and downstreams see the change in their next snapshot

**Tests:** `tests/integration/config_reload.rs::kill_switch_by_file`

#### Scenario: a broken file is refused with its line

- GIVEN a server enforcing a kill switch from its policy file
- WHEN an operator saves the file with a typo and runs `sluis server reload`
- THEN the reload fails naming the file and line, the refusal is logged, and the kill switch in force stays

**Tests:** `tests/integration/config_reload.rs::a_broken_file_is_refused_with_its_line`, `tests/unit/policy.rs::reload_reads_an_edit_the_stamp_missed`

#### Scenario: level 1 exposes no public login

- GIVEN a server configured at level 1
- WHEN a browser from outside the private network requests the web interface
- THEN no connection is accepted for human access, while a CI job's OIDC exchange on the control plane still succeeds

**Tests:** (planned)

#### Scenario: an admin without a one-time code is refused

- GIVEN a server at level 2 and a security admin with a correct password
- WHEN they sign in without a valid one-time code
- THEN the sign-in fails, and repeated failures lock the account

**Tests:** (planned)

#### Scenario: enrollment with a one-time code

- GIVEN an enrollment code issued with `sluis admin enroll --for build-agent-7`
- WHEN a machine runs `sluis login --code` with it, and later tries the same code again
- THEN the first attempt yields a client certificate valid for days, recorded for `build-agent-7`, together with the server's CA and snapshot key, and the second is refused; a server whose CA does not match the invitation's fingerprint is refused before the code is sent; the proxy renews the certificate half way through its life; after `sluis admin revoke build-agent-7` the machine is shut out at its next connection

**Tests:** `tests/integration/enrolling.rs::login_enrolls_a_proxy_and_revocation_shuts_it_out`, `tests/integration/enrolling.rs::a_proxy_renews_a_certificate_that_is_half_way_through_its_life`, `tests/unit/enroller.rs::a_secret_works_once_and_every_refusal_reads_the_same`, `tests/unit/enroller.rs::an_enrolled_client_renews_with_its_certificate_and_only_while_live`, `tests/unit/enrolled.rs::an_answer_with_every_part_is_issued`

#### Scenario: an administrator runs enrollment from the Clients screen

- GIVEN a signed-in administrator on a server with enrollment on
- WHEN they open Clients (next to Served in the menu), mint an invitation for `build-agent-7` and hand the token over
- THEN the Clients screen lists `build-agent-7` as `invited` with the token's expiry and an Expire button; Expire withdraws it with a recorded reason; once redeemed the row is a client with its certificate expiry and Revoke; Admin is the last menu item (ADR-0029)

**Tests:** `tests/unit/admin_screen.rs::the_clients_screen_shows_open_tokens_and_expires_them`, `tests/unit/admin_screen.rs::the_menu_has_clients_not_invitations_and_ends_with_admin`

#### Scenario: enrollment through Okta

- GIVEN a server at level 3 and a developer in the Okta group for developers
- WHEN `sluis login` completes the device flow
- THEN the developer's downstream holds a client certificate valid for days, and the audit log records the person

**Tests:** (planned)

#### Scenario: a team lead can't change the baseline

- GIVEN a team lead signed in at level 2 or 3
- WHEN they try to change the security baseline
- THEN the admin API refuses with 403

**Tests:** (planned)

### Requirement 16: Management API [MUST]

The management port SHALL expose an API (planned: today `sluis admin` edits the policy file on the server's machine and calls no API, spec 005 Req 11), used by `sluis admin` and by a thin server-rendered web interface without a JavaScript framework, for: the quarantine view, incidents (recalls, integrity failures, affected teams and builds), exclusions, the kill switch, break-glass approvals with a second approver, audit-log search, reports, the CI trust configuration, and notifications to affected teams.

**Implementation:** (planned; the local policy editor is `src/cli/admin.rs`, spec 005 Req 11)

#### Scenario: break glass needs two people

- GIVEN a security admin requests early release of a quarantined version
- WHEN no second security admin has approved it
- THEN the version stays in quarantine

**Tests:** (planned)

### Requirement 17: Key management and rotation [MUST]

The server SHALL generate and protect its signing key (for snapshots and sidecars) and its client-certificate CA, SHALL rotate them on a schedule with an overlap period in which downstreams trust both the old and the new key, and SHALL support an emergency rotation after a suspected compromise that downstreams follow without a reinstall.

**Implementation:** `crates/sluis-core/src/keys.rs` (the key; rotation is planned)

#### Scenario: a scheduled rotation doesn't interrupt anyone

- GIVEN downstreams that trust the current signing key
- WHEN the server rotates to a new key
- THEN snapshots signed with either key are accepted during the overlap, and only the new key afterwards

**Tests:** (planned)

#### Scenario: an emergency rotation

- GIVEN a signing key reported as compromised
- WHEN the operator runs the emergency rotation
- THEN downstreams reject snapshots signed with the old key from their next poll, and accept the new key

**Tests:** (planned)

### Requirement 18: Protocol versioning [MUST]

Every request between layers SHALL carry the protocol version. A downstream and a server of adjacent versions SHALL work together; an incompatible pair SHALL refuse with a body that names both versions and what to upgrade. A request MAY also carry `Sluis-Request-Id`, which layer 3 sets and the layers behind it log and forward unchanged; a peer that doesn't send or understand it is not refused, so it needs no protocol version bump (ADR-0018).

**Implementation:** `crates/sluis-core/src/protocol/version.rs`, `crates/sluis-core/src/control.rs`

#### Scenario: an old downstream meets a new server

- GIVEN a downstream one protocol version behind the server
- WHEN it fetches, polls snapshots and calls the control plane
- THEN everything works; two versions behind, it's refused with an upgrade message

**Tests:** `tests/integration/protocol.rs::adjacent_versions_work`, `tests/integration/protocol.rs::two_behind_refused_with_upgrade_message`, `tests/integration/protocol.rs::the_control_plane_takes_adjacent_versions_and_refuses_two_apart`

### Requirement 19: Backup and restore [MUST]

The server SHALL support a consistent backup as a copy of its files: the store with its sidecars (the artifact records), the upstream metadata, the snapshots, the configuration and the keys, plus the log tables (db-core, ADR-0023; not JSONL files), and a restore onto a new machine that downstreams accept without re-enrollment.

**Implementation:** (planned)

#### Scenario: a restored server serves what was kept

- GIVEN a backup taken from a server that has served real projects
- WHEN it's restored onto a fresh machine and downstreams are pointed at it
- THEN every project whose dependencies were kept still builds, and recalled artifacts are still refused

**Tests:** (planned)

### Requirement 20: Internal upstream [MUST]

Layer 1 SHALL support internal registries as additional upstreams, each bound to one or more internal namespaces. Names in an internal namespace SHALL resolve only from that internal upstream, and SHALL pass the same quarantine, record and audit as public artifacts.

**Implementation:** `crates/sluis-core/src/upstream.rs`, `crates/sluis-core/src/policy.rs`

#### Scenario: an internal crate resolves from the internal registry only

- GIVEN an internal namespace prefix `acme-`, an internal registry that serves `acme-utils`, and a public crate `acme-utils` on crates.io
- WHEN a downstream resolves `acme-utils`
- THEN it gets the internal crate, and the public one is never fetched

**Tests:** `tests/integration/internal_upstream.rs::internal_namespace_wins`

#### Scenario: an internal Go module path never reaches the public proxy or checksum database

- GIVEN the internal namespace `corp.example/` for go, an internal registry that serves `corp.example/tools`, and the same path on the public test origin
- WHEN go asks for the module's `list` and `.info`, for a path the internal registry lacks, and for the module's checksum-database lookup
- THEN the documents come from the internal registry, the missing path is missing, the lookup is answered 404 by sluis, and the public origin gets no request (ADR-0017)

**Tests:** `tests/integration/go.rs::an_internal_module_path_never_reaches_the_public_proxy_or_database`

#### Scenario: an internal Go module is held to the hash of its first fetch

- GIVEN an internal Go module served by its internal registry, which no checksum database holds
- WHEN it is fetched through the server, and later the internal registry serves other bytes for the same version while the server's copy is gone
- THEN the first fetch is served and its `h1:` kept in the record; the later one is refused as an integrity mismatch and quarantined; and a `go.sum` that disagrees with the record fails `sluis prefetch` and `sluis audit --server`

**Tests:** `tests/integration/go.rs::an_internal_go_module_is_served_and_then_held_to_the_hash_of_its_first_fetch`, `tests/integration/go.rs::a_go_sum_that_disagrees_with_an_internal_modules_bytes_fails_prefetch`

