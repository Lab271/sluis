---
domain: downstream
version: 0.2.0
status: draft
date: 2026-09-26
---

# 001: Downstream (layer 3)

The downstream is what native package managers talk to: on a developer laptop, in every CI job (`sluis ci`, planned), and in optional team deployments. It speaks the native registry protocols on loopback, keeps a content-addressed cache, works offline, applies team rules, audits lockfiles, and talks only to the layer above it (ADR-0003). It runs as `sluis proxy`, `sluis ci` (planned, Req 11), or inside `sluis dev` (ADR-0006). Each requirement links its code in `**Implementation:**` and each scenario its tests in `**Tests:**`; `(planned)` marks what is not built yet (ADR-0024, `make assurance`).

### Requirement 1: Native registry protocols [MUST]

The downstream SHALL serve the cargo sparse index, the PyPI simple API (PEP 691 JSON and PEP 658/714 metadata files; not PEP 503 HTML, since uv and pip ask for JSON and the downstream always asks the index for it), the npm registry API (including scoped packages and abbreviated metadata) and the GOPROXY protocol (including `/sumdb/` proxying) on one loopback port, under `/cargo`, `/pypi`, `/npm` and `/go`. Metadata SHALL keep package managers going through the downstream without writing the downstream's address into lockfiles: cargo gets a local `config.json` whose `dl` points back at the downstream; npm metadata is served **unchanged** for `registry.npmjs.org` tarball URLs, because npm's default `replace-registry-host` routes them to the configured registry and the lockfile stays canonical and portable (spike 002, finding 3). URLs on other hosts SHALL be rewritten only where the client has no such mechanism. PyPI is that case: its file URLs are absolute and on `files.pythonhosted.org`, so they SHALL be rewritten to the downstream (as URLs relative to the project page, so no layer needs its own address), and `uv.lock` records the fixed loopback index URL (ADR-0014). Go needs no rewriting: `go.sum` records `h1:` hashes of contents and no URL, so it stays canonical and portable. The proxy URL for Go is `GOPROXY=http://127.0.0.1:7271/go`, with no token in it (ADR-0015, amended); `GOPROXY` SHALL name the downstream alone, with no `direct`; 404 and 410 SHALL be answered as Go's protocol defines them; and `/sumdb/sum.golang.org/` (`supported`, `lookup`, `tile`) SHALL be served, so that Go never contacts the checksum database itself. Cargo's `config.json` SHALL NOT carry an `api` URL (publishing is out of scope).

**Implementation:** `crates/sluis-core/src/registry/cargo.rs`, `crates/sluis-core/src/registry/pypi.rs`, `crates/sluis-core/src/registry/npm.rs`, `crates/sluis-core/src/registry.rs` (the registry names and what they share), `crates/sluis-core/src/registry/go.rs` (ADR-0010), `crates/sluis-core/src/registry/go/sumdb.rs` (the checksum database)

#### Scenario: cargo fetches a crate through sluis

- GIVEN `sluis setup` has configured cargo
- WHEN `cargo fetch` runs for a real project
- THEN it succeeds and every request went through the downstream and the gate

**Tests:** `tests/integration/cargo.rs::a_real_cargo_fetch_and_build_go_through_sluis_dev`

#### Scenario: uv and pip install through sluis

- GIVEN `sluis setup` has configured uv and pip
- WHEN `uv sync` and `pip install` run for a real project
- THEN both succeed, and every file URL they fetched pointed at the downstream
- AND `uv.lock` names the downstream's fixed index URL, never the file host and never the token, and `uv sync --frozen` from it goes through the gate

**Tests:** `tests/integration/pypi.rs::uv_sync_through_sluis`, `tests/integration/pypi.rs::pip_install_through_sluis`, `tests/integration/pypi.rs::uv_and_pip_configured_by_sluis_setup_go_through_sluis`

#### Scenario: npm installs a scoped package

- GIVEN `sluis setup` has configured npm
- WHEN `npm ci` runs for a project with a scoped dependency
- THEN the install succeeds, every tarball is fetched through the downstream, and `package-lock.json` records `https://registry.npmjs.org/` URLs

**Tests:** `tests/integration/npm.rs::a_real_npm_ci_with_a_scoped_dependency_goes_through_sluis_dev`

#### Scenario: a lockfile written through sluis installs without sluis

- GIVEN a `package-lock.json` written by `npm install` through sluis
- WHEN `npm ci` runs on a machine without sluis
- THEN it installs the same versions from the public registry, with the same `integrity` hashes

**Tests:** (planned)

#### Scenario: go downloads a module and verifies its checksum through sluis

- GIVEN `sluis setup` has configured go
- WHEN `go mod download` runs
- THEN module and checksum-database requests both go through sluis, with none to `sum.golang.org`

**Tests:** `tests/integration/go.rs::download_with_sumdb_proxy`, `tests/integration/go.rs::a_module_with_capitals_in_its_path_comes_through_percent_encoded`, `tests/integration/go.rs::the_module_list_comes_through_with_no_token_in_the_path`, `tests/integration/go.rs::a_request_with_no_token_is_served_and_a_token_in_the_path_is_not_a_module`

### Requirement 2: Minimal client configuration [MUST]

`sluis setup` SHALL write the configuration for cargo, uv, pip, npm and go (`GOPROXY` in the file `go env GOENV` names) where each tool looks for it, and SHALL warn when `GOPRIVATE`, `GONOPROXY`, `GONOSUMDB` or a `GOSUMDB` other than the default would send Go around sluis, and SHALL record what it changed under `$XDG_STATE_HOME/sluis`. `sluis setup --undo` SHALL restore the previous state exactly.

**Implementation:** `src/cli/setup.rs`

#### Scenario: go is pointed at sluis without `direct`, and the bypasses are named

- GIVEN a go env file with its own `GOFLAGS` and a `GOPROXY` ending in `,direct`, and `GOPRIVATE` set in the environment
- WHEN `sluis setup` runs and then `sluis setup --undo`
- THEN `GOPROXY` is `http://127.0.0.1:<port>/go` with no token and no `direct`, `GOPRIVATE` is warned about, and the file is restored byte for byte

**Tests:** `tests/integration/setup.rs::setup_points_go_at_sluis_without_direct_and_undo_restores_the_env_file`, `tests/integration/setup.rs::setup_warns_about_what_lets_go_modules_around_sluis`

#### Scenario: setup and undo round-trip

- GIVEN a home directory with existing tool configuration
- WHEN `sluis setup` and then `sluis setup --undo` run
- THEN every configuration file is byte-identical to its original

**Tests:** `tests/integration/setup.rs::setup_and_undo_round_trip_byte_identical`

### Requirement 3: Content-addressed cache [MUST]

The downstream SHALL cache artifacts by SHA-256 digest under `$XDG_CACHE_HOME/sluis` and SHALL re-verify the digest on every read. It SHALL serve a cached digest only when the current metadata or lockfile references it. A cache entry that fails verification SHALL be discarded and never served.

**Implementation:** `crates/sluis-core/src/store.rs`, `crates/sluis-core/src/downstream.rs`

#### Scenario: a tampered cache entry is not served

- GIVEN a cached artifact whose file on disk has been modified
- WHEN a client requests it
- THEN the downstream discards the entry, fetches it again from the layer above, and serves the verified bytes

**Tests:** `tests/integration/cache.rs::tampered_entry_refetched`

#### Scenario: a restored CI cache with a poisoned entry

- GIVEN a store restored from a CI cache that contains an extra entry no metadata references, and one entry whose bytes don't match its digest
- WHEN a build runs
- THEN neither entry is ever served

**Tests:** `tests/integration/cache.rs::poisoned_restore_ignored`

### Requirement 4: Offline mode [MUST]

In offline mode (`--offline` on `sluis dev` and `sluis proxy`; there is no `sluis offline` command) the downstream SHALL serve only cached, verified, released artifacts and SHALL NOT resolve anything new. `sluis prefetch` SHALL warm the cache from a project's lockfiles while online. Builds made offline SHALL be recorded as offline together with the snapshot version in force. On reconnect, every artifact served while offline SHALL be checked against the latest snapshots (ADR-0002).

**Implementation:** `src/cli/prefetch.rs`, `crates/sluis-core/src/lockfile.rs`, `crates/sluis-core/src/downstream.rs` (offline mode), `src/cli/layers.rs` (the retro-check, which reports in the log; reporting the affected builds and uploading the report to the server is planned)

#### Scenario: a prefetched build works on a plane

- GIVEN a project whose dependencies were prefetched
- WHEN offline mode is on and the network is unavailable
- THEN `cargo build`, `uv sync`, `npm ci` and `go build` succeed from the cache

**Tests:** `tests/integration/offline.rs::prefetched_build_offline`, `tests/integration/go.rs::a_prefetched_go_build_works_offline_from_an_empty_module_cache`

#### Scenario: an uncached artifact fails clearly

- GIVEN offline mode is on
- WHEN a client requests an artifact that isn't cached
- THEN the downstream returns an error naming the artifact and suggesting `sluis prefetch`

**Tests:** `tests/integration/offline.rs::uncached_fails_with_hint`

#### Scenario: retro-check after reconnect

- GIVEN an artifact was served offline and was recalled meanwhile
- WHEN the downstream reconnects and pulls the latest snapshot
- THEN it reports the artifact and the affected builds, and uploads the report to the server

**Tests:** `tests/integration/snapshot.rs::what_was_served_offline_is_checked_again_on_reconnect` (the artifact is reported in the log; the builds and the upload are planned)

### Requirement 5: Local protection [MUST]

The downstream SHALL listen on loopback only and SHALL reject any request whose `Host` header is not `127.0.0.1` or `localhost` (DNS rebinding); a request with more than one `Host` header SHALL be refused with 400, since which host it means is not knowable (RFC 9112). It SHALL ask no program on the machine for a token: any local process may use it, and a request with no `Authorization` is served like any other (#496). What the downstream presents to the server is its own credential, never one the client had to present: the client certificate over mTLS, else the token the proxy keeps on the machine, with which it authenticates to a server over plain HTTP (ADR-0007). A token a program still sends in a header changes nothing. A token still in the path, as settings written before #496 put it, SHALL be replaced before the request is logged or forwarded, so that no log, record or refusal holds it; the request then names no module or repository and is answered 404.

**Implementation:** `crates/sluis-core/src/guard.rs::check_host` (the Host check), `crates/sluis-core/src/guard.rs::redact_path_token` (the stale path token), `crates/sluis-core/src/downstream.rs` (where the Host check runs, and the credential toward the server), `src/cli/setup.rs` (client configuration with no token)

#### Scenario: a request without a token is served

- GIVEN the downstream is running
- WHEN a request arrives with `Host: 127.0.0.1` and no `Authorization`
- THEN the downstream answers it like any other

**Tests:** `tests/integration/guard.rs::no_token_needed`

#### Scenario: a DNS-rebinding request is refused

- GIVEN the downstream is running
- WHEN a request arrives with `Host: attacker.example`
- THEN the downstream responds 421 and serves nothing

**Tests:** `tests/integration/guard.rs::foreign_host_refused`

#### Scenario: a request with two Host headers is refused

- GIVEN the downstream is running
- WHEN a request arrives with `Host: 127.0.0.1` and `Host: attacker.example`
- THEN the downstream responds 400 and serves nothing

**Tests:** `tests/integration/guard.rs::a_request_with_two_host_headers_is_refused`

#### Scenario: a stale path token is redacted before anything logs it

- GIVEN settings written before #496, so that Go asks for `/go/<token>/a.io/m/@v/list`
- WHEN the request is answered
- THEN it is answered 404, and no log line, record or refusal holds the token

**Tests:** `tests/unit/guard.rs::a_stale_path_token_is_replaced_before_anything_sees_it`, `tests/integration/go.rs::a_request_with_no_token_is_served_and_a_token_in_the_path_is_not_a_module`

#### Scenario: the tools are configured with no token

- GIVEN cargo and npm configured only by `sluis setup`
- WHEN they fetch through the downstream
- THEN they are served, no setting of theirs holds a token, and `sluis setup` writes no file user-only

**Tests:** `tests/integration/guard.rs::sluis_setup_configures_real_cargo_and_npm_with_no_token`

#### Scenario: a setup from before #496 loses its tokens

- GIVEN a machine `sluis setup` configured before #496, so that the token is in cargo's `credentials.toml`, npm's `.npmrc`, the index URL of uv and pip, and Go's `GOPROXY`
- WHEN `sluis setup` runs again, and then `sluis setup --undo`
- THEN after the run no setting holds the token, and after the undo every file is as it was before the first setup

**Tests:** `tests/integration/setup.rs::a_setup_from_before_496_loses_its_tokens_on_the_next_run`

### Requirement 6: Only the layer above [MUST]

The downstream SHALL NOT contact any public registry. It SHALL fetch artifacts, metadata, snapshots and facts only from the layer above: a gate, or another downstream it's stacked on. In shared deployments it SHALL authenticate with a client certificate or a short-lived token (ADR-0007).

**Implementation:** `crates/sluis-core/src/http/client.rs`, `crates/sluis-core/src/http/tls.rs`

#### Scenario: no direct registry traffic

- GIVEN clients in a container on an `--internal` network where only sluis is reachable
- WHEN the full end-to-end suite runs
- THEN it passes, proving that no client or downstream needs direct registry access

**Tests:** (planned)

### Requirement 7: Snapshot pull and staleness [MUST]

The downstream SHALL poll the layer above for policy, release-state and fact snapshots every 30 to 60 seconds with conditional GET, SHALL reject snapshots with an invalid signature or a lower sequence number, and SHALL stop serving uncached artifacts when its snapshot is older than 10 minutes, and cached artifacts too when it is older than a longer limit (ADR-0002; the format and the limits are ADR-0013 and its 2026-11-28 amendment; the states and invariants are `.openspec/state-model.md`).

**Implementation:** `crates/sluis-core/src/snapshot.rs`

#### Scenario: a forged snapshot is rejected

- GIVEN a snapshot with an invalid Ed25519 signature
- WHEN the downstream receives it
- THEN it keeps the previous snapshot and logs the rejection

**Tests:** `tests/integration/snapshot.rs::bad_signature_rejected`

#### Scenario: rollback is rejected

- GIVEN the downstream holds snapshot sequence 42
- WHEN it receives a validly signed snapshot with sequence 41
- THEN it rejects it

**Tests:** `tests/integration/snapshot.rs::rollback_rejected`

#### Scenario: stale policy fails closed

- GIVEN the last successful refresh was 11 minutes ago (injected clock)
- WHEN a client requests an artifact that isn't cached
- THEN the downstream refuses it with a staleness error, while cached artifacts are still served

**Tests:** `tests/integration/snapshot.rs::stale_fails_closed`

#### Scenario: the cache is not served for ever without the server

- GIVEN an artifact in the cache, and the last answer from the server is older than the cache limit *M* (injected clock; *M* > 10 minutes)
- WHEN a client requests it
- THEN the downstream refuses it with the reason, and serves it again once the server answers `released`

**Tests:** (planned), state model rows 11 and 12

#### Scenario: a cached artifact the server doesn't know is deleted

- GIVEN an artifact in the cache that the server answers `unknown` for (planted in a restored CI cache, or the server was restored from an older backup)
- WHEN the downstream checks it against the server
- THEN it deletes the bytes and their aliases, logs an anomaly, and a later request fetches it through the server like a first fetch

**Tests:** (planned), state model row 7

### Requirement 8: Served log [SHOULD]

The downstream SHOULD record every artifact it serves (what, when, which snapshot, the request id, and for CI the OIDC claims) in its own `served` log table under `$XDG_STATE_HOME/sluis/log/` (ADR-0023). The table stays on the developer's machine: the server learns who downloads what from its own `downloads` table (spec 002, Req 10).

**Implementation:** `crates/sluis-core/src/servedlog.rs`, `crates/sluis-core/src/logs.rs`

#### Scenario: what was served can be read back

- GIVEN a downstream that served an artifact
- WHEN its `served` table is read, by the process that holds it or by another one
- THEN the event comes back exactly as logged, with its time, request id and package URL queryable as columns

**Tests:** `tests/unit/logs.rs::an_event_comes_back_exactly_as_logged_and_its_columns_are_queryable`, `tests/unit/logs.rs::a_reopened_table_keeps_what_was_logged_and_another_process_reads_it`, `tests/integration/snapshot.rs::served_lines_carry_the_snapshot_sequence`

### Requirement 9: Team rules, stricter only [MUST]

The downstream SHALL apply its team's rules on top of what the gate released, as a pure function of facts, policy and the current time (ADR-0003, ADR-0004). A team rule that would loosen the security baseline SHALL be rejected when the policy is loaded, and the previous policy SHALL stay in force. One downstream instance serves one team.

**Implementation:** (planned)

#### Scenario: a loosening rule is rejected

- GIVEN a baseline delay of 3 days
- WHEN a team policy sets a delay of 1 day
- THEN loading fails with an error naming the rule, and the previous policy stays in force

**Tests:** (planned)

#### Scenario: a stricter rule applies to that team only

- GIVEN team A's downstream sets a delay of 14 days and team B's has no rule
- WHEN both resolve a version that is 5 days old
- THEN team A's downstream hides it and team B's serves it

**Tests:** (planned)

### Requirement 10: Lockfile audit [MUST]

`sluis audit` SHALL check every locked name, version and hash (`Cargo.lock`, `package-lock.json`, pnpm and yarn lockfiles, `uv.lock`, `pylock.toml`, hash-pinned `requirements.txt` and `go.sum`, with the `replace` directives of `go.mod`) and SHALL fail on any entry that is recalled, excluded, blocked, younger than the delay, or not known to the gate, even when every artifact is already cached. It SHALL flag lockfile entries whose source is not a registry (a `git+` source in `Cargo.lock`) and Go `replace` directives to a local path or another module, which bypass every registry (a vendored Go project is noted, not audited), and container image references without a digest in Dockerfiles, compose files and Kubernetes manifests. It SHALL work in two modes: by verifying the server's snapshot and asking the gate for each package's state, and **standalone**, without a server, against OSV advisories, publish age and the exclusion list from the policy repository. It SHALL download no package: it reads lockfiles and asks only for metadata, so it can run as a CI step with no cache and no proxy (ADR-0007). Standalone advisories come from OSV.dev either online (`querybatch`, which sends the dependency list to api.osv.dev) or offline from bulk data that `sluis audit update-db` fetched earlier into the cache, which sends nothing; the audit itself never downloads the bulk data, and an ecosystem with no verified data fails the audit rather than pass it.

The full behaviour (flags, rule ids, modes, offline data, the report) is specified in spec 003; this requirement keeps the downstream's view of it.

**Implementation:** `src/cli/audit.rs`, `crates/sluis-core/src/audit.rs`, `crates/sluis-core/src/audit/server.rs`, `crates/sluis-core/src/audit/lockfiles.rs`, `crates/sluis-core/src/audit/report.rs`, `crates/sluis-core/src/osv.rs` (see spec 003 for the complete list)

#### Scenario: a recalled crate in a warm cache fails the audit

- GIVEN a project whose dependencies are all in cargo's own cache, and one of them was recalled after a new malware advisory
- WHEN `sluis audit` runs
- THEN it fails, naming the crate, the version and the advisory

**Tests:** `tests/integration/audit_server.rs::recalled_crate_fails_audit`

#### Scenario: a go.sum is judged by the checksum database and the server

- GIVEN a `go.sum` pinning a module version the server recalled, another whose zip hash differs from the checksum database's record, and a `go.mod` that replaces a module with a local path
- WHEN `sluis audit --server` and `sluis audit --standalone` run
- THEN the first fails naming the recalled version, the second fails on the hash (the record proven first: signature, inclusion, consistency) and on the replace unless the policy allows that source

**Tests:** `tests/integration/audit_server.rs::a_go_sum_pinning_a_recalled_module_version_fails`, `tests/integration/audit.rs::a_go_sum_hash_that_differs_from_the_checksum_database_fails`, `tests/integration/audit.rs::a_replace_to_a_local_path_or_another_module_is_flagged_unless_allowed`

#### Scenario: a dependency bot's lockfile change

- GIVEN a pull request in which a dependency bot updated `package-lock.json` to a version published an hour ago, resolved directly against the npm registry
- WHEN `sluis audit` runs in CI
- THEN it fails, naming the version as younger than the delay and not known to the gate

**Tests:** `tests/integration/audit.rs::bot_update_fails_audit`

#### Scenario: standalone audit without a server

- GIVEN no sluis server, a policy repository with an exclusion list, and a lockfile containing a package with an OSV malware advisory
- WHEN `sluis audit --standalone` runs
- THEN it fails, naming the package and the advisory

**Tests:** `tests/integration/audit.rs::standalone_mode`

#### Scenario: bypasses are flagged

- GIVEN a `Cargo.lock` with a `git+` source and a Dockerfile with `FROM debian:stable`
- WHEN `sluis audit` runs
- THEN both are reported, the git source as bypassing every registry and the image as not pinned by digest

**Tests:** `tests/integration/audit.rs::bypasses_flagged`

### Requirement 11: sluis in CI [SHOULD]

The lockfile audit (Req 10) is what protects CI; `sluis ci` adds survival when upstream is gone, speed and one identity per job (ADR-0007). `sluis ci` SHALL, in one step: verify its own binary digest and signature; exchange the job's OIDC token for a short-lived server token on the control plane; restore its store from the CI platform's cache; start the downstream on loopback and configure the job's tools; run the lockfile audit; and return only when the downstream answers. It SHALL save its store to the CI cache only from trusted branches.

**Implementation:** (planned)

#### Scenario: a job fails fast on a recalled dependency

- GIVEN a CI job whose lockfile contains a recalled version
- WHEN `sluis ci` runs as the job's first step
- THEN the job fails before the build starts, with the audit's explanation

**Tests:** (planned)

#### Scenario: no cache is saved from an untrusted branch

- GIVEN a CI job on a pull-request branch
- WHEN the job finishes
- THEN `sluis ci` has restored the store but not saved it

**Tests:** (planned)

### Requirement 12: Fail fast, explain every refusal [MUST]

The downstream SHALL NOT let a client hang: every call to the layer above has a timeout, and a stalled layer above results in an error within seconds. Every refusal SHALL carry a body that states the reason (delay, exclusion, advisory, recall, kill switch, staleness, upstream failure), because that text is what the package manager shows the developer.

**Implementation:** `crates/sluis-core/src/http.rs`, `crates/sluis-core/src/refusal.rs`

#### Scenario: a stalled layer above

- GIVEN the layer above accepts connections but never answers
- WHEN cargo resolves a new crate
- THEN it fails within 10 seconds with an error naming the stalled layer, not after cargo's own retries

**Tests:** `tests/integration/adversarial.rs::a_stalled_upstream_fails_within_the_timeouts_with_an_explaining_refusal`

### Requirement 13: XDG file locations [MUST]

The downstream SHALL keep its files where the XDG Base Directory specification says, on every platform including macOS: configuration in `$XDG_CONFIG_HOME/sluis`, the store in `$XDG_CACHE_HOME/sluis`, state in `$XDG_STATE_HOME/sluis`, credentials in `$XDG_DATA_HOME/sluis` (mode 0600, unless the OS keychain is used) and runtime files in `$XDG_RUNTIME_DIR/sluis` (or `$XDG_STATE_HOME/sluis/run` where it isn't set), with the specification's defaults when the variables are unset (ADR-0006).

**Implementation:** `crates/sluis-core/src/dirs.rs`

#### Scenario: nothing outside the XDG directories

- GIVEN a fresh temporary home with custom `XDG_*` variables
- WHEN setup, a fetch, offline mode and an audit run
- THEN every file sluis created itself lies under those directories; only the tools' own configuration files are written elsewhere, and all of them are recorded for undo

**Tests:** `tests/integration/setup.rs::every_file_sluis_creates_lies_under_the_xdg_directories`, `tests/unit/dirs.rs::every_directory_is_a_sluis_directory`

### Requirement 14: Universal hashes [MUST]

The downstream SHALL identify every artifact by its own SHA-256 of the artifact's bytes, and SHALL record every native hash alongside: cargo's SHA-256 `cksum`, npm's SHA-512 `integrity`, PyPI's SHA-256 file hash, and Go's `h1:` hash, which sluis computes over the contents of the module zip. Store keys use the sluis hash; verification and the lockfile audit use each ecosystem's native hash.

**Implementation:** `crates/sluis-core/src/hash.rs`, `crates/sluis-core/src/registry/go/h1.rs` (Go's h1 hash), `crates/sluis-core/src/references.rs` (each version's native hash, recorded from the metadata a layer passes down and asked for when not seen)

#### Scenario: one identity, native checks

- GIVEN the same bytes fetched as a crate and recorded with cargo's `cksum`
- WHEN the downstream stores it and a lockfile with that `checksum` is audited
- THEN the store key is the sluis SHA-256 and the audit matches on the native hash

**Tests:** `tests/unit/hash.rs::native_and_universal`

#### Scenario: Go's h1 hash is computed, not copied

- GIVEN a Go module zip and its `go.sum` line
- WHEN sluis computes `h1:` over the zip's contents
- THEN it equals the `go.sum` value, while the SHA-256 of the zip bytes differs

**Tests:** `tests/unit/sumdb.rs::the_h1_of_a_zip_is_computed_over_its_contents_not_its_bytes`, `tests/unit/sumdb.rs::go_hashes_verify_the_document_they_are_for`

