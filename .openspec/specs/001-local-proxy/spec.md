---
domain: local-proxy
version: 0.1.0
status: draft
date: 2026-09-26
---

# 001: Local proxy

The local proxy is the single entry point for package managers on a developer laptop or CI runner. It speaks the native registry protocols, keeps a content-addressed cache, works offline, and talks only to central (ADR-0003). Paths in `**Implementation:**` and `**Tests:**` are planned.

### Requirement 1: Native registry protocols [MUST]

The local proxy SHALL serve the cargo sparse index, the PyPI simple API (PEP 503 HTML, PEP 691 JSON, and PEP 658/714 metadata files), the npm registry API (including scoped packages and abbreviated metadata) and the GOPROXY protocol (including `/sumdb/` proxying) on one loopback port, under `/cargo`, `/pypi`, `/npm` and `/go`. Any URL in upstream metadata that points at an upstream host SHALL be rewritten to point at the local proxy.

**Implementation:** `src/protocol/cargo.rs`, `src/protocol/pypi.rs`, `src/protocol/npm.rs`, `src/protocol/go.rs`

#### Scenario: cargo fetches a crate through the proxy

- GIVEN `~/.cargo/config.toml` replaces crates-io with `sparse+http://127.0.0.1:7271/cargo/index/`
- WHEN `cargo fetch` runs for a project depending on a fixture crate
- THEN the build succeeds and the fake upstream shows no request from the local proxy

**Tests:** `tests/e2e/cargo.rs::fetch_through_proxy`

#### Scenario: uv and pip install through the proxy

- GIVEN `UV_DEFAULT_INDEX` and pip's `index-url` point at `http://127.0.0.1:7271/pypi/simple`
- WHEN `uv sync` and `pip install` run for a fixture project
- THEN both succeed, and every file URL they fetched pointed at the local proxy

**Tests:** `tests/e2e/pypi.rs::uv_sync_through_proxy`, `tests/e2e/pypi.rs::pip_install_through_proxy`

#### Scenario: npm installs a scoped package

- GIVEN `.npmrc` sets `registry=http://127.0.0.1:7271/npm/`
- WHEN `npm ci` runs for a project depending on `@fixture/pkg`
- THEN the install succeeds and `dist.tarball` in the served metadata points at the local proxy

**Tests:** `tests/e2e/npm.rs::scoped_package_install`

#### Scenario: go downloads a module and verifies its checksum through the proxy

- GIVEN `GOPROXY=http://127.0.0.1:7271/go` and the default `GOSUMDB`
- WHEN `go mod download` runs
- THEN module and checksum-database requests both go through the proxy, with none to `sum.golang.org`

**Tests:** `tests/e2e/go.rs::download_with_sumdb_proxy`

### Requirement 2: Minimal client configuration [MUST]

`sluis setup` SHALL write the configuration for cargo, uv, pip, npm and go in one step, and `sluis setup --undo` SHALL restore the previous state exactly.

**Implementation:** `src/local/setup.rs`

#### Scenario: setup and undo round-trip

- GIVEN a home directory with existing tool configuration
- WHEN `sluis setup` and then `sluis setup --undo` run
- THEN every configuration file is byte-identical to its original

**Tests:** `tests/component/setup.rs::setup_undo_round_trip`

### Requirement 3: Content-addressed cache [MUST]

The local proxy SHALL cache artifacts by SHA-256 digest and SHALL re-verify the digest on every read. A cache entry that fails verification SHALL be discarded and never served.

**Implementation:** `src/local/cache.rs`

#### Scenario: a tampered cache entry is not served

- GIVEN a cached artifact whose file on disk has been modified
- WHEN a client requests it
- THEN the proxy discards the entry, fetches it again from central, and serves the verified bytes

**Tests:** `tests/component/cache.rs::tampered_entry_refetched`

### Requirement 4: Offline mode [MUST]

In offline mode (`sluis offline`) the local proxy SHALL serve only cached, verified artifacts and SHALL NOT resolve anything new. `sluis prefetch` SHALL warm the cache from a project's lockfiles while online. Builds made offline SHALL be recorded as offline together with the snapshot version in force. On reconnect, every artifact served while offline SHALL be checked against the latest snapshots (ADR-0002).

**Implementation:** `src/local/offline.rs`, `src/local/prefetch.rs`

#### Scenario: a cached build works on a plane

- GIVEN a project whose dependencies were prefetched
- WHEN offline mode is on and the network is unavailable
- THEN `cargo build`, `uv sync` and `npm ci` succeed from the cache

**Tests:** `tests/e2e/offline.rs::prefetched_build_offline`

#### Scenario: an uncached artifact fails clearly

- GIVEN offline mode is on
- WHEN a client requests an artifact that isn't cached
- THEN the proxy returns an error naming the artifact and suggesting `sluis prefetch`

**Tests:** `tests/component/offline.rs::uncached_fails_with_hint`

#### Scenario: retro-check after reconnect

- GIVEN an artifact was served offline and was excluded on central meanwhile
- WHEN the proxy reconnects and pulls the latest snapshot
- THEN it reports the artifact and the affected builds, and uploads the report to central

**Tests:** `tests/component/offline.rs::retro_check_on_reconnect`

### Requirement 5: Local protection [MUST]

The local proxy SHALL listen on loopback only, SHALL require a per-user token on every request, and SHALL reject any request whose `Host` header is not `127.0.0.1` or `localhost` (DNS rebinding).

**Implementation:** `src/local/guard.rs`

#### Scenario: a request without a token is refused

- GIVEN the proxy is running
- WHEN `curl http://127.0.0.1:7271/cargo/index/config.json` runs without the token
- THEN the proxy responds 401 and serves nothing

**Tests:** `tests/component/guard.rs::no_token_refused`

#### Scenario: a DNS-rebinding request is refused

- GIVEN a valid token
- WHEN a request arrives with `Host: attacker.example`
- THEN the proxy responds 421 and serves nothing

**Tests:** `tests/component/guard.rs::foreign_host_refused`

### Requirement 6: Central only, over mTLS [MUST]

The local proxy SHALL NOT contact any upstream registry directly. It SHALL fetch artifacts, snapshots and facts only from central, over TLS with a client certificate.

**Implementation:** `src/local/upstream.rs`, `src/tls/client.rs`

#### Scenario: no direct upstream traffic

- GIVEN clients in a container on an `--internal` network where only sluis is reachable
- WHEN the full end-to-end suite runs
- THEN it passes, proving that no client or local proxy needs direct upstream access

**Tests:** `tests/egress/suite.sh`

### Requirement 7: Snapshot pull and staleness [MUST]

The local proxy SHALL poll central for policy and fact snapshots every 30 to 60 seconds with conditional GET, SHALL reject snapshots with an invalid signature or a lower sequence number, and SHALL stop serving uncached artifacts when its snapshot is older than 10 minutes (ADR-0002).

**Implementation:** `src/local/snapshot.rs`

#### Scenario: a forged snapshot is rejected

- GIVEN a snapshot with an invalid Ed25519 signature
- WHEN the proxy receives it
- THEN it keeps the previous snapshot and logs the rejection

**Tests:** `tests/component/snapshot.rs::bad_signature_rejected`

#### Scenario: rollback is rejected

- GIVEN the proxy holds snapshot sequence 42
- WHEN it receives a validly signed snapshot with sequence 41
- THEN it rejects it

**Tests:** `tests/component/snapshot.rs::rollback_rejected`

#### Scenario: stale policy fails closed

- GIVEN the last successful refresh was 11 minutes ago (injected clock)
- WHEN a client requests an artifact that isn't cached
- THEN the proxy refuses it with a staleness error, while cached artifacts are still served

**Tests:** `tests/component/snapshot.rs::stale_fails_closed`

### Requirement 8: Audit log upload [SHOULD]

The local proxy SHOULD record every artifact it serves (who, what, when, which snapshot) and upload the log to central in batches as append-only files.

**Implementation:** `src/local/audit.rs`

#### Scenario: logs survive an outage

- GIVEN central is unreachable for an hour
- WHEN it becomes reachable again
- THEN all log entries from that hour are uploaded, in order, without duplicates

**Tests:** `tests/component/audit.rs::upload_after_outage`
