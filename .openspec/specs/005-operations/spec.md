---
domain: operations
version: 0.1.0
status: draft
date: 2026-11-29
---

# 005: Operations and command line

This spec describes how sluis is run: the commands of the one binary (ADR-0006), their flags and exit codes, the two server listeners and the statistics page (ADR-0008, ADR-0022), how a developer's tools are pointed at sluis, with no token in their settings (ADR-0014, ADR-0015), and what an administrator does on the server's machine. What the layers decide is in spec 001 (downstream) and spec 002 (server). Policy semantics (exclusions, the kill switch, delay) are in spec 004, and the log and storage internals are in spec 006; this spec names those only where a command touches them. `sluis audit` and `sluis sbom` are commands too, and belong to the lockfile and SBOM specs. Each requirement links its code in `**Implementation:**` and each scenario its tests in `**Tests:**`; `(planned)` marks what is not built yet (ADR-0024, `make assurance`).

Default ports, all on `127.0.0.1`: package managers talk to layer 3 on 7271 (`sluis dev`, `sluis proxy`, `sluis setup`, `sluis prefetch`); the server's data plane (the gate) is on 7272 and its control plane on 7273; the statistics page is on 7274 for `sluis server` and 7275 for `sluis dev`. Specs 001 and 002 and the README speak of a control plane on 443; that is not what the code does.

### Requirement 1: One binary, its commands and exit codes [MUST]

The `sluis` binary SHALL offer `dev`, `server`, `proxy`, `prefetch`, `admin`, `audit`, `sbom`, `setup`, `help` and `version`, and SHALL print its usage for `help`, `--help`, `-h` and for no command at all, and its version for `version`, `--version` and `-V`. Every command SHALL exit 0 on success, 1 when it fails at run time (a file cannot be read, a server cannot be reached, a check fails), and 2 when its arguments are wrong; an unknown command SHALL print the usage on stderr and exit 2. Each command SHALL name itself in front of its error message (`sluis dev: ...`).

**Implementation:** `src/main.rs`, `src/cli.rs::run`, `src/cli/layers.rs::fail`

#### Scenario: help, version and an unknown command

- GIVEN the binary
- WHEN it is run with `help`, `--help` or `-h`, with `--version`, and with an unknown command
- THEN the first prints the usage and exits 0, the second prints `sluis` and the workspace version, and the third names the command on stderr and exits 2

**Tests:** `tests/integration/cli.rs::help_prints_usage`, `tests/integration/cli.rs::version_prints_the_workspace_version`, `tests/integration/cli.rs::an_unknown_command_fails_with_usage`

#### Scenario: bad arguments exit 2

- GIVEN `sluis dev`, `sluis server` and `sluis proxy`
- WHEN a flag lacks its value, a registry is unknown, a flag does not exist, or `--listen` is not loopback
- THEN each exits 2 with a message that starts with the command's name

**Tests:** `tests/integration/dev.rs::sluis_dev_rejects_bad_arguments`, `tests/integration/split.rs::server_and_proxy_reject_bad_arguments`

### Requirement 2: sluis dev runs all three layers [MUST]

`sluis dev` SHALL run layers 1, 2 and 3 in one process (ADR-0006): layer 3 listens on `--port` (default 7271, `0` for any free port), layers 1 and 2 on free loopback ports that only the layer in front of them uses, and the three talk over the same protocol they use across machines. `--upstream REGISTRY=URL` SHALL point a registry at another origin (an unknown registry is a bad argument), `--policy` and `--config` SHALL name the policy file and `server.toml`, and the command SHALL warn before it starts when an origin is plain `http://` and not loopback. `dev` has no control plane: a policy change reaches it through the file (spec 004). With `SLUIS_EXIT_ON_STDIN_EOF` set, `dev`, `server` and `proxy` SHALL exit 0 when their stdin closes (the integration tests use this so that a coverage profile is written); it is off by default.

**Implementation:** `src/cli/dev.rs::parse_options`, `src/cli/dev.rs::command`, `src/cli/dev.rs::start`, `src/cli/layers.rs::spawn_layers_1_and_2`, `src/cli/layers.rs::serve_layer3`, `src/cli/layers.rs::exit_when_stdin_closes`

#### Scenario: a request goes through all three layers

- GIVEN `sluis dev` with the cargo registry pointed at a test origin
- WHEN a client asks layer 3 for a cargo index file with the token
- THEN the answer is the origin's, and the origin saw the request without sluis's protocol header and without the token

**Tests:** `tests/integration/dev.rs::sluis_dev_forwards_through_all_three_layers`

#### Scenario: one request id runs through the layers

- GIVEN `sluis dev` running
- WHEN one request is made
- THEN the log lines of layers 3, 2 and 1 carry the same 16-character request id

**Tests:** `tests/integration/dev.rs::one_request_id_runs_through_all_three_layers`

### Requirement 3: sluis server and sluis proxy, split [MUST]

`sluis server` SHALL run layers 1 and 2: the gate (the data plane) on `--listen` (default `127.0.0.1:7272`) and the control plane (Req 10) on `--control` (default `127.0.0.1:7273`), with layer 1 on a free loopback port that only the gate uses. `sluis proxy` SHALL run layer 3 alone on `--port` (default 7271) in front of the server named by `--server`; the proxy holds no registry address and talks to nothing but that server (spec 001, Req 6). `--server` SHALL be `https://HOST:PORT` (mTLS) or `http://HOST:PORT` on loopback, and is required unless the proxy is `--offline`. Without mTLS configured in `server.toml`, `--listen` and `--control` SHALL be loopback addresses, since the token would otherwise travel in the clear. On loopback, the proxy presents the per-user token to the server and the server refuses a request without it. Several proxies MAY use one server. `proxy` takes `--snapshot-interval-ms` and `--snapshot-max-age-secs` for how it follows the server's snapshot (spec 001, Req 7), and `--server-key HEX` to pin the server's public key (64 hex digits) instead of trusting the first one it sees.

**Implementation:** `src/cli/server.rs::parse_options`, `src/cli/server.rs::check_exposure`, `src/cli/server.rs::command`, `src/cli/server.rs::start`, `src/cli/proxy.rs::parse_options`, `src/cli/proxy.rs::parse_server`, `src/cli/proxy.rs::start`, `src/cli/layers.rs::spawn_snapshot_follower`

#### Scenario: two proxies share one server

- GIVEN one `sluis server` and two `sluis proxy` processes in front of it
- WHEN both fetch the same cargo, npm and PyPI paths
- THEN both are answered, each on a port of its own

**Tests:** `tests/integration/split.rs::two_proxies_one_server`

#### Scenario: the proxy talks only to its server, with the token

- GIVEN a proxy whose server is a recording stand-in
- WHEN package managers ask the proxy for paths
- THEN every request that reaches the stand-in is for the server's own paths, carries the protocol version and carries the token

**Tests:** `tests/integration/split.rs::the_proxy_talks_only_to_its_server`

#### Scenario: a server refuses a caller without the token

- GIVEN `sluis server` on loopback
- WHEN a client asks the gate for a package with the protocol header but no token
- THEN the answer is 401 and nothing reaches upstream

**Tests:** `tests/integration/split.rs::the_server_refuses_a_proxy_without_the_token`

#### Scenario: a pinned server key is not replaced

- GIVEN a proxy started with `--server-key` for one key
- WHEN the server it follows answers with a snapshot signed by another key
- THEN the snapshot is rejected

**Tests:** `tests/integration/snapshot.rs::a_pinned_key_is_not_replaced`

### Requirement 4: Off loopback only over mTLS [MUST]

Whatever leaves the machine SHALL go over mTLS. A server with `tls-cert`, `tls-key`, `client-ca` and `client-crl` in `server.toml` SHALL serve its gate and control plane over mTLS on any address, taking the client certificate as the credential instead of the token. A proxy, `sluis server reload` and `sluis audit` SHALL reach a server off this machine only through `https://`, with `--server-ca`, `--client-cert` and `--client-key` (default `server-ca.pem`, `client.pem` and `client.key` next to the token) and a certificate that is not revoked; a plain `http://` URL for another host SHALL be a bad argument (exit 2). A server whose TLS files are broken SHALL not start.

**Implementation:** `src/cli/server.rs::check_exposure`, `src/cli/server.rs::parse_control`, `src/cli/proxy.rs::parse_server`, `src/cli/layers.rs::client_files`, `src/cli/layers.rs::serve_server_listener`

#### Scenario: a proxy resolves through a server over mTLS

- GIVEN a server configured for mTLS and a proxy with a valid client certificate
- WHEN the proxy is asked for a crate and a tarball
- THEN both are served

**Tests:** `tests/integration/mtls.rs::a_proxy_resolves_through_a_server_over_mtls`, `tests/integration/mtls_tools.rs::cargo_fetches_through_the_proxy_over_mtls`, `tests/integration/mtls_tools.rs::npm_installs_through_the_proxy_over_mtls`, `tests/integration/mtls_tools.rs::uv_syncs_through_the_proxy_over_mtls`, `tests/integration/mtls_tools.rs::pip_installs_through_the_proxy_over_mtls`

#### Scenario: no certificate, no service

- GIVEN a server configured for mTLS
- WHEN a proxy with a revoked certificate, and a plain-HTTP proxy that has the right token, ask for a crate
- THEN neither is served and upstream sees no request

**Tests:** `tests/integration/mtls.rs::a_revoked_proxy_gets_nothing`, `tests/integration/mtls.rs::the_server_takes_no_plain_http_and_no_token`

#### Scenario: off loopback without mTLS is refused

- GIVEN no mTLS configuration
- WHEN `server --listen 0.0.0.0:0`, `proxy --server http://server.example:7272`, `server reload --control http://server.example:7273` or `audit --server http://server.example:7272` is run
- THEN each exits 2

**Tests:** `tests/integration/mtls.rs::off_loopback_needs_mtls`

### Requirement 5: Offline and no-cache modes [MUST]

`--offline` on `sluis dev` and on `sluis proxy` (it is a flag; there is no `sluis offline` command) SHALL serve only what is in the cache and what the lockfile references, as `sluis prefetch` recorded them (spec 001, Req 4). Offline, `sluis dev` SHALL not start layers 2 and 1, so that nothing listens that could reach a registry, and `sluis proxy` SHALL contact no server and need no `--server`. `sluis proxy --no-cache` SHALL keep nothing on disk: no store, no `served` table, no snapshot state; it SHALL follow the server's snapshot in memory and fetch each artifact from the server again on every request, so that a container build leaves no cache layer. `--no-cache` and `--offline` SHALL be refused together, with exit 2, since there is no cache to serve from.

**Implementation:** `src/cli/dev.rs::start`, `src/cli/proxy.rs::parse_options`, `src/cli/proxy.rs::start`, `src/cli/layers.rs::open_follower`, `src/cli/layers.rs::references_path`

#### Scenario: a prefetched project builds offline

- GIVEN a project locked and prefetched through `sluis dev`
- WHEN `sluis dev --offline` runs against a test origin that records every connection, and `cargo build` and `npm ci` run
- THEN both succeed from the cache, the log says `source=cache` and `mode=offline`, and the origin saw no connection

**Tests:** `tests/integration/offline.rs::prefetched_build_offline`

#### Scenario: a no-cache proxy writes nothing

- GIVEN a proxy started with `--no-cache` in front of a server
- WHEN it serves a crate twice, the server blocks one artifact and recalls another, and the recalled one is asked for again
- THEN the blocked and the recalled artifact are refused, a release brings the crate back, and the files under the proxy's directories are the same as before it started

**Tests:** `tests/integration/no_cache.rs::a_no_cache_proxy_follows_the_book_and_writes_nothing`

#### Scenario: no-cache does not go with offline

- GIVEN `sluis proxy`
- WHEN it is started with `--no-cache --offline`
- THEN it exits 2 and the message names `--no-cache`

**Tests:** `tests/integration/no_cache.rs::no_cache_does_not_go_with_offline`

### Requirement 6: sluis prefetch warms the cache from lockfiles [MUST]

`sluis prefetch [--port N] [DIR]` SHALL read the lockfiles in `DIR` (default `.`): `Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `pylock.toml`, a hash-pinned `requirements.txt` and `go.sum`. It SHALL request every locked artifact that has a hash (and, for cargo, its index file) through the layer 3 listening on `127.0.0.1:N` (default 7271), which asks for no token (#496), so that each takes the verify-and-store path of a real build, and SHALL record each lockfile hash as a reference in the state directory, which is what `--offline` serves from. It SHALL print how many artifacts are cached and exit 0 when all are; when some fail it SHALL name each (name, version, registry, reason), keep the rest and exit 1. It SHALL exit 1 with a message when there is no lockfile with registry packages, no lockfile that parses, or no layer 3 answering on the port (start `sluis dev` first), and 2 for bad arguments.

**Implementation:** `src/cli/prefetch.rs::parse_options`, `src/cli/prefetch.rs::command`, `src/cli/prefetch.rs::run`, `src/cli/prefetch.rs::read_lockfiles`, `src/cli/layers.rs::references_path`

#### Scenario: a failed artifact is named and the rest is kept

- GIVEN a project with a cargo and an npm lockfile, and a test origin that serves a tampered crate
- WHEN `sluis prefetch` runs against `sluis dev`
- THEN it prints `1 of 2 locked artifacts cached`, names the crate on stderr, exits 1, and the references and the store hold the npm package only

**Tests:** `tests/integration/offline.rs::prefetch_reports_a_failed_artifact_and_keeps_the_rest`

#### Scenario: what is missing is explained

- GIVEN a directory with no lockfile, then one with a `Cargo.lock` but no layer 3 answering, then one with a `package-lock.json` that does not parse
- WHEN `sluis prefetch` runs on each
- THEN each exits 1 and says which of the three it is

**Tests:** `tests/integration/cli.rs::prefetch_explains_what_is_missing`

#### Scenario: bad arguments

- GIVEN `sluis prefetch`
- WHEN it gets an unknown flag, two directories, `--port` without a value, or a port that is not a number
- THEN it exits 2 and says what is wrong

**Tests:** `tests/integration/cli.rs::prefetch_refuses_bad_arguments`

### Requirement 7: sluis setup points the tools at sluis and undoes it [MUST]

`sluis setup [--port N] [--undo]` SHALL point cargo, npm, uv, pip and Go at the layer 3 on `127.0.0.1:N` (default 7271), by editing the files where each tool really reads its user config: cargo's `config.toml` (`$CARGO_HOME` or `~/.cargo`), `.npmrc` (`$NPM_CONFIG_USERCONFIG` or `~/.npmrc`), uv's `uv.toml` (`$UV_CONFIG_FILE` or `$XDG_CONFIG_HOME/uv/uv.toml`), pip's `pip.conf` (`$PIP_CONFIG_FILE` or the per-user file) and Go's env file (`$GOENV` or `go/env` in the user config directory). No setting SHALL hold a token: the proxy asks no program for one (spec 001, Req 5). What an earlier `sluis setup` recorded, the token it wrote included, SHALL be taken back on the next run and on `--undo`. Each edit SHALL change one key, keep the rest of the file, be idempotent when run again, and be recorded under `$XDG_STATE_HOME/sluis/setup`, so that `--undo` restores every file byte for byte, and removes a file that setup created. `setup` SHALL warn when a port other than 7271 is given (a `uv.lock` written through it records that port, ADR-0014) and when the Go environment lets modules go around sluis (`GOPRIVATE`, `GONOPROXY`, `GONOSUMDB`, `GOSUMDB`, a `GOPROXY` of its own, or `GOENV=off`, in which case nothing is written for Go). Go SHALL get no `,direct` after the proxy (ADR-0015). The usage text and the README say that setup configures "cargo and npm"; it configures the five.

**Implementation:** `src/cli/setup.rs::parse_options`, `src/cli/setup.rs::command`, `src/cli/setup.rs::run`, `src/cli/setup.rs::targets`, `src/cli/setup.rs::go_env_file`, `src/cli/setup.rs::go_bypasses`, `src/cli/setup.rs::forget_retired`, `crates/sluis-core/src/setup.rs::set_toml_key`, `crates/sluis-core/src/setup.rs::revert_toml_key`, `crates/sluis-core/src/setup.rs::set_ini_key`, `crates/sluis-core/src/setup.rs::revert_ini_key`, `crates/sluis-core/src/setup.rs::go_warnings`

#### Scenario: setup and undo are a byte-for-byte round trip

- GIVEN a cargo config and an `.npmrc` with content of their own
- WHEN `sluis setup` and then `sluis setup --undo` run
- THEN the files hold sluis's source and registry in between, and are identical to the originals afterwards

**Tests:** `tests/integration/setup.rs::setup_and_undo_round_trip_byte_identical`, `tests/integration/setup.rs::setup_creates_files_that_did_not_exist_and_undo_removes_them`, `tests/integration/setup.rs::running_setup_twice_does_not_stack_or_lose_the_backup`

#### Scenario: uv and pip are pointed at sluis, with no token in the index URL

- GIVEN a `pip.conf` with other settings
- WHEN `sluis setup` runs
- THEN uv and pip get the index URL `http://127.0.0.1:N/pypi/simple` with no token in it, uv gets `python-downloads = "never"`, pip keeps its other settings; `--undo` restores pip's file and removes uv's

**Tests:** `tests/integration/setup.rs::setup_points_uv_and_pip_at_sluis_and_undo_restores_them_byte_for_byte`

#### Scenario: Go is pointed at sluis without direct

- GIVEN a default Go setup, then one with `GOENV=off`, then one with variables that bypass sluis
- WHEN `sluis setup` runs
- THEN `GOPROXY` is written without `,direct` and undone again; with `GOENV=off` it warns and writes nothing for Go; with the variables it names each as a warning

**Tests:** `tests/integration/setup.rs::setup_points_go_at_sluis_without_direct_and_undo_restores_the_env_file`, `tests/integration/setup.rs::goenv_off_is_warned_about_and_nothing_is_written_for_go`, `tests/integration/setup.rs::setup_warns_about_what_lets_go_modules_around_sluis`

#### Scenario: another port warns about uv.lock

- GIVEN `sluis setup --port 7300`
- WHEN it runs
- THEN it warns that a `uv.lock` records that port, and the default port warns of nothing

**Tests:** `tests/integration/setup.rs::a_port_other_than_the_default_warns_that_uv_lock_records_it`

### Requirement 8: No program is asked for a token, and no setting holds one [MUST]

Layer 3 SHALL ask no program on the machine for a token (spec 001, Req 5), and no setting `sluis setup` writes SHALL hold one: cargo is pointed at sluis by `[source.crates-io]` and `[source.sluis]` alone, with no registry token, npm by `registry` alone, uv and pip by a plain index URL, and Go by a `GOPROXY` with no token in the path. The token itself SHALL be created user-only on first use by `sluis proxy`, `sluis dev` and `sluis server`, never printed, and presented only to a server: over plain HTTP on loopback, where the server's listener answers 401 to a request without it. A token a program still sends in a header SHALL change nothing. A token still in a Go or git path, as settings written before #496 put it, SHALL be replaced before the request is logged or forwarded (spec 001, Req 5), and the request SHALL be answered 404.

**Implementation:** `crates/sluis-core/src/guard.rs::check_host`, `crates/sluis-core/src/guard.rs::redact_path_token`, `crates/sluis-core/src/guard.rs::load_or_create`, `crates/sluis-core/src/guard.rs::read_token`, `src/cli/layers.rs::open_token`, `src/cli/setup.rs::targets`

#### Scenario: the proxy's guard needs a loopback Host and no token

- GIVEN a request for any path, `config.json` included
- WHEN it comes with a loopback `Host`, with or without an `Authorization` header, then with a foreign `Host`, and then with two `Host` headers
- THEN the first two pass the guard, the third is refused with 421 and the fourth with 400

**Tests:** `tests/unit/guard.rs::the_proxy_s_guard_needs_loopback_and_no_token`, `tests/unit/go.rs::the_proxy_s_guard_asks_for_no_token_in_the_path`

#### Scenario: a server's listener on loopback still requires the token

- GIVEN a server's listener on loopback, behind a guard with the token
- WHEN a request carries the token raw in `Authorization`, and when it carries none, a wrong one or a bearer token
- THEN the first passes, the others are refused with 401, and a foreign `Host` is refused with 421 before the token is looked at

**Tests:** `tests/unit/guard.rs::a_server_s_listener_wants_the_token_raw`, `tests/unit/guard.rs::a_server_s_listener_refuses_a_foreign_host_before_the_token`

#### Scenario: a token left in a path is no module, and is not logged

- GIVEN `sluis dev` and a Go module list asked for under `/go/<token>/`, as settings written before #496 do
- WHEN the request arrives, and when the same list is asked for under `/go/`
- THEN the first is answered 404 with the token kept out of every log, and the second is served

**Tests:** `tests/integration/go.rs::a_request_with_no_token_is_served_and_a_token_in_the_path_is_not_a_module`, `tests/unit/guard.rs::a_stale_path_token_is_replaced_before_anything_sees_it`

#### Scenario: the token is created by the proxy, user-only

- GIVEN no token on the machine
- WHEN `sluis dev` starts
- THEN the token file is created user-only (0600) in a user-only directory, holds 64 hex digits, and is never printed

**Tests:** `tests/integration/guard.rs::the_token_sluis_creates_is_user_only`, `tests/unit/guard.rs::the_token_is_created_once_user_only_and_reused`

### Requirement 9: Record commands on the server's machine [MUST]

`sluis server recall|block|release PACKAGE_URL [--reason TEXT]` SHALL change the state of every stored artifact of the package version (`pkg:cargo/...`, `pkg:npm/...`, `pkg:pypi/...` or `pkg:golang/...`) in the server's store and sign the record again; a running server picks the change up at its next request for it, with no API call. A package URL the server has no record of (an artifact is recorded when first fetched) SHALL exit 1, and a malformed one or a missing one exit 2. A block SHALL be permanent: `release` of a blocked version SHALL refuse, exit 1 and name the exception path, which is `release PACKAGE_URL --exception-approved-by NAME --reason TEXT`; the exception needs a reason, is only for `release`, and records one name, who approved it. `sluis server rescan [--policy FILE] [--config FILE]` SHALL check every stored artifact against the advisory data now and recall what a new advisory affects, exiting 1 when some artifacts could not be checked (for instance without advisory data); an administrator's recall is not undone by a rescan. `sluis server verify` SHALL re-hash every stored artifact at the configured rate, print `INTEGRITY INCIDENT` for each failure (that artifact is held in quarantine) and exit 1 when there is one; it takes `[--config FILE]` and no other argument. These commands read `server.toml` (`rescan` and `verify` the file `--config` names, which must exist, else the default one; `recall`, `block` and `release` the default one) and write their decisions to the same log tables as the server (spec 006).

**Implementation:** `src/cli/records.rs::command`, `src/cli/records.rs::change`, `src/cli/records.rs::rescan`, `src/cli/records.rs::verify`, `src/cli/records.rs::take_config`, `src/cli/records.rs::admin_book`, `src/cli/server.rs::command`

#### Scenario: the commands explain what went wrong

- GIVEN `sluis server` running
- WHEN `recall` has no package URL, a URL that is not one, a version that was never fetched, an unknown flag, or a `--reason` without text; or `verify` has an argument
- THEN each fails with its own message, exit 2 for the arguments and exit 1 for the version with no record

**Tests:** `tests/integration/retention.rs::record_commands_explain_what_went_wrong`

#### Scenario: verify and rescan read the config they are given

- GIVEN a default `server.toml` that does not load and a good file elsewhere
- WHEN `sluis server verify` and `sluis server rescan` run without `--config`, with the good file, with a file that is not there, and with `--config` and no value
- THEN the first fails on the default file (exit 1), the second succeeds, the third exits 1 and says there is no such file, and the last exits 2

**Tests:** `tests/integration/record.rs::verify_and_rescan_read_the_config_they_are_given`

#### Scenario: a block is permanent and only an approved exception lifts it

- GIVEN a released crate that an administrator then blocked
- WHEN `release` is run plainly, with an approver but no reason, on `recall` with an approver, and then with an approver and a reason
- THEN the plain release exits 1 and names the exception path, the next two exit 2, and the last exits 0, says who approved and why, and the crate is served again

**Tests:** `tests/integration/admin.rs::a_block_is_permanent_and_only_an_approved_exception_lifts_it`

#### Scenario: a rescan recalls, and does not undo an administrator

- GIVEN a released artifact that downstreams have cached, and then one an administrator recalled
- WHEN a malware advisory for the first appears and `sluis server rescan` runs, and again after the administrator's recall
- THEN the first is recalled, and the administrator's recall and its reason stay as they were

**Tests:** `tests/integration/recall.rs::advisory_recalls_cached`, `tests/integration/recall.rs::an_administrators_recall_is_not_lifted_by_a_rescan`

#### Scenario: a rescan without advisory data says so

- GIVEN a server whose advisory data is gone
- WHEN `sluis server rescan` runs
- THEN it exits 1, logs `rescan-unchecked`, and changes no record

**Tests:** `tests/integration/recall.rs::a_rescan_without_advisory_data_changes_nothing_and_says_so`

#### Scenario: verify finds a tampered blob

- GIVEN a stored artifact whose blob was changed on disk
- WHEN `sluis server verify` runs
- THEN it prints an integrity incident naming the package, exits 1, and the artifact is held in quarantine

**Tests:** `tests/integration/record.rs::reverify_catches_tamper`

### Requirement 10: The control plane, reload and check [MUST]

The control plane SHALL have one endpoint, `POST /control/v1/reload`, which reads the policy file again now, logs the diff and answers in JSON: 200 with `outcome` `loaded` (and the diff) or `unchanged`, 422 with the line a broken file fails at while the policy in force stays, and 409 when the policy is not read from a file. Anything else on it SHALL be refused: 404 for another path, 405 for another method, 401 without the token (or a certificate), 400 without the protocol version, 413 over 16 MiB; it SHALL serve no HTML and set no cookie, and has no browser sessions and no CSRF protection, since it takes machine calls only. `sluis server reload [--control HOST:PORT | https://HOST:PORT]` SHALL call it with the token from loopback, or with a client certificate over mTLS, print the diff, and exit 0 when the file was read (changed or not), 1 when it was refused or the server could not be asked, and 2 for bad arguments. `sluis server check [--policy FILE] [--config FILE]` SHALL read the policy and `server.toml` as the server would, without starting anything, and print for each `ok` or the file and line of its first error; when `server.toml` names TLS files or a blob store, it SHALL load the certificates and reach the bucket (list, write a marker, delete it). A default file that is absent is valid (the defaults apply); a file that was named must exist. It exits 0 when everything is valid, 1 when something is not, and 2 for bad arguments.

**Implementation:** `crates/sluis-core/src/control.rs::handle`, `crates/sluis-core/src/control.rs::reload`, `src/cli/layers.rs::spawn_control_plane`, `src/cli/server.rs::reload`, `src/cli/server.rs::parse_control`, `src/cli/server.rs::check`, `src/cli/server.rs::check_file`, `src/cli/server.rs::check_tls`, `src/cli/server.rs::check_storage`, `crates/sluis-core/src/objstore.rs::probe`

#### Scenario: a reload applies a policy change and prints the diff

- GIVEN a running server and a policy file in which the operator then cuts npm
- WHEN `sluis server reload` runs, and again with nothing changed
- THEN the first exits 0 and prints the diff, the cut is in force and in the next snapshot, and the second says `unchanged` and changes nothing

**Tests:** `tests/integration/config_reload.rs::kill_switch_by_file`

#### Scenario: a broken file is refused with its line

- GIVEN a running server and a policy file with a typo on line 3
- WHEN `sluis server reload` runs
- THEN it exits 1, names `sluis-policy.toml:3:` and says the policy in force stays, and the server keeps serving under the old policy

**Tests:** `tests/integration/config_reload.rs::a_broken_file_is_refused_with_its_line`

#### Scenario: no server to reload

- GIVEN a port nothing listens on
- WHEN `sluis server reload --control 127.0.0.1:PORT` runs
- THEN it exits 1 and asks whether `sluis server` is running

**Tests:** `tests/integration/config_reload.rs::reload_without_a_server_says_so`

#### Scenario: the control plane takes machine calls only

- GIVEN a running server
- WHEN a reload is called, then GET on the reload path, another path, the removed `audit-log` path, a call with no token, one with no protocol version and a body over 16 MiB
- THEN the reload is answered in JSON, and the others get 405, 404, 404, 401, 400 and 413; no answer sets a cookie or serves HTML

**Tests:** `tests/integration/listeners.rs::control_plane_takes_machine_calls_only`, `tests/integration/listeners.rs::control_plane_serves_no_html_and_no_cookies`, `tests/unit/control.rs::only_switched_on_endpoints_exist`

#### Scenario: reload and check over mTLS

- GIVEN a server whose control plane is on mTLS
- WHEN `server reload` runs with a valid client certificate, with a revoked one, and over plain HTTP, and `server check` runs
- THEN the first exits 0, the others exit 1, and the check exits 0 and says `tls: ok`

**Tests:** `tests/integration/mtls.rs::reload_and_check_over_mtls`

#### Scenario: check names the file and line, and passes absent defaults

- GIVEN no files in the default places, then a valid policy and `server.toml`, then ones with errors, then a named file that does not exist
- WHEN `sluis server check` runs
- THEN absent defaults and valid files exit 0, an error is reported as `FILE:LINE: what` and exits 1, a missing named file exits 1, and an unknown flag exits 2

**Tests:** `tests/integration/config_reload.rs::check_passes_valid_files_and_absent_defaults`, `tests/integration/config_reload.rs::check_names_the_file_and_line_of_what_is_wrong`

#### Scenario: check reaches the blob store

- GIVEN a `server.toml` whose blob store cannot be reached
- WHEN `sluis server check` runs
- THEN it exits 1 and names the store it cannot use

**Tests:** `tests/integration/config_reload.rs::check_reaches_the_blob_store_and_names_the_one_it_cannot`

### Requirement 11: sluis admin edits the policy file [MUST]

`sluis admin exclude REGISTRY NAME [--versions RANGE] --reason TEXT`, `unexclude REGISTRY NAME [--versions RANGE]` and `exclusions` SHALL edit and list the exclusion list of the policy file (`--policy FILE`, else `$XDG_CONFIG_HOME/sluis/sluis-policy.toml`) on the server's machine, as text, keeping everything else in the file, writing atomically, and creating the file when it is missing. `admin` makes no API call: the running server notices the changed file at its next request, or at `sluis server reload`. An exclusion SHALL need a non-empty reason (it is shown with every refusal), and `unexclude` SHALL name the range exactly as it was excluded. A policy edited into an invalid state by hand SHALL not replace the one in force (spec 004). The registry is one of `cargo`, `npm`, `pypi` and `go`. `sluis admin` with no command prints the usage and exits 2; bad arguments exit 2 and failures 1.

**Implementation:** `src/cli/admin.rs::command`, `src/cli/admin.rs::exclude`, `src/cli/admin.rs::unexclude`, `src/cli/admin.rs::exclusions`, `crates/sluis-core/src/policy/edit.rs::add_exclusion`, `crates/sluis-core/src/policy/edit.rs::remove_exclusion`

#### Scenario: exclude and unexclude on a running server

- GIVEN a running server and a policy file with a comment and a setting of its own
- WHEN `exclude cargo cfg-if --versions =1.0.0 --reason ...` runs, then `exclusions`, then `unexclude` with the same range
- THEN the version is refused with the reason and left out of the index, the list names it, the file is back to its original text afterwards, and the version is released again

**Tests:** `tests/integration/admin.rs::exclude_and_unexclude_on_a_running_server`

#### Scenario: an exclusion needs a reason

- GIVEN no policy file
- WHEN `sluis admin exclude npm left-pad` runs without `--reason`
- THEN it exits 2, says `--reason is required`, and writes no file

**Tests:** `tests/integration/admin.rs::exclude_needs_a_reason`

#### Scenario: a broken hand edit leaves the policy in force

- GIVEN an exclusion made through `sluis admin`
- WHEN someone adds an unknown key to the file by hand
- THEN the version stays refused, and the server logs a refused reload naming the key

**Tests:** `tests/integration/admin.rs::a_broken_edit_leaves_the_policy_in_force`

### Requirement 12: The statistics page [SHOULD]

`sluis server` (`--web`, default `127.0.0.1:7274`) and `sluis dev` (`--web`, default `127.0.0.1:7275`) SHALL serve a read-only statistics page on a listener of its own: `GET /` as HTML and `GET /stats.json` as JSON, `HEAD` for both, 405 for any other method and 404 for any other path, with security headers, no cookies and no login of its own. `--web` SHALL take a loopback address only (`127.0.0.1` or `localhost`) and be refused otherwise (exit 2); access from elsewhere is the job of a reverse proxy (ADR-0022). The dev banner prints the page's address as `/` (#279); the page has no token and answers on `/` only.

`sluis server` SHALL also answer two probes for an external monitor, before any sign-in and with no cookie and no version: `GET /health`, `200` `{"status":"ok"}` while the process answers, and `GET /ready` (#358), `200` `{"status":"ready"}` when the server can do its job and else `503` `{"status":"not_ready","failing":[...]}` naming each failing check by a fixed word: `advisories` (the oldest registry's data is older than twice `osv-refresh-secs` plus an hour; off when refresh is off), `snapshot` (the snapshot counter cannot be read; not its age, as the issuer reissues only on change, ADR-0013), `store` (a file cannot be written and removed beside the records) and `go_index` (the Go feed has not caught up for 15 minutes; only once Go is in use and the delay is on). Both take `GET` and `HEAD` only, and `/ready` is built from the 30-second cached reading, so a flood of probes costs one read per interval. A reading that was not taken is not ready.

`sluis dev` SHALL also serve a served screen: `GET /served` as HTML and `GET /served.json` as JSON, the newest artifacts handed out, newest first (`?limit=`, default 50, at most 200), each with its time, ecosystem, package, version, cache and state, and, where the log has them, who asked (the name, and the identity: for a machine its certificate fingerprint and enrolment), never an address, leaving out a column no row fills. A row logged before #472 SHALL be shown as it was, marked as naming its caller by name only, with a note saying why (ADR-0036). `sluis server` SHALL answer 404 there, and its page SHALL NOT link to it, until sign-in exists (E9, ADR-0022). The screen is read-only on the same terms as the page.

`sluis dev` SHALL also serve a query screen: `GET /query` as HTML and `GET /query.json` as JSON, running one SQL `SELECT` (`?sql=...`) over the log table it reads `FROM` (`upstream`, `decisions`, and `served` in `sluis dev` or `downloads` on a server; `?table=` may name it; an unknown table is refused with 400 and the names of the tables there are) with db-core's column engine. The text SHALL be at most 2048 bytes, one statement and start with `SELECT`; anything else (INSERT, DROP, several statements) is refused with 400 and changes nothing. The answer is cut at 500 rows and says so, a query that takes more than 5 seconds gets 504, and a second query while one runs gets 429. The page lists the tables with their columns and the members of `fields` their rows usually carry. With no `sql` the page shows the form and example queries for the tables the mode has, as links. `sluis server` SHALL answer 404 and not link to it, for the same reason as the served screen.

**Implementation:** `crates/sluis-core/src/web/query.rs::run`, `crates/sluis-core/src/web/query.rs::check_sql`, `crates/sluis-core/src/web/query.rs::bounded`, `crates/sluis-core/src/web/query.rs::param`, `crates/sluis-core/src/web.rs::query_response`, `crates/sluis-core/src/web.rs::query_html`,  `crates/sluis-core/src/web.rs::handle_with`, `crates/sluis-core/src/web.rs::served_row`, `crates/sluis-core/src/web.rs::limit_of`, `crates/sluis-core/src/logs.rs::recent`, `crates/sluis-core/src/web.rs::handle`, `crates/sluis-core/src/web.rs::to_json`, `crates/sluis-core/src/web.rs::to_html`, `src/cli/layers.rs::parse_web`, `src/cli/layers.rs::spawn_web`, `crates/sluis-core/src/web.rs::ready`, `crates/sluis-core/src/web.rs::failing`, `crates/sluis-core/src/web.rs::is_ready_path`, `crates/sluis-core/src/web.rs::advisory_max_age`, `crates/sluis-core/src/snapshot.rs::issuable`

#### Scenario: the server serves its numbers read-only

- GIVEN a running server
- WHEN `/`, `/stats.json`, a POST, an unknown path and a HEAD are requested on the web port
- THEN the page and the JSON are served with security headers, the POST gets 405, the unknown path 404, and the HEAD no body

**Tests:** `tests/integration/web.rs::the_server_serves_its_numbers_read_only`

#### Scenario: dev serves the page without a token

- GIVEN `sluis dev`
- WHEN the page and `/stats.json` are requested without a token
- THEN both are served, the token is not on the page, a POST gets 405, and the banner gives the address as `/`

**Tests:** `tests/integration/web.rs::dev_serves_the_page_without_a_token`

#### Scenario: the newest artifacts served, with who asked and never where from

- GIVEN a served log with five artifacts, each handed to a named user at an address in rows from before #472, and a row naming a machine by fingerprint and enrolment
- WHEN `/served` and `/served.json?limit=2` are requested
- THEN the two newest come first with their ecosystem, package, version, cache and the user in both responses, the old rows are marked and their address is not shown, the machine row shows its fingerprint and enrolment, and a column no row fills is left out

**Tests:** `tests/unit/served_screen.rs::the_newest_artifacts_come_first_and_the_limit_cuts`, `tests/unit/served_screen.rs::an_old_row_shows_its_name_is_marked_legacy_and_hides_its_address`, `tests/unit/served_screen.rs::a_machine_row_shows_its_fingerprint_and_enrolment`, `tests/unit/served_screen.rs::an_empty_column_is_left_out`

#### Scenario: the limit has a default and a cap

- GIVEN `?limit=` absent, zero, huge or not a number
- WHEN the served screen reads it
- THEN it shows 50, 1, 200 and 50 rows at most

**Tests:** `tests/unit/served_screen.rs::the_limit_has_a_default_and_a_cap`, `tests/unit/served_screen.rs::an_event_without_a_package_url_is_left_out`

#### Scenario: dev serves the served screen and the server does not

- GIVEN `sluis dev` and `sluis server`
- WHEN `/served` and `/served.json` are requested on each page
- THEN dev answers 200 with the security headers (POST gets 405, HEAD no body) and links to it from `/`, and the server answers 404 and has no link

**Tests:** `tests/integration/web.rs::dev_serves_the_served_screen`, `tests/unit/served_screen.rs::without_a_served_table_the_screen_is_not_there`, `tests/integration/web.rs::the_server_serves_its_numbers_read_only`

#### Scenario: a query is one SELECT, and nothing else runs

- GIVEN a served table with three events
- WHEN INSERT, DROP, `SELECT 1; DROP ...`, an empty text, a text over 2048 bytes and an unknown table are sent to `/query.json`
- THEN each gets 400 and the table still answers a SELECT with its three rows

**Tests:** `tests/unit/query_screen.rs::only_one_select_statement_is_accepted`, `tests/unit/query_screen.rs::writes_and_several_statements_are_refused_and_change_nothing`, `tests/unit/query_screen.rs::a_query_string_is_percent_decoded`

#### Scenario: a query is bounded in rows, time and number

- GIVEN a table of 600 events and a query that does not finish
- WHEN `SELECT "at" FROM served` is run, and when a second query arrives during the slow one
- THEN 500 rows come back marked truncated, the slow query times out (504), the second gets 429, and the slot is free again when the slow one ends

**Tests:** `tests/unit/query_screen.rs::the_rows_are_cut_at_the_cap`, `tests/unit/query_screen.rs::a_slow_query_times_out_and_holds_the_slot_until_it_ends`, `tests/unit/query_screen.rs::a_select_over_the_table_answers_with_rows`

#### Scenario: the query screen offers the tables of the mode, with examples that run

- GIVEN the tables a server has (`upstream`, `decisions`, `downloads`) and the ones `sluis dev` has (`upstream`, `decisions`, `served`)
- WHEN `/query` is requested, every example on it is run, and a query reads a table the mode lacks
- THEN the page lists each table with the columns and the members of `fields` its writer logs, no example reads a table the mode lacks, every example answers with rows, and the unknown table gets 400 with the names of the tables there are

**Tests:** `tests/unit/query_screen.rs::every_example_of_every_mode_runs_and_is_linked_without_a_table`, `tests/unit/query_screen.rs::the_page_lists_the_columns_and_collapses_them_after_a_result`, `tests/unit/query_screen.rs::the_tables_section_lists_the_tables_the_mode_has`, `tests/unit/query_screen.rs::a_missing_table_names_the_tables_there_are`, `tests/unit/query_screen.rs::the_fields_listed_for_a_table_are_the_ones_its_writer_logs`

#### Scenario: dev serves the query screen and the server does not

- GIVEN `sluis dev` and `sluis server`
- WHEN `/query` and `/query.json` are requested on each
- THEN dev answers 200 with the form (POST gets 405) and links to it from `/`, and the server answers 404 and has no link

**Tests:** `tests/integration/web.rs::dev_serves_the_query_screen`, `tests/unit/query_screen.rs::an_empty_form_shows_examples_and_without_queries_there_is_no_screen`, `tests/integration/web.rs::the_server_serves_its_numbers_read_only`

#### Scenario: the admin pages show the rules and explain a verdict

- GIVEN `sluis server` with sign-in configured and `packages` on
- WHEN an admin opens `/admin` and `/admin/explain?eco=&package=&version=`
- THEN `/admin` lists the rules in force, and explain names the rule that decides for that version, the same as the gate, and writes nothing; without sign-in, or with `packages` off, both answer 404 and the menu has no Admin item, and POST gets 405

**Implementation:** `crates/sluis-core/src/web/admin.rs::answer`, `crates/sluis-core/src/web/admin.rs::candidate_of`, `crates/sluis-core/src/web/admin.rs::rules_html`, `crates/sluis-core/src/web/admin.rs::explain_html`, `crates/sluis-core/src/model.rs::InstallCode::from_description`

**Tests:** `tests/unit/admin_screen.rs::explain_agrees_with_the_baseline_on_the_same_facts`, `tests/unit/admin_screen.rs::explain_names_the_rule_that_decides`, `tests/unit/admin_screen.rs::the_admin_screens_exist_only_where_an_admin_view_is_given`, `tests/unit/admin_screen.rs::the_admin_screens_are_read_only`

#### Scenario: an admin changes the policy or a version from the web

- GIVEN `sluis server` with sign-in, an admin session and a writable policy file
- WHEN the admin posts a form to `/admin/policy` (add or remove an `[[exclude]]`, `[[allow_name]]` or `[[allow_source]]`) or to `/admin/state` (release, recall or block one version), with the form token of the session, a reason and the file hash (or the state) the page saw
- THEN the change is recorded in `decisions` with the person's `sub`, the action, the reason and the file hashes before and after, and only then made, through the same edits as `sluis admin`; a wrong token is 403, a changed file or state is 409 and a missing reason or an edit the policy refuses is 400, each changing nothing; a change that cannot be recorded is not made; with no writable policy file the pages are read-only and the write is 403

**Implementation:** `crates/sluis-core/src/web/admin_write.rs::write`, `crates/sluis-core/src/web/admin_write.rs::policy_change`, `crates/sluis-core/src/web/admin_write.rs::state_change`, `crates/sluis-core/src/web/admin_write.rs::form_token`, `crates/sluis-core/src/web/admin_write.rs::controls`, `crates/sluis-core/src/web/signin.rs::guard`, `crates/sluis-core/src/sso.rs::Sso::who`

**Tests:** `tests/unit/admin_screen.rs::a_signed_in_admin_adds_an_exclusion_and_it_is_recorded_with_who_and_the_hashes`, `tests/unit/admin_screen.rs::a_write_without_this_sessions_form_token_changes_nothing`, `tests/unit/admin_screen.rs::a_write_after_the_file_changed_is_refused_and_shows_the_file_as_it_is`, `tests/unit/admin_screen.rs::a_write_needs_a_reason`, `tests/unit/admin_screen.rs::an_edit_the_policy_refuses_changes_nothing_and_says_why`, `tests/unit/admin_screen.rs::allowances_and_removals_go_through_the_same_edits_as_the_cli`, `tests/unit/admin_screen.rs::the_rules_page_carries_forms_only_for_a_session_and_a_writable_file`, `tests/unit/admin_screen.rs::a_version_is_recalled_from_its_explain_page_and_recorded`, `tests/unit/admin_screen.rs::a_state_change_for_a_version_without_a_record_is_refused`

#### Scenario: a non-loopback web address is refused

- GIVEN `sluis server`
- WHEN it is started with `--web 0.0.0.0:0`
- THEN it fails and says the page listens on loopback only

**Tests:** `tests/integration/web.rs::a_non_loopback_web_address_is_refused`

#### Scenario: ready says whether the server can do its job

- GIVEN a running server with fresh advisory data and a writable store
- WHEN `/ready` is requested with GET, HEAD and POST, and `/health` with GET
- THEN GET is `200` with `{"status":"ready"}` and no cookie, HEAD has no body, POST is 405 and `/health` is still 200

**Tests:** `tests/integration/web.rs::ready_answers_200_when_the_server_can_do_its_job`, `tests/unit/web_nav.rs::ready_says_so_when_nothing_fails_and_carries_nothing`, `tests/unit/web_nav.rs::ready_head_has_the_status_and_no_body_and_other_methods_are_refused`, `tests/unit/web_nav.rs::only_slash_ready_is_the_ready_path`

#### Scenario: not ready names the failing check

- GIVEN a server whose store cannot be written, or a reading that was not taken
- WHEN `/ready` is requested
- THEN it is `503` with `"status":"not_ready"` and the fixed name of each failing check, not a path, while `/health` stays `200`

**Tests:** `tests/integration/web.rs::ready_answers_503_when_the_store_cannot_be_written`, `tests/unit/web_nav.rs::not_ready_is_a_503_that_names_each_failing_check`, `tests/unit/web_nav.rs::a_reading_that_was_not_taken_is_not_ready`

#### Scenario: the probes need no session

- GIVEN a server with Okta sign-in
- WHEN `/ready` and `/health` are requested without a session
- THEN both answer `200` with no cookie, while `/` redirects to sign-in

**Tests:** `tests/integration/sso.rs::the_probes_answer_without_a_session`

#### Scenario: a late Go feed, an unreadable counter and a stopped refresh

- GIVEN the Go follower, a snapshot directory, and advisory refresh turned off
- WHEN the lag, the counter and `/ready` are read
- THEN the lag is `None` until the follower starts and never below zero, a missing counter is fine and an unreadable one is not, and with refresh off the advisory check is off

**Tests:** `tests/unit/goindex.rs::the_follower_reports_how_long_since_it_caught_up`, `tests/unit/snapshot.rs::a_snapshot_can_be_issued_while_its_counter_reads`, `tests/integration/web.rs::ready_ignores_advisory_age_when_refresh_is_off`

### Requirement 13: sluis ci [SHOULD]

`sluis ci` (layer 3 for a CI job in front of a server, in the README table) SHALL be one step that verifies its own binary, exchanges the job's OIDC token for a short-lived server token, restores and saves the cache, starts layer 3, configures the job's tools and audits the lockfile (spec 001, Req 11, ADR-0007). It does not exist: today a CI job runs `sluis proxy` and `sluis audit` itself, as docs/ci.md describes.

**Implementation:** (planned)

### Requirement 14: Identity, roles and a management API [MUST]

Enrollment by one-time code is built (spec 002, Req 15, ADR-0028); enrollment through SSO, roles, the access cascade (levels 1 to 3, with SSO), the OIDC exchange for CI, a second approver for break-glass and exception release (today `release --exception-approved-by` takes one name, Req 9), and the management API with its web interface are not built; the `identity` modules and the control plane's other endpoints do not exist. The requirement is in spec 002, Req 15 and Req 16, and in spec 001, Req 11.

**Implementation:** (planned)
