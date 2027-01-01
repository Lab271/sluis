---
domain: audit
version: 0.1.0
status: draft
date: 2026-11-29
---

# 003: Audit

`sluis audit` reads a project's lockfiles and judges every locked package, with no package downloaded and, in standalone mode, no sluis server (ADR-0007, ADR-0013). It runs in two modes: **standalone**, against the local policy file, OSV advisories and the registries' own metadata, and **server**, against what a sluis server decided. `sluis audit update-db` fetches OSV's bulk data for offline audits. `sluis sbom check` is the same question asked of an SBOM, answered by the server. The lockfile readers belong to the registry adapters (ADR-0010; Python in ADR-0014, Go in ADR-0015); the clock is a value passed in (ADR-0004). The report format is in `docs/audit-json.md`, the policy keys the audit reads in `docs/policy.md`. Each requirement links its code in `**Implementation:**` and each scenario its tests in `**Tests:**`; `(planned)` marks what is not built yet (ADR-0024, `make assurance`).

### Requirement 1: Modes, flags and exit codes [MUST]

`sluis audit [options] [PATH...]` SHALL audit the lockfiles at or under each PATH (default `.`) and SHALL exit 0 when no finding fails, 1 when at least one does, and 2 when the audit could not run: a bad flag, no lockfile found, an unreadable lockfile or policy, an unreachable OSV, registry or server. A check that cannot be made SHALL fail the audit with 2, never pass it as "no findings". With `--server URL`, and with no `--server` on a machine that is enrolled with a server, the audit SHALL ask that sluis server (Req 8) and SHALL refuse to combine with `--standalone` or `--offline`; the audit SHALL then apply the server's policy to its local checks (the policy the gate serves at `/-/sluis/policy`), so the list on the server is the only list, unless `--policy` names a file (#500); over `http://` the server SHALL be on loopback, anywhere else it SHALL be `https://` (mTLS). Without a server (no `--server` and no enrollment, or `--standalone` or `--offline`) the audit is standalone: advisories come online from OSV or, with `--offline`, from bulk data (Req 5, Req 6), and registry metadata comes from the registries directly, or, unless `--standalone` is given, from a `sluis dev` listening on `--port` (default 7271), which asks for no token (#496). `--standalone` and `--offline` SHALL NOT be combined with an explicit `--server`. The policy is read from `--policy`, else `./sluis-policy.toml` if it exists, else the defaults; an unreadable `--policy` is an error. The other flags are `--format text|json`, `-q/--quiet`, `--osv URL`, `--upstream REGISTRY=URL` (`cargo`, `npm`, `pypi`, or `go` for the checksum database), `--sumdb-key KEY`, `--server-key HEX` (pinned on first use when absent), `--server-ca`, `--client-cert` and `--client-key`.

**Implementation:** `src/cli/audit.rs::command`, `src/cli/audit.rs::parse`, `src/cli/audit.rs::run`, `src/cli/audit.rs::load_policy`, `src/cli/audit.rs::origin`, `src/cli/audit.rs::explain`, `crates/sluis-core/src/audit.rs::run`, `crates/sluis-core/src/audit.rs::run_server`, `crates/sluis-core/src/audit/metadata.rs::check` (where the registries are asked), `src/cli/layers.rs::client_files` (the mTLS files)

#### Scenario: an audit that could not run exits 2

- GIVEN an OSV that nothing listens on, a directory with no lockfile, a policy with an unknown key, a policy path that does not exist, an unknown flag, and `--offline` with no OSV data in the cache
- WHEN `sluis audit` runs for each
- THEN each exits 2 with its reason on stderr, and the OSV one prints nothing on stdout

**Tests:** `tests/integration/audit.rs::an_audit_that_could_not_run_is_exit_code_two`

#### Scenario: a server off this machine needs mTLS

- GIVEN `--server http://server.example:7272`
- WHEN `sluis audit` runs
- THEN it exits 2 without asking anything

**Tests:** `tests/integration/mtls.rs::off_loopback_needs_mtls`

#### Scenario: the help names the flags

- GIVEN `sluis audit --help`
- WHEN it runs
- THEN it exits 0 and names `--standalone`, `--policy`, `--offline`, `--format`, `--quiet`, `--port`, `--osv`, `--upstream` and `update-db`

**Tests:** `tests/integration/audit.rs::help_documents_every_flag`

### Requirement 2: Lockfile discovery and formats [MUST]

The audit SHALL find lockfiles at or under each PATH, up to 8 directory levels deep and skipping `node_modules`, `target`, `.git`, `.venv` and `vendor`; a PATH that is a file SHALL be a lockfile or go.mod. It SHALL read, per ecosystem: cargo `Cargo.lock`; npm `package-lock.json` (lockfile version 2 or 3), `pnpm-lock.yaml` (lockfile versions 5 to 9) and `yarn.lock` (v1 and berry); PyPI `uv.lock`, `pylock.toml` (and `pylock.*.toml`) and a `requirements.txt`; Go `go.sum`, plus the `replace` directives of `go.mod`. A `requirements.txt` SHALL be found only when it pins by hash (`--hash=`); named on the command line it is always read. Yarn berry records a checksum of yarn's own, not the registry's, so a berry entry has no hash to cross-check and says so. A repository's own code SHALL be no dependency: a cargo package with no source whose `[package]` name is a `Cargo.toml` under the lockfile's directory, and an npm workspace link that stays inside the tree; a path or link that leaves the tree is still a non-registry source. A lockfile that cannot be parsed SHALL fail the audit with exit code 2, naming the file. The readers SHALL be total: a hostile lockfile is an error, never a panic. A Go project with a `vendor/modules.txt` is noted (warn only) and its vendored sources are not read.

**Implementation:** `crates/sluis-core/src/audit/lockfiles.rs::discover`, `crates/sluis-core/src/audit/lockfiles.rs::read`, `crates/sluis-core/src/audit/lockfiles.rs::notes`, `crates/sluis-core/src/audit/lockfiles.rs::is_own`, `crates/sluis-core/src/lockfile.rs`, `crates/sluis-core/src/registry/cargo.rs::cargo_lock`, `crates/sluis-core/src/registry/npm.rs::package_lock`, `crates/sluis-core/src/registry/npm/pnpm.rs::pnpm_lock`, `crates/sluis-core/src/registry/npm/yarn.rs::yarn_lock`, `crates/sluis-core/src/registry/pypi/lock.rs::uv_lock`, `crates/sluis-core/src/registry/pypi/lock.rs::pylock_toml`, `crates/sluis-core/src/registry/pypi/lock.rs::requirements_txt`, `crates/sluis-core/src/registry/go/lock.rs::go_sum`, `crates/sluis-core/src/registry/go/lock.rs::go_mod`

#### Scenario: pnpm and yarn lockfiles are audited

- GIVEN a project with a `pnpm-lock.yaml` and another with a v1 `yarn.lock`, each locking `ms@2.1.3`
- WHEN `sluis audit` runs on each
- THEN both report `npm:ms@2.1.3` and count one lockfile

**Tests:** `tests/integration/audit.rs::pnpm_and_yarn_lockfiles_are_audited`, `tests/unit/lockfiles_more.rs::pnpm_9_packages_are_read_scoped_and_with_peers`, `tests/unit/lockfiles_more.rs::yarn_berry_entries_are_read_by_name_and_version_and_say_so`

#### Scenario: a requirements file counts only when it pins by hash

- GIVEN a `requirements.txt` with `requests>=2` and no hashes
- WHEN `sluis audit` runs on its directory, and then on the file itself
- THEN the directory run exits 2 as having no lockfile, and the file run reads it and exits 1 on what it does not pin

**Tests:** `tests/integration/audit.rs::requirements_are_audited_only_when_they_pin_by_hash_and_a_foreign_source_is_flagged`

#### Scenario: the three Python lock forms are judged alike

- GIVEN a `uv.lock`, a `pylock.toml` and a hash-pinned `requirements.txt` for the same packages
- WHEN `sluis audit` runs on each
- THEN all three pass the same audit, as does a lock written through sluis's loopback index

**Tests:** `tests/integration/audit.rs::the_three_python_lock_forms_pass_the_same_audit`, `tests/integration/audit.rs::a_lock_written_through_sluis_audits_like_a_canonical_one`

#### Scenario: a workspace crate is no dependency

- GIVEN a `Cargo.lock` that lists the repository's own crate with no source
- WHEN `sluis audit` runs on the bare lockfile path
- THEN the crate is not flagged and the audit passes

**Tests:** `tests/integration/audit.rs::a_workspace_crate_is_no_dependency_even_for_a_bare_lockfile_path`, `tests/unit/lockfiles_more.rs::cargo_workspace_crates_are_not_dependencies_but_a_path_out_of_the_tree_is`

#### Scenario: a vendored Go project is noted, not audited

- GIVEN a `go.sum` beside a `vendor/modules.txt`, and a vendored module with a `go.sum` of its own naming an unknown version
- WHEN `sluis audit` runs
- THEN the vendored `go.sum` is not read, the top-level one is audited as locked, and the audit passes with a note

**Tests:** `tests/integration/audit.rs::a_vendor_directory_is_noted_and_its_lockfiles_are_not_audited`, `tests/unit/golock.rs::go_files_are_found_and_vendored_ones_are_not`

### Requirement 3: Non-registry sources and unpinned images [MUST]

A locked package that does not come from a registry the audit can ask SHALL be a failing `source` finding unless the policy has an `[[allow_source]]` entry with that name and that source string. That covers a `git+` source in `Cargo.lock`, a path or non-registry `resolved` or link in `package-lock.json`, an unresolved npm entry, a git, URL, path, directory, editable or virtual source in `uv.lock`, a non-registry `pnpm-lock.yaml` tarball, git or directory, a requirement that is not pinned by version, and a Go `replace` directive to a local path or another module. A non-registry package SHALL be asked of no registry and no OSV. The audit SHALL also report container image references without a digest (`FROM` in Dockerfiles and Containerfiles, `image:` in compose files and Kubernetes manifests); these are warnings and never fail the audit.

**Implementation:** `crates/sluis-core/src/audit.rs::sources`, `crates/sluis-core/src/audit/images.rs::scan`, `crates/sluis-core/src/registry/go/lock.rs::go_mod`, `crates/sluis-core/src/registry/cargo.rs::cargo_lock`, `crates/sluis-core/src/registry/npm.rs::package_lock`, `crates/sluis-core/src/registry/pypi/lock.rs::uv_lock`

#### Scenario: a git dependency and an unpinned image are reported

- GIVEN a `Cargo.lock` with a `git+` package and a Dockerfile with `FROM debian:stable`
- WHEN `sluis audit` runs
- THEN the git package is a `FAIL ... source` finding, the image is reported as not pinned by digest, the exit code is 1, and the JSON report lists one image

**Tests:** `tests/integration/audit.rs::bypasses_flagged`, `tests/unit/lockfiles_more.rs::image_references_without_a_digest_are_found`, `tests/unit/lockfile.rs::cargo_git_and_path_sources_are_non_registry`

#### Scenario: the allowlist accepts a named source

- GIVEN a git dependency, and a policy with `[[allow_source]]` for that name and source
- WHEN `sluis audit` runs with and without the policy
- THEN it fails without it and no longer reports that package with it

**Tests:** `tests/integration/audit.rs::malware_and_hash_and_source_failures`

#### Scenario: a Go replace is a bypass unless allowed

- GIVEN a `go.mod` that replaces one module with a local path and another with a fork
- WHEN `sluis audit` runs, then runs again with `[[allow_source]]` entries for both
- THEN the first run exits 1 naming both replaces and the second exits 0

**Tests:** `tests/integration/audit.rs::a_replace_to_a_local_path_or_another_module_is_flagged_unless_allowed`, `tests/unit/golock.rs::replace_directives_are_sources_that_bypass_every_registry`

#### Scenario: a git source in a Python lock is flagged

- GIVEN a `uv.lock` whose package has a git source
- WHEN `sluis audit` runs
- THEN it exits 1 and the finding names the `git+` source

**Tests:** `tests/integration/audit.rs::requirements_are_audited_only_when_they_pin_by_hash_and_a_foreign_source_is_flagged`

### Requirement 4: Exclusions, dependency confusion and look-alikes [MUST]

In standalone mode the audit SHALL fail a locked package that is covered by an `[[exclude]]` entry of the policy (registry, name, version range written in that ecosystem's syntax, reason, date) as `excluded`; a range the reader cannot parse SHALL match, so a broken exclusion fails rather than passes. It SHALL fail as `dependency-confusion` a locked package in a policy `[[internal]]` namespace whose lockfile records a registry other than the internal origin (Go is exempt: `go.sum` records no URL). It SHALL fail as `typosquat` a locked registry package within `typosquat_distance` edits of a popular name of its registry, unless the policy has an `[[allow_name]]` entry for it; a distance of 0 turns the check off, and Go has no popular-name list. Packages in an internal namespace SHALL be sent to neither the public registries nor OSV, since asking would reveal the name. The dependency-confusion and typosquat checks, and the source check of Req 3, also run in server mode.

**Implementation:** `crates/sluis-core/src/audit.rs::exclusions`, `crates/sluis-core/src/audit.rs::confusion`, `crates/sluis-core/src/audit.rs::lookalikes`, `crates/sluis-core/src/audit/ranges.rs::matches`, `crates/sluis-core/src/audit/ranges.rs::readable`, `crates/sluis-core/src/typosquat.rs::lookalike`, `crates/sluis-core/src/policy.rs::internal_for`, `crates/sluis-core/src/policy.rs::name_allowed`, `crates/sluis-core/src/registry/pypi/version.rs::specifier_matches`

#### Scenario: an excluded version fails with the reason

- GIVEN a policy excluding `cfg-if` `>=1.0, <2` with the reason "broken release", and a project locking `cfg-if 1.0.0`
- WHEN `sluis audit` runs
- THEN the output has `FAIL cargo:cfg-if@1.0.0 excluded: on the exclusion list since 2026-09-01: broken release`, with advice to move out of the range

**Tests:** `tests/integration/audit.rs::every_failure_says_what_and_what_to_do`

#### Scenario: ranges are read in each ecosystem's syntax

- GIVEN exclusion ranges in cargo, npm, Go and PEP 440 syntax, and one that cannot be read
- WHEN versions are matched against them
- THEN each range matches as its ecosystem defines it, and the unreadable one matches everything

**Tests:** `tests/unit/audit_ranges.rs::cargo_requirements`, `tests/unit/audit_ranges.rs::npm_ranges`, `tests/unit/audit_ranges.rs::go_ranges_read_go_versions`, `tests/unit/audit_ranges.rs::what_cant_be_read_matches`

#### Scenario: an internal name locked from the public registry fails

- GIVEN an `[[internal]]` namespace `@acme` with its own origin, and `@acme/utils` locked from registry.npmjs.org
- WHEN the audit runs
- THEN the only finding is a failing `dependency-confusion`, OSV and the public registry were asked nothing, and locked from the internal origin the package passes

**Tests:** `tests/integration/audit.rs::an_internal_name_locked_from_the_public_registry_fails_the_audit`

#### Scenario: a look-alike fails unless allowed

- GIVEN a lockfile with the npm package `crossenv`
- WHEN the audit runs with the default policy, and with an `[[allow_name]]` entry for it
- THEN the first has a failing `typosquat` finding naming `cross-env` and the second has none

**Tests:** `tests/integration/audit.rs::a_lookalike_in_a_lockfile_fails_the_audit`, `tests/unit/typosquat.rs::known_squats_of_popular_names_are_lookalikes`

### Requirement 5: OSV advisories, online and offline [MUST]

In standalone mode the audit SHALL look up every locked registry package in OSV, either online (`POST /v1/querybatch` in chunks of 1000, following result pages, then `GET /v1/vulns/{id}` for each id found, which sends the dependency list to OSV) or, with `--offline`, in the bulk data that `sluis audit update-db` stored (which sends nothing). Both SHALL give the same findings on the same data. An advisory SHALL be judged by one rule: a withdrawn advisory is ignored; an id starting `MAL-` always fails, as `malware`; any other advisory fails, as `advisory`, when its severity is at or above the policy's `cve_threshold`, and an unknown severity fails once a threshold is set; with no threshold, or below it, it is reported and does not fail. Any network failure, unexpected status or malformed answer SHALL fail the audit with exit code 2. An ecosystem present in the lockfiles but missing from the offline data SHALL fail the audit, never pass it. Offline, the audit SHALL also find advisories that name a locked version as their fix, so that `[security_fixes]` can shorten the delay of Req 7; online it cannot, so a fix waits the full delay.

**Implementation:** `crates/sluis-core/src/osv.rs::audit_online`, `crates/sluis-core/src/osv.rs::judge`, `crates/sluis-core/src/osv/db.rs::audit`, `crates/sluis-core/src/osv/db.rs::fixes`, `crates/sluis-core/src/osv/version.rs::affects`, `crates/sluis-core/src/osv/version.rs::fixes`, `crates/sluis-core/src/audit.rs::run`

#### Scenario: malware always fails, severity needs a threshold

- GIVEN a lockfile with a package that has a `MAL-` advisory, one with a HIGH advisory, and a withdrawn advisory
- WHEN the audit asks OSV with no threshold, then with a HIGH threshold
- THEN malware fails in both, the HIGH advisory is only reported without a threshold and fails with it, and the withdrawn one is dropped

**Tests:** `tests/integration/audit.rs::standalone_mode`, `tests/unit/osv.rs::malware_always_fails_and_withdrawn_is_ignored`, `tests/unit/osv.rs::a_cve_fails_at_or_above_the_threshold_only`, `tests/unit/osv.rs::an_unknown_severity_fails_once_a_threshold_is_set`

#### Scenario: offline and online agree

- GIVEN the same advisories served online and installed as bulk data for cargo, npm and PyPI
- WHEN both audits run at each of three thresholds
- THEN the findings are identical

**Tests:** `tests/integration/audit.rs::offline_and_online_give_identical_results`

#### Scenario: a failure to ask OSV fails closed

- GIVEN an OSV that is down, answers 500 or 429, or answers garbage
- WHEN the audit asks it
- THEN it returns an error and not an empty list of findings

**Tests:** `tests/integration/audit.rs::a_network_failure_fails_the_audit_closed`

#### Scenario: paging and chunking

- GIVEN OSV answers that continue on a next page, and a lockfile larger than one batch
- WHEN the audit asks
- THEN every page is followed and the queries are chunked

**Tests:** `tests/integration/audit.rs::paginated_results_are_followed_and_large_batches_chunked`

#### Scenario: a non-registry package is not asked about

- GIVEN a locked package from a git source
- WHEN the audit asks OSV
- THEN no query is sent for it

**Tests:** `tests/integration/audit.rs::non_registry_entries_are_not_asked_about`

### Requirement 6: Offline advisory data and `update-db` [MUST]

`sluis audit update-db [cargo|npm|pypi|go]` SHALL download OSV's `all.zip` for the named ecosystem, or for all four when none is named (the usage line lists only the first three; `go` is accepted), into `<cache>/sluis/osv/<ecosystem>/`, check every entry, build an index of package to advisory id, and write a manifest with the SHA-256 of both. The new data SHALL be built in a staging directory and swapped in by rename, and the old data SHALL be put back if the swap fails, so a failed update keeps the old data. Before an offline audit trusts the data it SHALL check the archive and the index against the manifest, and SHALL refuse data whose manifest is older than 30 days; a mismatch or stale data SHALL fail the audit with exit code 2 and name `sluis audit update-db` as the way out. The audit itself never downloads the bulk data.

**Implementation:** `src/cli/audit.rs::update_db`, `src/cli/audit.rs::registries`, `crates/sluis-core/src/osv/db.rs::update`, `crates/sluis-core/src/osv/db.rs::install`, `crates/sluis-core/src/osv/db.rs::build_index`, `crates/sluis-core/src/osv/db.rs::default_root`, `crates/sluis-core/src/osv.rs::bulk_endpoint`

#### Scenario: no data, or tampered data, fails closed

- GIVEN an empty cache, then cargo data only, then cargo data with its archive altered
- WHEN an offline audit of a cargo and an npm package runs against each
- THEN the first two fail for missing data (npm has none) and the tampered archive fails as not matching its manifest

**Tests:** `tests/integration/audit.rs::offline_without_valid_data_fails_closed`

#### Scenario: a failed update keeps the old data

- GIVEN installed data, then an update from a server that serves something that is not a zip, and one that answers 500
- WHEN `update` runs
- THEN both fail and the earlier data still audits

**Tests:** `tests/integration/audit.rs::a_failed_update_keeps_the_old_data`

#### Scenario: a tampered index or data past 30 days is refused

- GIVEN installed data whose index is emptied, and then data whose manifest is 31 days old
- WHEN an offline audit runs
- THEN the first fails naming the index, the second fails naming its age in days, and the restored index passes

**Tests:** `tests/integration/audit.rs::a_tampered_index_or_stale_data_is_refused`, `tests/unit/osv.rs::data_missing_its_archive_is_unusable_and_described_so`

### Requirement 7: Registry cross-check: delay, hash and withdrawn versions [MUST]

In standalone mode the audit SHALL ask each registry for each locked package's metadata once, however many versions are locked, and judge every locked registry version against it, with the clock passed in. It SHALL fail a version younger than the policy's `delay_days` as `delay` (a publish time in the future counts as younger), unless `[security_fixes]` applies: a version that fixes an advisory waits only its configured hours, and one released early by that rule is a `security-fix` note that does not fail. It SHALL fail as `hash` a lockfile hash the registry does not publish (cargo `cksum`, npm `integrity`, each PyPI file hash, the Go checksum database's `h1:` hashes for the zip and the `go.mod`; the Go record is proven first, by signature, inclusion and consistency, and a version it has no record of also fails). It SHALL fail as `missing` a package the registry has never heard of, and as `no-lock-hash` a registry entry whose lockfile records no hash. A version gone from the registry or yanked SHALL be `yanked` and fail only when the policy's `on_yanked` is `fail`. What cannot be checked SHALL be reported as a warning, never passed silently: `no-publish-time`, `no-registry-hash`, `no-lock-hash` for a format that records none, and `not-checked` for a package locked from a registry this audit does not ask. A package name that is unsafe in a request path SHALL fail the audit and never be sent.

**Implementation:** `crates/sluis-core/src/audit/metadata.rs::check`, `crates/sluis-core/src/audit/metadata.rs::evaluate`, `crates/sluis-core/src/audit/metadata.rs::go_issues`, `crates/sluis-core/src/audit.rs::fact`, `crates/sluis-core/src/registry/cargo.rs::version_facts`, `crates/sluis-core/src/registry/npm.rs::version_facts`, `crates/sluis-core/src/registry/pypi.rs::version_facts`, `crates/sluis-core/src/registry/go/sumdb.rs`, `crates/sluis-core/src/registry/pypi/version.rs::specifier_matches`

#### Scenario: a dependency bot's fresh version fails

- GIVEN a cargo and an npm lock whose versions the registries publish an hour ago, and a delay of 3 days
- WHEN the audit checks them
- THEN both fail as younger than the delay, and a zero-day delay lets them through

**Tests:** `tests/integration/audit.rs::bot_update_fails_audit`, `tests/unit/audit_metadata.rs::the_delay_is_exclusive_of_its_own_boundary`

#### Scenario: a lockfile hash the registry does not have fails

- GIVEN a `Cargo.lock` checksum and a `package-lock.json` integrity that differ from the registry's
- WHEN the audit runs
- THEN it fails as `hash`, and the finding names both hashes

**Tests:** `tests/integration/audit.rs::lockfile_hash_mismatch_fails`, `tests/integration/audit.rs::a_locked_hash_that_differs_names_both`, `tests/integration/audit.rs::a_python_hash_the_index_does_not_publish_fails`

#### Scenario: a withdrawn version fails only when the policy says so

- GIVEN versions the registry no longer lists or has yanked
- WHEN the audit runs with the default policy and with `on_yanked = "fail"`
- THEN the first only warns and the second fails

**Tests:** `tests/integration/audit.rs::a_version_gone_upstream_fails_only_if_the_policy_says_so`

#### Scenario: a go.sum is judged by the checksum database

- GIVEN a `go.sum` with matching hashes, one with a hash that differs, a version the database has no record of, and a database answer that is forged
- WHEN the audit runs against each
- THEN the match passes, the second and third fail, and the forged answer stops the audit

**Tests:** `tests/integration/audit.rs::a_go_sum_that_matches_the_checksum_database_passes`, `tests/integration/audit.rs::a_go_sum_hash_that_differs_from_the_checksum_database_fails`, `tests/integration/audit.rs::a_go_sum_version_the_database_has_no_record_of_fails`, `tests/integration/audit.rs::a_forged_checksum_database_answer_stops_the_audit`

#### Scenario: what cannot be checked is a warning

- GIVEN a package locked from a mirror, a registry that gives no publish time or hash, and a registry request that fails
- WHEN the audit runs
- THEN the first two are non-failing findings and the failed request fails the audit

**Tests:** `tests/integration/audit.rs::other_registries_are_not_checked_and_via_uses_the_sluis_paths`, `tests/unit/audit_metadata.rs::missing_facts_are_reported_never_passed_silently`, `tests/integration/audit.rs::each_package_is_fetched_once_and_a_failure_fails_the_audit`

#### Scenario: a hostile package name is never sent

- GIVEN lockfile names with spaces, a header injection, `..`, a query character, or nothing
- WHEN the audit checks them
- THEN each is rejected as malformed and no request is made for it

**Tests:** `tests/integration/audit.rs::a_hostile_package_name_is_never_sent_to_a_registry`

#### Scenario: a fix is let through after its hours

- GIVEN offline data in which `cfg-if 1.0.1`, published two hours ago, fixes a HIGH advisory, and `[security_fixes]` with `delay_hours` of 1, then 6
- WHEN the audit runs
- THEN with 1 hour it passes with a `security-fix` note, and with 6 it fails as `delay` naming the advisory

**Tests:** `tests/integration/audit.rs::an_offline_audit_lets_a_security_fix_through_after_its_hours`, `tests/unit/audit_metadata.rs::a_fix_waits_hours_in_the_audit_too`

### Requirement 8: Server mode [MUST]

With `--server`, the audit SHALL verify the server's snapshot first (signature against the pinned key, sequence against the one this machine held) and SHALL stop with exit code 2 if it cannot be trusted. It SHALL then ask the gate the release state of each locked registry version, once per package, and download no package. It SHALL fail as `recalled` or `blocked` a version that the snapshot or the gate withdrew, as `held` one in quarantine, as `unknown` one the gate never saw, and as `hash` a locked hash that differs from the one the gate released; for a PyPI version or a Go module with several files, the files whose hash the lock pins are the ones that count. In this mode the audit SHALL NOT apply the local exclusion list, the delay or OSV, which are the server's to judge; the local source, dependency-confusion and look-alike checks still apply (Req 3, Req 4). Over `https://` the client certificate is the credential; on loopback over `http://` the per-user token is.

**Implementation:** `crates/sluis-core/src/audit/server.rs::check`, `crates/sluis-core/src/audit/server.rs::snapshot`, `crates/sluis-core/src/audit/server.rs::file_findings`, `crates/sluis-core/src/audit.rs::run_server`, `crates/sluis-core/src/snapshot.rs`

#### Scenario: a recalled crate in a warm cache fails

- GIVEN a project whose dependencies the gate released, and one of them is then recalled
- WHEN `sluis audit --server` runs
- THEN it exits 1 naming the crate, the version and the advisory; before the recall, what the server released passes and the audit fetches nothing from the registry

**Tests:** `tests/integration/audit_server.rs::recalled_crate_fails_audit`, `tests/integration/audit_server.rs::what_the_server_released_passes`

#### Scenario: unknown versions and other bytes fail

- GIVEN a version the gate never resolved, and a lock pinning a hash other than the released one
- WHEN `sluis audit --server` runs
- THEN the first fails as not known to the server and the second as `hash`

**Tests:** `tests/integration/audit_server.rs::a_version_the_gate_never_saw_fails_audit`, `tests/integration/audit_server.rs::a_hash_that_differs_from_the_released_one_fails_audit`

#### Scenario: a snapshot signed by another key stops the audit

- GIVEN a server whose snapshot is signed with a key other than the one given with `--server-key`
- WHEN `sluis audit --server` runs
- THEN it exits 2 saying the snapshot can't be trusted

**Tests:** `tests/integration/audit_server.rs::a_snapshot_signed_by_another_key_stops_the_audit`

#### Scenario: PyPI and Go versions with several files

- GIVEN a `uv.lock` and a `go.sum` pinning versions the gate released, recalled, or never saw, or pinning other bytes
- WHEN `sluis audit --server` runs
- THEN released files pass, and a recall, an unknown version and a different hash each fail

**Tests:** `tests/integration/audit_server.rs::a_uv_lock_pinning_a_recalled_version_fails_the_audit`, `tests/integration/audit_server.rs::a_python_version_the_gate_never_saw_fails_and_one_lock_pinning_other_bytes_fails`, `tests/integration/audit_server.rs::a_go_sum_the_server_released_passes`, `tests/integration/audit_server.rs::a_go_sum_pinning_a_recalled_module_version_fails`, `tests/integration/audit_server.rs::a_go_sum_version_the_gate_never_saw_fails`, `tests/integration/audit_server.rs::a_go_sum_hash_that_differs_from_the_released_one_fails`

### Requirement 9: The report [MUST]

Each finding SHALL carry a stable rule id, the registry, package and version, whether it fails, what was found, what to do and the lockfiles that lock the package. The rule ids are, in standalone mode, `source`, `excluded`, `dependency-confusion`, `typosquat`, `malware`, `advisory`, `delay`, `security-fix`, `hash`, `yanked`, `missing`, `no-lock-hash`, `no-publish-time`, `no-registry-hash` and `not-checked`; server mode adds `blocked`, `recalled`, `held` and `unknown`. Of these, `security-fix`, `no-publish-time`, `no-registry-hash` and `not-checked` never fail; `advisory` fails only at or above the threshold, `yanked` only by policy, and `no-lock-hash` only when a format that records a hash has none. Unpinned images are listed apart, never failing. The text report SHALL be silent per package when all is well and end in one summary line (`sluis audit: N packages · N lockfiles · policy delay=Nd · ok`, or `FAILED (N failures · N warnings)`); a failure is one line `FAIL registry:name@version rule: detail; advice`, a warning one line `warn registry:name@version rule: detail; advice`, each ending ` (in LOCKFILE, …)` with the lockfiles that lock the package, and `--quiet` leaves out warnings and a passing summary. `--format json` SHALL print schema 1 with the findings sorted by package, version, registry and rule, so the same lockfiles give the same output in any order of PATHs. Duplicate findings SHALL be merged.

**Implementation:** `crates/sluis-core/src/audit/report.rs::text`, `crates/sluis-core/src/audit/report.rs::json`, `crates/sluis-core/src/audit.rs::fact`, `crates/sluis-core/src/audit.rs::advisory`, `crates/sluis-core/src/audit.rs::with_notes`, `crates/sluis-core/src/audit.rs::failed`, `docs/audit-json.md`

#### Scenario: a passing audit is one line

- GIVEN a project whose one dependency is clean
- WHEN `sluis audit` runs
- THEN stdout is exactly the summary line ending in `ok`, and the exit code is 0

**Tests:** `tests/integration/audit.rs::a_passing_audit_is_one_line`

#### Scenario: a warning does not fail

- GIVEN a package with a HIGH advisory and no `cve_threshold`
- WHEN `sluis audit` runs
- THEN it prints one `warn` line and a summary ending `ok (1 warnings)`, and exits 0

**Tests:** `tests/integration/audit.rs::warnings_are_reported_and_do_not_fail`

#### Scenario: a failure says what and what to do

- GIVEN a version published in the future and also excluded
- WHEN `sluis audit` runs
- THEN stdout has one `FAIL` line per finding, each with the detail and the advice, and the summary `FAILED (2 failures · 0 warnings)`

**Tests:** `tests/integration/audit.rs::every_failure_says_what_and_what_to_do`

#### Scenario: JSON is sorted and stable

- GIVEN two projects with the same lockfile
- WHEN `sluis audit --format json` runs with their paths in either order
- THEN both runs print the same schema-1 document, with findings in sorted order

**Tests:** `tests/integration/audit.rs::json_output_is_sorted_and_stable`

### Requirement 10: `sluis sbom check` [SHOULD]

`sluis sbom check FILE --server https://HOST:PORT` SHALL read the package URLs of a CycloneDX (`components[].purl`, nested components included) or SPDX (`packages[].externalRefs` of type `purl`) JSON SBOM, ask the server's gate about them with `GET /-/sluis/review?purls=...` on the data plane, in batches, and report per component whether it came through sluis, its state, and the advisories that applied when it was first fetched and now. The server SHALL be `https://` with mTLS (`--server-ca`, `--client-cert`, `--client-key`); the per-user token never travels in the clear, not even on loopback, and there is no default server. It SHALL fail (exit 1) a component that is unknown to sluis, recalled or blocked, or has a malware advisory now, and warn on one that is held, has another advisory, has no advisory data, or is not a registry package sluis serves. Exit 2 means it could not run: no server, a file that is not an SBOM, an unreadable file, or a server that cannot answer. The request to the gate SHALL be a GET, the gate SHALL refuse more than `MAX_PURLS` package URLs in one request, and no control-plane route SHALL exist for it.

**Implementation:** `src/cli/sbom.rs::command`, `src/cli/sbom.rs::parse_args`, `src/cli/sbom.rs::run`, `crates/sluis-core/src/review.rs::purls`, `crates/sluis-core/src/review.rs::findings`, `crates/sluis-core/src/review.rs::answer`, `crates/sluis-core/src/review.rs::text`, `crates/sluis-core/src/review.rs::failed`, `crates/sluis-core/src/gate.rs::review_answer`

#### Scenario: an SBOM is reviewed against what the server knows

- GIVEN an SBOM listing a crate that came through sluis and was then recalled, an npm package that never did, and a Maven component
- WHEN `sluis sbom check` runs over mTLS
- THEN it exits 1 with the recall and the unknown npm package as `FAIL` lines and the Maven component as a `not-checked` warning, and the JSON gives each component's state, whether it came through sluis, its first fetch and its number of users

**Tests:** `tests/integration/sbom.rs::an_sbom_is_reviewed_against_what_the_server_knows`

#### Scenario: an SBOM that came entirely through sluis passes

- GIVEN an SBOM whose one component was fetched through the gate
- WHEN `sluis sbom check` runs
- THEN it exits 0 with `1 components · 1 through sluis · ok`

**Tests:** `tests/integration/sbom.rs::an_sbom_that_came_entirely_through_sluis_passes`

#### Scenario: what cannot be reviewed says why

- GIVEN a JSON file that is not an SBOM, a missing file, and no subcommand
- WHEN `sluis sbom check` runs
- THEN each exits 2, and the first says `not an SBOM`

**Tests:** `tests/integration/sbom.rs::what_cant_be_reviewed_says_why`

#### Scenario: mTLS only, and no default server

- GIVEN no `--server`, and `--server http://127.0.0.1:7272` or an `http://` server elsewhere
- WHEN `sluis sbom check` runs
- THEN it exits 2, saying the server must be `https://`

**Tests:** `tests/integration/sbom.rs::it_wants_a_server_and_mtls`

#### Scenario: the review is a GET on the data plane, in batches

- GIVEN a gate, and a request with more package URLs than one request may carry, and an SBOM of 130 components
- WHEN the review is asked
- THEN the gate answers a GET with 200, refuses the oversize request with 400 and a POST not at all, the control plane has no route, and the client asks in batches

**Tests:** `tests/integration/sbom.rs::the_review_is_a_get_on_the_data_plane`, `tests/integration/sbom.rs::a_large_sbom_is_asked_in_batches`

#### Scenario: what fails and what warns

- GIVEN assessments for unknown, recalled, blocked, held and malware-now components, a non-malware advisory, unavailable advisory data and a package type sluis does not serve
- WHEN the findings are computed
- THEN unknown, recalled, blocked and malware fail, and held, the advisory (marked when new since the first fetch), unavailable data and the other package type only warn

**Tests:** `tests/unit/review.rs::what_fails_and_what_warns`, `tests/unit/review.rs::cyclonedx_components_are_read_nested_and_once`, `tests/unit/review.rs::spdx_packages_are_read_by_their_purl_references`

### Requirement 11: SBOM enrichment API and Dependency-Track feed [MAY]

The server MAY accept a whole SBOM and return it enriched with, per component, whether it came through sluis and with which facts, and MAY feed Dependency-Track with those enriched SBOMs, so that new advisories are correlated with deployed applications there. Neither is built: the client sends no SBOM, only a list of package URLs (Req 10), and nothing talks to Dependency-Track.

**Implementation:** (planned)
