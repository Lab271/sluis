---
domain: policy
version: 0.1.0
status: draft
date: 2026-11-29
---

# 004: Policy and baseline

The security baseline of the gate (layer 2, spec 002) is a pure function of a policy file, the facts about one version and the current time (ADR-0004). The policy file is `sluis-policy.toml`, kept in git and described for its users in `docs/policy.md`. The server reads it as written by humans (ADR-0012), re-reads it while running (ADR-0008) and refuses an edit that does not parse. `sluis audit` reads the same file (spec 003). This spec covers the file, the baseline rules and their verdicts, the rescan that recalls on new advisories, the kill switch, `sluis admin` and `sluis server check`. Storage and logs configured in `server.toml` are described in specs 005 (the commands that read them) and 006 (storage and logs), not here; `sluis admin` and `sluis server check` are specified here for what they do to the policy, and in spec 005 for their arguments and exit codes. Team rules on top of the baseline are not built (spec 001, Req 9). Each requirement links its code in `**Implementation:**` and each scenario its tests in `**Tests:**`; `(planned)` marks what is not built yet (ADR-0024, `make assurance`).

### Requirement 1: The policy file [MUST]

The policy SHALL be a file in a strict TOML subset (`key = value` lines, `[table]` and `[[table]]` sections, strings, whole numbers and `YYYY-MM-DD` dates). An unknown key, an unknown table or a value of the wrong kind or range SHALL be an error naming the 1-based line, so a typo never silently disables a rule. With no file the defaults SHALL apply: a 3-day delay, no exclusions, no allowlist, a typosquat distance of 1, sdists and `.pth` files allowed, and advisories that warn but never block, except that an OSV malware advisory (`MAL-`) always blocks. A policy file that does not parse SHALL stop the server from starting.

The top-level keys are `delay_days` (0 to 3650, default 3), `cve_threshold` (`low`, `medium`, `high` or `critical`, absent means no CVE blocks), `typosquat_distance` (0, 1 or 2, default 1), `sdists` and `pth_files` (`allow` or `refuse`) and `on_yanked` (`warn` or `fail`, read by the audit only) and `informational` (`warn` or `block`, default `warn`; there is no `hold`, since a notice never stops holding). The tables are `[security_fixes]`, `[[exclude]]`, `[[internal]]`, `[[allow_name]]`, `[[cut]]` and `[[allow_source]]` (read by the audit only). `registry` in a table is one of the registries sluis knows, which are `cargo`, `npm`, `pypi` and `go`.

**Implementation:** `crates/sluis-core/src/policy.rs::parse`, `crates/sluis-core/src/toml.rs::read`, `crates/sluis-core/src/policy/watch.rs::open`, `src/cli/layers.rs::policy_path`

#### Scenario: no file means the defaults

- GIVEN no policy file
- WHEN the server starts and a downstream requests an old version
- THEN the version is served, and `Policy::default()` is a 3-day delay with warn-only CVEs

**Tests:** `tests/unit/policy.rs::no_file_means_a_three_day_delay_and_warn_only_cves`, `tests/integration/baseline.rs::without_a_policy_file_nothing_old_is_refused`

#### Scenario: a typo is an error with its line

- GIVEN a policy with a misspelled key, a misspelled table, or a value that is not a number, a known severity or in range
- WHEN it is read
- THEN reading fails and names the line of the first problem

**Tests:** `tests/unit/policy.rs::unknown_keys_and_tables_are_errors_with_their_line`, `tests/unit/policy.rs::bad_values_are_errors`, `tests/unit/policy.rs::an_exclusion_needs_its_fields_and_a_valid_range`

#### Scenario: a policy that does not parse stops the server

- GIVEN a policy file with `delay_days = "soon"`
- WHEN `sluis server` starts with it
- THEN it exits with status 1 and names the file, the line and the key

**Tests:** `tests/integration/baseline.rs::a_policy_that_does_not_parse_stops_the_server`

#### Scenario: a hostile file is an error, not a panic

- GIVEN a policy file made of hostile input
- WHEN it is read
- THEN the result is an error, and the example policy of the repository still reads

**Tests:** `tests/unit/policy.rs::a_hostile_policy_is_an_error_not_a_panic`, `tests/unit/policy.rs::the_example_policy_parses`

### Requirement 2: The baseline is an ordered list of rules [MUST]

The gate SHALL judge every version with the same list of rules, in this order: internal namespace, exclusion, advisories, install code (build, then startup), typosquat and delay. The first rule that does not release the version decides. The verdict SHALL be one of Release; Hold (the version stays in quarantine and is released when the rule stops holding it, without an administrator); or Block (refused by policy, kept, never served, until the policy changes). Each verdict that is not Release SHALL carry a stable rule id (`dependency-confusion`, `excluded`, `malware`, `advisory`, `advisories`, `install-code`, `typosquat`, `delay`, `security-fix`) and a reason in words, which the refusal shows and the record keeps, prefixed `policy:`. The judgement SHALL be a pure function of the policy, the facts of the version and the time passed in. It SHALL be the same for every downstream.

The same judgement SHALL apply to an artifact about to be released and to every version listed in the metadata the gate serves. In metadata, the advisories that cannot be read count as not checked, and the typosquat and install-code rules are not applied: those are decided when the artifact is asked for.

The facts of a version also carry a licence and a yank note, and four fields no adapter fills yet and no rule reads: deprecation, publisher, provenance and dependencies. They are the input for rules that are planned (#204), not part of the judgement today.

**Implementation:** `crates/sluis-core/src/policy/baseline.rs::judge`, `crates/sluis-core/src/policy/baseline.rs::rulings`, `crates/sluis-core/src/gate.rs::judged`, `crates/sluis-core/src/gate.rs::refused_by_baseline`

#### Scenario: the first rule that decides wins

- GIVEN a version that is both excluded and younger than the delay
- WHEN it is judged
- THEN the verdict is Block with the rule `excluded`, and every rule's ruling can still be listed in order

**Tests:** `tests/unit/baseline.rs::an_exclusion_is_reported_before_the_delay`, `tests/unit/baseline.rs::judge_takes_the_first_rule_that_decides`, `tests/unit/baseline.rs::every_ruling_is_listed_in_rule_order`

#### Scenario: each rule has its kind of verdict

- GIVEN a version each rule applies to in turn
- WHEN it is judged
- THEN exclusion, malware, threshold advisories, dependency confusion and refused install code Block; unreadable advisories, a look-alike and the delay Hold; and only malware, advisory and exclusion blocks recall and only the delay has a known release instant

**Tests:** `tests/unit/baseline.rs::each_rule_rules_on_what_it_is_about_with_its_kind_of_hold`, `tests/unit/baseline.rs::malware_advisory_and_exclusion_recall_and_only_the_delay_is_timed`

#### Scenario: the verdict is the same for every client

- GIVEN two downstreams, and a version on the exclusion list
- WHEN both request it
- THEN both are refused with the reason, and the version is in neither one's metadata

**Tests:** `tests/unit/baseline.rs::the_same_version_gets_the_same_verdict_for_everyone`, `tests/integration/baseline.rs::baseline_for_everyone`, `tests/integration/baseline.rs::sluis_dev_enforces_the_baseline_too`

### Requirement 3: Metadata is built from what the baseline releases [MUST]

The gate SHALL remove every version the baseline does not release from the index file, packument or page it serves, and the ETag SHALL be computed over the bytes served, so it changes when the set changes. A metadata body that does not parse SHALL be refused, never passed on unfiltered. For PyPI the file URLs SHALL point back through sluis, and the page SHALL carry wheels only when the policy refuses sdists. Go has no filter here: the gate filters Go's `list` itself (ADR-0017).

**Implementation:** `crates/sluis-core/src/filter.rs::released`, `crates/sluis-core/src/filter.rs::served`, `crates/sluis-core/src/filter.rs::etag_for`, `crates/sluis-core/src/gate.rs::refused_by_baseline`

#### Scenario: held versions leave the metadata and the rest is untouched

- GIVEN a cargo index and an npm packument with one held version
- WHEN the gate builds what it serves
- THEN the held version is gone, the other lines are byte for byte as they were, and npm's `latest` moves to the previous release

**Tests:** `tests/unit/filter.rs::held_versions_leave_the_cargo_index_and_the_rest_is_byte_for_byte`, `tests/unit/filter.rs::a_held_version_leaves_the_packument_and_latest_moves_to_the_previous_release`, `tests/unit/filter.rs::a_tag_never_jumps_to_a_newer_line_than_it_was_on`

#### Scenario: metadata that does not parse is refused

- GIVEN an index file or packument that is not what the registry's format says
- WHEN the gate filters it
- THEN it fails and serves nothing, and the ETag follows what is served

**Tests:** `tests/unit/filter.rs::a_cargo_index_that_does_not_parse_is_refused_not_guessed`, `tests/unit/filter.rs::an_unparsable_packument_is_refused`, `tests/unit/filter.rs::the_etag_follows_what_is_served`

### Requirement 4: Delay and security fixes [MUST]

A version SHALL be held until it is `delay_days` old. The delay SHALL count from the publish time the registry gives, else from when the gate first saw the version, else from the current time, and the refusal SHALL say which and when the version is released. A delay of 0 holds nothing. With `[security_fixes]`, a version that an OSV advisory of the same package names exactly as its `fixed` version SHALL wait `delay_hours` (0 to 8760, default 24) instead, when the advisory is not withdrawn, is not malware and has a known severity at or above `min_severity` (default `high`). The wait SHALL never be longer than the delay. The record of a version released early SHALL say so and name the advisory. Only the delay is shortened: every other rule still applies.

**Implementation:** `crates/sluis-core/src/policy/baseline.rs::delay`, `crates/sluis-core/src/policy/baseline.rs::shortening_fix`, `crates/sluis-core/src/policy/baseline.rs::delay_until`, `crates/sluis-core/src/policy/baseline.rs::released_early`, `crates/sluis-core/src/policy.rs::parse`

#### Scenario: a young version is hidden until it is old enough

- GIVEN a delay of 3 days and a version published a day ago
- WHEN cargo and npm resolve, and a downstream asks for the version directly
- THEN the index and the packument omit it, the direct request is refused as quarantined with the instant it is released, and the older versions are served

**Tests:** `tests/integration/gates.rs::delay_hides_young_version`, `tests/unit/baseline.rs::a_version_younger_than_the_delay_is_held_until_it_is_old_enough`, `tests/unit/baseline.rs::the_delay_ends_exactly_at_publish_time_plus_the_delay`

#### Scenario: the delay counts from first seen without a publish time

- GIVEN a registry that gives no publish time for a version
- WHEN the gate sees it for the first time
- THEN the delay counts from that time

**Tests:** `tests/unit/baseline.rs::without_a_publish_time_the_delay_counts_from_first_seen`, `tests/integration/gates.rs::without_a_publish_time_the_delay_counts_from_first_seen`

#### Scenario: a held version is released once the delay no longer holds it

- GIVEN a version held by a 3-day delay
- WHEN the policy has a delay of 0
- THEN the next request serves it, and its record is released with no administrator involved

**Tests:** `tests/integration/gates.rs::a_held_version_is_released_once_the_delay_no_longer_holds_it`

#### Scenario: a fix waits hours, not days

- GIVEN `[security_fixes]` with `delay_hours = 1`, and a young version that fixes a high advisory
- WHEN it is listed and downloaded
- THEN it is held for its hour and then released with a note naming the advisory; a fix below `min_severity`, or a later version, waits the full delay

**Tests:** `tests/integration/gates.rs::a_security_fix_waits_hours_not_the_delay`, `tests/integration/gates.rs::a_security_fix_is_held_for_its_hours`, `tests/integration/gates.rs::a_fix_below_the_minimum_severity_waits_the_delay`, `tests/unit/baseline.rs::a_fix_waits_its_hours_then_is_released_with_a_note`, `tests/unit/baseline.rs::only_a_known_severity_at_or_above_the_minimum_shortens_the_delay`, `tests/unit/baseline.rs::it_never_lengthens_the_delay`, `tests/unit/baseline.rs::every_other_rule_still_applies_to_a_fix`, `tests/unit/policy.rs::security_fixes_is_one_table_with_checked_values`

### Requirement 5: Advisories [MUST]

The gate SHALL check every artifact against OSV advisories before releasing it. An advisory whose id starts with `MAL-` SHALL always block, whatever the policy says. Any other advisory SHALL block when its severity is at or above `cve_threshold`, and with no threshold it SHALL be recorded and not block. An advisory the data marks informational (`database_specific.informational` of `unmaintained` or `notice`) carries no severity by design and SHALL only be recorded, whatever the threshold, unless the policy says `informational = "block"`, when it SHALL block the version and fail the audit. `unsound` is a real soundness bug and, like an unknown kind, SHALL be judged like any other advisory; it has no setting of its own. The kind is carried the same way for every informational advisory (`database_specific.informational`) and is recorded whatever its value. `sluis audit --informational KIND|all` SHALL list only the informational advisories of the locked packages. The advisories found SHALL be written in the artifact's record, and the informational kind of each that has one SHALL be written beside it (a `sluis:informational` property on its vulnerability), so a notice reads differently from a CVE on the explain page and in `sluis audit` (`kind` in its JSON). When the advisory data cannot be read, the version SHALL be held, not released, and the refusal SHALL say why; when the data arrives, the next request releases it.

**Implementation:** `crates/sluis-core/src/policy/baseline.rs::advisories`, `crates/sluis-core/src/gate.rs::advisories_and_fixes_for`, `crates/sluis-core/src/gate.rs::judged`

#### Scenario: malware blocks and hides the version

- GIVEN an OSV malware advisory for a version
- WHEN a downstream asks for it
- THEN it is refused as blocked, the version is gone from the metadata, and its record is Blocked with the advisory id

**Tests:** `tests/integration/gates.rs::a_malware_advisory_blocks_and_hides_the_version`, `tests/unit/baseline.rs::a_malware_advisory_always_blocks`

#### Scenario: a CVE blocks at or above the threshold only

- GIVEN a high advisory and no `cve_threshold`
- WHEN the version is requested, and again with `cve_threshold = "critical"` and then `"high"`
- THEN it is served and the advisory recorded, and it is blocked only once the threshold is at or below the advisory's severity

**Tests:** `tests/integration/gates.rs::a_cve_is_recorded_and_blocks_only_above_the_threshold`, `tests/unit/baseline.rs::a_cve_blocks_at_or_above_the_threshold_only`

#### Scenario: no advisory data holds the version

- GIVEN a server with no advisory data
- WHEN a downstream asks for an artifact
- THEN it is held in quarantine with the reason, the metadata still lists the version, and it is released at the next request after the data arrives

**Tests:** `tests/integration/gates.rs::without_advisory_data_artifacts_are_held`, `tests/unit/baseline.rs::advisories_that_cannot_be_checked_hold_the_version`

### Requirement 6: Rescan and recall by policy [MUST]

After each refresh of the advisory data, and on `sluis server rescan`, the gate SHALL check the released artifacts again, for the packages whose advisories changed (every artifact for the command). It SHALL recall (state `recalled`, reason prefixed `policy:`) a released artifact that now gets a Block that recalls, which is a malware advisory or a CVE at or above the threshold. It SHALL release again a recall that carries that prefix when the advisory no longer applies, and SHALL never lift an administrator's recall. It SHALL skip quarantined and blocked artifacts, and when the advisory data cannot be read it SHALL change nothing and report the artifact as unchecked. Every artifact looked at gets its advisory list brought up to date.

**Implementation:** `crates/sluis-core/src/rescan.rs::run`, `src/cli/layers.rs::rescan`, `src/cli/layers.rs::spawn_osv_refresh`

#### Scenario: a new advisory recalls, and its withdrawal releases again

- GIVEN a released artifact that downstreams have cached
- WHEN a malware advisory for it appears and the rescan runs, and later the advisory is withdrawn and the rescan runs again
- THEN the artifact is recalled with the advisory in its reason, refused and gone from the metadata; then it is released again and served

**Tests:** `tests/integration/recall.rs::advisory_recalls_cached`

#### Scenario: an administrator's recall is not lifted

- GIVEN an artifact recalled by an administrator with a reason of their own
- WHEN a rescan runs
- THEN nothing changes and the reason is still the administrator's

**Tests:** `tests/integration/recall.rs::an_administrators_recall_is_not_lifted_by_a_rescan`

#### Scenario: no advisory data changes nothing

- GIVEN a released artifact and advisory data that is gone
- WHEN a rescan runs
- THEN the command exits 1, reports the artifact as unchecked and leaves it released

**Tests:** `tests/integration/recall.rs::a_rescan_without_advisory_data_changes_nothing_and_says_so`

#### Scenario: a rescan looks only at the packages it is given

- GIVEN released artifacts of two packages, and a rescan scoped to one
- WHEN it runs
- THEN only the artifacts of that package are looked at

**Tests:** `tests/unit/rescan.rs::a_rescan_looks_only_at_the_packages_it_is_given`

### Requirement 7: Look-alike names are held [MUST]

The gate SHALL compare a package's name with the 5000 most downloaded names of its registry and SHALL hold the version, not block it, when the name is within `typosquat_distance` edits of one (optimal string alignment: insert, delete, substitute or swap neighbours, on names with `_` and `.` taken as `-` and lower case) and the policy has no `[[allow_name]]` for it. The hold SHALL name the popular package and say how to allow the name. A popular name is never a look-alike of itself, and a name is left alone when it is shorter than 6 characters, when it differs from the popular name in digits only, or, for npm, when it is in the same scope. A distance of 0 turns the check off. The lists are built in for cargo, npm and PyPI, generated by `make popular-names` and reviewed in git; Go has none (ADR-0017).

**Implementation:** `crates/sluis-core/src/typosquat.rs::lookalike`, `crates/sluis-core/src/typosquat.rs::distance`, `crates/sluis-core/src/policy/baseline.rs::typosquat`, `crates/sluis-core/src/policy.rs::name_allowed`

#### Scenario: a look-alike is held until the policy allows it

- GIVEN a crate named one edit from a popular crate
- WHEN a downstream asks for it, and then an `[[allow_name]]` for it is added to the policy
- THEN the first request is refused as quarantined naming the popular crate, and the next is served

**Tests:** `tests/integration/gates.rs::a_lookalike_name_is_held_until_the_policy_allows_it`, `tests/unit/baseline.rs::a_lookalike_is_held_unless_the_policy_allows_it`

#### Scenario: known squats are found and honest names are left alone

- GIVEN the names `crossenv` and `rustdecimal`, popular names themselves, short names, digit families and names in one npm scope
- WHEN each is compared
- THEN the two squats are found at distance 1 and the others are never look-alikes

**Tests:** `tests/unit/typosquat.rs::known_squats_of_popular_names_are_lookalikes`, `tests/unit/typosquat.rs::a_popular_name_is_never_a_lookalike`, `tests/unit/typosquat.rs::short_names_digit_families_and_one_scope_are_left_alone`, `tests/unit/typosquat.rs::distance_counts_edits_and_neighbour_swaps`

### Requirement 8: Install-code rules for PyPI [SHOULD]

For PyPI, the gate SHALL look inside each artifact and note whether it builds from source on install (an sdist) and which top-level `.pth` files it carries, which run at every interpreter start. With `sdists = "refuse"` it SHALL block an sdist and serve the page with wheels only, so the installer picks a wheel. With `pth_files = "refuse"` it SHALL block a wheel that carries a `.pth` file. Either way the record names what runs. Both keys default to `allow`.

**Implementation:** `crates/sluis-core/src/policy/baseline.rs::install_build`, `crates/sluis-core/src/policy/baseline.rs::install_startup`, `crates/sluis-core/src/registry/pypi.rs::install_code`, `crates/sluis-core/src/registry/pypi.rs::wheels_only`, `crates/sluis-core/src/filter.rs::served`

#### Scenario: the policy refuses sdists and .pth files

- GIVEN `sdists = "refuse"` and `pth_files = "refuse"`
- WHEN a downstream asks for an sdist, a wheel with a `.pth` file, and the project page
- THEN the first two are blocked, and the page offers wheels only

**Tests:** `tests/integration/facts.rs::the_policy_refuses_pth_files_and_sdists_and_the_page_offers_wheels_only`, `tests/unit/baseline.rs::the_policy_can_refuse_sdists_and_pth_files`

### Requirement 9: Install-code rules for npm and cargo [MAY]

The gate MAY look inside npm packages for lifecycle scripts and inside crates for `build.rs`, and apply the same two rules. Today neither is read: the install code of an npm or cargo artifact is empty, and the rules never apply to them.

**Implementation:** (planned)

### Requirement 10: Internal namespaces and dependency confusion [MUST]

Each `[[internal]]` table SHALL bind a namespace (a cargo name prefix, an npm scope, a PyPI name prefix or a Go path prefix, written as its registry writes it) to an internal registry origin, `https://host[:port]` or `http://host[:port]` without a path, with an optional `jurisdiction`. A name in an internal namespace SHALL resolve only from that origin, never from the public registry, whether or not the internal one has the name or is up; a copy kept from before the namespace existed SHALL never stand in. Besides, the baseline SHALL block, as `dependency-confusion`, a version of such a name that arrived from any other origin. The audit reads the same table (spec 003).

**Implementation:** `crates/sluis-core/src/policy.rs::internal_for`, `crates/sluis-core/src/policy.rs::origin_key`, `crates/sluis-core/src/policy/baseline.rs::internal_namespace`, `crates/sluis-core/src/upstream.rs::internal_origin`

#### Scenario: a name from the wrong origin is blocked

- GIVEN the namespace `acme-` bound to an internal registry
- WHEN a version of `acme-tools` arrives from the public origin
- THEN the baseline blocks it as `dependency-confusion`, and two spellings of one origin compare equal

**Tests:** `tests/unit/baseline.rs::an_internal_name_from_the_public_registry_is_blocked`, `tests/unit/baseline.rs::origin_keys_compare_spellings_of_one_origin`, `tests/unit/baseline.rs::internal_namespaces_are_checked_when_the_policy_is_read`

#### Scenario: the public registry is never asked

- GIVEN a namespace whose internal registry lacks a name that the public registry has, and one whose internal registry is down after the name was kept from the public one
- WHEN a downstream resolves the name
- THEN the answer is "not found" or an error, the public registry gets no request, and the internal registry's "not found" is asked again each time

**Tests:** `tests/integration/internal_upstream.rs::dependency_confusion`, `tests/integration/internal_upstream.rs::a_copy_kept_from_the_public_registry_never_stands_in`, `tests/integration/internal_upstream.rs::internal_namespace_wins`

### Requirement 11: Kill switch [MUST]

Each `[[cut]]` table SHALL name exactly one of `registry`, `host` or `jurisdiction`, and a `reason`. A cut by registry SHALL stop that registry's public upstream only (its internal registries stay), a cut by host every origin on that host, and a cut by jurisdiction every origin there: the public crates.io and npm hosts are `"US"`, and an internal registry is where its `[[internal]]` says. While cut, layer 1 SHALL fetch nothing new from the origin, what the mirror kept SHALL keep resolving, and everything else SHALL be refused with a body naming the cut and its reason.

**Implementation:** `crates/sluis-core/src/policy.rs::cut_for`, `crates/sluis-core/src/policy.rs::public_jurisdiction`, `crates/sluis-core/src/upstream.rs::cut_off`

#### Scenario: a cut names one thing and a reason

- GIVEN `[[cut]]` tables that name none, two things, or no reason
- WHEN the policy is read
- THEN each is an error, and valid cuts by registry, host and jurisdiction (matched case-insensitively) apply to the origins they name and to no others

**Tests:** `tests/unit/policy.rs::a_cut_names_exactly_one_thing_and_why`, `tests/unit/policy.rs::the_kill_switch_cuts_by_registry_host_or_jurisdiction`

#### Scenario: builds survive a cut upstream

- GIVEN a server that has kept what a build uses and a cut of both public registries
- WHEN a fresh downstream resolves what was kept and something that was not
- THEN the kept versions resolve, the other is refused naming the cut, and upstream gets no request

**Tests:** `tests/integration/killswitch.rs::all_upstreams_cut`

#### Scenario: one host is cut and the others stay

- GIVEN a cut of one host that serves cargo, while npm is served from another host name of the same test server
- WHEN a downstream asks for both
- THEN cargo is refused with the reason and npm is served

**Tests:** `tests/integration/killswitch.rs::cutting_one_host_leaves_the_others`

### Requirement 12: The policy is read again while the server runs [MUST]

The running server SHALL read the policy file again when its modification time or size changes, noticed at the next request, and at once on `sluis server reload`, which prints the lines that changed (`-` before, `+` after). The change SHALL be logged in the `decisions` log with the same diff. A file that does not parse, or cannot be read, SHALL be refused with its file and line, and the policy in force SHALL stay: a typo never opens the gate, nor closes it. A change that takes comes with a new signed snapshot. A version that a policy block or hold stopped SHALL be judged again when the policy changes and released when no rule holds it. A block or recall an administrator made SHALL stay until an administrator lifts it. With no running server, `sluis server reload` SHALL say so and fail.

**Implementation:** `crates/sluis-core/src/policy/watch.rs::current`, `crates/sluis-core/src/policy/watch.rs::reload`, `crates/sluis-core/src/policy/watch.rs::line_diff`, `crates/sluis-core/src/gate.rs::policy`, `crates/sluis-core/src/gate.rs::withheld`, `crates/sluis-core/src/control.rs::reload`, `src/cli/server.rs::reload`

#### Scenario: an emergency cut by file is applied and shown as a diff

- GIVEN a running server and a policy file without cuts
- WHEN an operator adds a cut of npm and runs `sluis server reload`
- THEN the diff is printed and logged, the upstream is cut, the next snapshot carries the change, and a second reload says the file is unchanged

**Tests:** `tests/integration/config_reload.rs::kill_switch_by_file`, `tests/unit/policy.rs::line_diff_shows_only_what_changed`

#### Scenario: a broken edit is refused and the policy in force stays

- GIVEN a server enforcing a policy from its file
- WHEN the file is saved with a typo
- THEN the reload is refused naming the file and line, the refusal is logged, and what was in force still applies

**Tests:** `tests/integration/config_reload.rs::a_broken_file_is_refused_with_its_line`, `tests/integration/admin.rs::a_broken_edit_leaves_the_policy_in_force`, `tests/unit/policy.rs::reload_reads_an_edit_the_stamp_missed`

#### Scenario: an administrator's block outlives the policy

- GIVEN a released artifact that an administrator blocks, and a policy that blocks nothing
- WHEN the artifact is requested
- THEN it is still refused with the administrator's reason

**Tests:** `tests/integration/admin.rs::an_administrators_block_is_not_lifted_by_the_policy`

#### Scenario: there is nothing to reload without a server or a file

- GIVEN no running server, or a policy no file backs
- WHEN a reload is asked for
- THEN the command fails saying so, or reports there is nothing to reload

**Tests:** `tests/integration/config_reload.rs::reload_without_a_server_says_so`, `tests/unit/policy.rs::a_fixed_policy_has_nothing_to_reload`

### Requirement 13: The exclusion list through sluis admin [MUST]

`sluis admin exclude REGISTRY NAME [--versions RANGE] --reason TEXT`, `unexclude` and `exclusions` SHALL edit and list the `[[exclude]]` tables of the policy file on the server's machine (`--policy FILE`, else the default place). The edit SHALL be made as text: comments, order and other tables stay as they were, an `[[exclude]]` is added at the end or removed with its own lines only, and the result is read again before it is written, so an edit never produces a file the server refuses. `--reason` is required, the date is today's, a range the registry cannot read is refused, excluding twice is refused, and `unexclude` takes the range exactly as it was excluded. There is no admin API call for this: the running server follows the file (Req 12).

**Implementation:** `src/cli/admin.rs::command`, `crates/sluis-core/src/policy/edit.rs::add_exclusion`, `crates/sluis-core/src/policy/edit.rs::remove_exclusion`, `crates/sluis-core/src/policy.rs::covers`

#### Scenario: exclude and unexclude on a running server

- GIVEN a running server with a policy file that has a comment and `delay_days = 3`
- WHEN `sluis admin exclude` adds a version of a package, and later `unexclude` takes it off
- THEN the version is refused with the reason and left out of the metadata, the file keeps its comment and key, `exclusions` lists it, and after `unexclude` the version is released again, with two policy reloads logged

**Tests:** `tests/integration/admin.rs::exclude_and_unexclude_on_a_running_server`

#### Scenario: the edit is surgical and checked

- GIVEN a policy file with other tables and comments
- WHEN an exclusion is added or removed, repeated, or given a range the registry cannot read
- THEN only the exclusion's own lines change, a repeat or a bad range is refused, and a range must match as it was written

**Tests:** `tests/unit/policy_edit.rs::adding_keeps_the_rest_of_the_file_as_it_was`, `tests/unit/policy_edit.rs::removing_takes_only_that_table`, `tests/unit/policy_edit.rs::the_same_exclusion_twice_is_refused`, `tests/unit/policy_edit.rs::a_range_the_registry_cannot_read_is_refused`, `tests/unit/policy_edit.rs::removing_needs_the_range_exactly_as_excluded`

#### Scenario: an exclusion needs a reason

- GIVEN `sluis admin exclude` with no `--reason`
- WHEN it runs
- THEN it exits 2 saying the reason is required, and writes no file

**Tests:** `tests/integration/admin.rs::exclude_needs_a_reason`

### Requirement 14: Check the files before they are used [MUST]

`sluis server check [--policy FILE] [--config FILE]` SHALL read the policy and `server.toml` as the server would, without starting anything, and print for each the file and either `ok` or `FILE:LINE: what` for the first problem. It SHALL exit 0 when both are valid, 1 when one is not, and 2 for bad arguments. A file in the default place that is absent is valid (the defaults apply); a file named on the command line SHALL exist. When `server.toml` configures TLS it SHALL load the certificate, key, client CA and CRL, and when it names a blob store it SHALL reach the bucket, and report each. `server.toml` SHALL be TOML with every key optional and a missing file meaning the defaults; an unknown key or section, a value of the wrong kind, a negative number or an incomplete set of the four TLS keys (`tls-cert`, `tls-key`, `client-ca`, `client-crl`, all or none) SHALL be an error with its line. Relative paths in it are taken from its directory. The keys are `verify-interval-secs`, `verify-rate-bytes-per-sec`, `log-retention-days`, `log-store`, `blob-store`, `released-blob-store`, `metadata-ttl-secs`, `osv-refresh-secs`, `clamd` (a `host:port`, the malware scan of ADR-0030) and the four TLS keys; what the storage and log keys do is in the spec of storage and operations.

**Implementation:** `src/cli/server.rs::check`, `src/cli/server.rs::check_file`, `src/cli/server.rs::check_tls`, `src/cli/server.rs::check_storage`, `crates/sluis-core/src/serverconfig.rs::parse`, `crates/sluis-core/src/serverconfig.rs::load`

#### Scenario: valid files and absent defaults pass

- GIVEN no files in the default places, then a valid policy and a valid `server.toml`
- WHEN `sluis server check` runs
- THEN it exits 0, says the defaults apply for the absent files, and summarises the policy

**Tests:** `tests/integration/config_reload.rs::check_passes_valid_files_and_absent_defaults`

#### Scenario: a problem names its file and line

- GIVEN a policy missing a required key, a `server.toml` with an unknown key, a named file that does not exist, and an unknown flag
- WHEN `sluis server check` runs
- THEN the first two are reported as `FILE:LINE: what` with exit 1, the missing file is an error with exit 1, and the flag is exit 2

**Tests:** `tests/integration/config_reload.rs::check_names_the_file_and_line_of_what_is_wrong`, `tests/unit/serverconfig.rs::a_bad_file_is_an_error_naming_the_line`

#### Scenario: no file means the defaults, and TLS comes in fours

- GIVEN no `server.toml`, then one with keys, then one with only some of the TLS keys
- WHEN it is read
- THEN the first gives the defaults, the second overrides them with relative paths taken from its directory, and the third is an error naming the missing keys

**Tests:** `tests/unit/serverconfig.rs::no_file_means_the_defaults_and_keys_override_them`, `tests/unit/serverconfig.rs::tls_takes_four_paths_together_relative_to_the_file`

#### Scenario: the blob store is reached

- GIVEN a `server.toml` with a blob store the check can and cannot reach
- WHEN `sluis server check` runs
- THEN it lists, writes and deletes a marker in the bucket it reaches and names the one it cannot, with exit 1

**Tests:** `tests/integration/config_reload.rs::check_reaches_the_blob_store_and_names_the_one_it_cannot`

### Requirement 15: The allowances through sluis admin [MUST]

`sluis admin allow-name REGISTRY NAME --reason TEXT`, `unallow-name` and `allowed-names` SHALL edit and list the `[[allow_name]]` tables; `allow-source NAME SOURCE --reason TEXT`, `unallow-source` and `allowed-sources` SHALL edit and list the `[[allow_source]]` tables. They follow Req 13: the edit is made as text, the result is read again before it is written, `--reason` is required, adding the same entry twice is refused, and removing takes the entry exactly as it was added (a name matches as its registry matches names). The vetting checks and which of them an administrator can change are listed in ADR-0026.

**Implementation:** `src/cli/admin.rs::allow_name`, `src/cli/admin.rs::unallow_name`, `src/cli/admin.rs::allow_source`, `src/cli/admin.rs::unallow_source`, `crates/sluis-core/src/policy/edit.rs::add_allowed_name`, `crates/sluis-core/src/policy/edit.rs::remove_allowed_name`, `crates/sluis-core/src/policy/edit.rs::add_allowed_source`, `crates/sluis-core/src/policy/edit.rs::remove_allowed_source`

#### Scenario: an allowance is added, listed and removed

- GIVEN a policy file with a comment and `delay_days = 3`
- WHEN `allow-name` and `allow-source` add an entry each, and `unallow-name` and `unallow-source` remove them
- THEN both are listed after adding, a repeat is refused (exit 1), a missing `--reason` exits 2, and after removal the file is as it began

**Tests:** `tests/integration/admin.rs::allowances_are_added_listed_and_removed`, `tests/unit/policy_edit.rs::an_allowed_name_is_added_and_removed_keeping_the_rest`, `tests/unit/policy_edit.rs::an_allowed_name_twice_or_unknown_is_refused`, `tests/unit/policy_edit.rs::removing_one_allowed_name_leaves_the_others`, `tests/unit/policy_edit.rs::an_allowed_source_is_added_and_removed_keeping_the_rest`

