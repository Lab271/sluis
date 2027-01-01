# Changelog

All notable changes to sluis are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.76.0] - 2027-01-01

### Changed

- `sluis audit` and `sluis explain` with no `--server` ask the server this machine is enrolled with, the one `sluis proxy` starts against: no address or policy has to be kept locally. An audit against a server applies the server's policy to its local checks (the gate serves it at `/-/sluis/policy`), so the list on the server is the only list; `--policy` still names a file, and `--standalone` stays local (#500).

- The upgrade note in the README and onboarding says how to clear cargo's cached registry index after upgrading (a cached `config.json` with `auth-required` makes cargo demand credentials), and points to #500 for settings whose undo log is lost.

## [0.75.1] - 2027-01-01

### Changed

- The log store's engine (db-core) is updated to 0.252.0 (#499).

## [0.75.0] - 2027-01-01

### Changed

- The proxy asks no program on the machine for a token: it answers any local process, on loopback only, and still refuses (421) a request whose `Host` is not `127.0.0.1` or `localhost`. `sluis setup` writes settings that hold no token, and no longer writes them user-only: cargo's `config.toml` gets `[source.crates-io]` and `[source.sluis]` only, with nothing in `credentials.toml`; npm's `.npmrc` gets `registry=http://127.0.0.1:7271/npm/` and no `_authToken` line; uv's `uv.toml` and pip's `pip.conf` get `index-url = "http://127.0.0.1:7271/pypi/simple"`; go's env file gets `GOPROXY=http://127.0.0.1:7271/go`; a git source is `http://127.0.0.1:7271/git/HOST/OWNER/REPO`. The token stays as the credential toward the server (ADR-0007): `sluis proxy`, `sluis dev` or `sluis server` makes it, no longer `sluis setup`; the proxy presents it to a server over plain HTTP on the same machine; a server's listener on loopback still answers 401 to a request without it; over mTLS the client certificate is the credential and no token is sent. `sluis audit` and `sluis explain` without `--server`, `sluis mcp` and `sluis prefetch` no longer read or send a token to the local proxy; with `--server http://HOST:PORT` `sluis audit` and `sluis explain` still present one, because that is a server over plain HTTP. Run `sluis setup` again after upgrading (with the same `--lockfile` arguments, if you used them, so cargo's git sources are rewritten too): it rewrites the settings that held the token and removes the token an earlier setup wrote to `~/.cargo/credentials.toml` (while its undo log under `$XDG_STATE_HOME/sluis/setup` is still there). Until then, a token an earlier setup left in a Go or git path is kept out of the proxy's log: the request is answered 404 with the path redacted. Until then, go and cargo's git sources, whose address still has the token in it, get a 404 from the proxy; pip, uv, npm and cargo keep working. The reason: `cargo audit` (RustSec) failed through sluis, because its check for yanked packages reads the crate index with its own client, which cannot send a token; and the token protected nothing where packages are public and any program under the user's account could read it. Residual risk: any local process can now use the proxy; a machine shared by several people is not a case sluis designs for (#496).

## [0.74.0] - 2027-01-01

### Added

- `sluis explain PACKAGE`: what the server knows of one package, with each version's state and the reason it is or isn't served, as a table. Runs of versions withheld for the same reason share a row, and `--full` lists every version (#479, #481, #482, #483).
- The statistics page and `stats.json` count the artifacts the policy withholds, by rule (`withheld_by_rule`) (#484).
- `sluis audit` ends with a "newer versions" section: the newest version the registry lists above each locked one. It never fails the audit, and `-q` leaves it out. The JSON report has it in `newer` (#486).

### Changed

- Thirteen dependencies that fit the project's requirements are updated, among them `cc` 1.16.0, `libc` 0.2.192, `proc-macro2` 1.0.113, `serde_json` 1.0.158, `syn` 3.0.14 and `rustls-pki-types` 1.16.0. rustls stays on 0.23.46: from 0.23.48 it deprecates the ring provider sluis uses (ADR-0001).
- mvl is pinned to 0.15.0 (it was 0.11.1). With it come annotate-snippets 0.12.18, schemars 1.2.3, schemars_derive 1.2.3 and serde_derive_internals 0.30.0 (#488).
- In the coloured audit report, the rule and detail lines of a failing finding are dimmed, as the warnings already were (#481).

## [0.73.1] - 2026-12-17

### Fixed
- Enrollment redemption and `tls-refused` reports are limited per invitation and per refusal, not per peer address, so clients behind the edge NLB no longer throttle one another. A global ceiling on failed redemptions still holds (#476).

## [0.73.0] - 2026-12-17

### Changed
- Log rows name their caller by identity, never by address: `identity-kind` (`machine`, `human`, `local`, `anonymous`), with the certificate fingerprint, issuer fingerprint and enrolment ID for a machine, and the Okta `sub` and session ID for a signed-in admin. `who` and `peer` are no longer written to any table; old rows are kept and marked on the served screen (#472, ADR-0036).

## [0.72.0] - 2026-12-16

### Added
- `sluis server --web-trusted-proxy CIDR` (repeatable): `X-Forwarded-For` from these balancers gives the client's address, which is written as `ip` to the `sso-refused` and `admin-write` security events and never to the app log (#451).

### Changed
- `sluis server --web` accepts a private IPv4 address (10/8, 172.16/12, 192.168/16) as well as loopback; public and unspecified addresses are still refused, and `sluis dev --web` stays loopback only (#451, ADR-0022).

## [0.71.0] - 2026-12-14

### Added
- The artifacts list filters by state, with released as the default; ecosystem counts on the dashboard match their lists.

## [0.70.3] - 2026-12-14

### Changed
- Artifact pages list the five newest versions of a package, ordered by release date.

## [0.70.2] - 2026-12-13

### Changed
- The statistics page and `/stats.json` count packages, not artifacts, and add `packages_by_state` and `packages_by_ecosystem`; the `artifacts_by_*` keys remain for one release.

## [0.70.1] - 2026-12-13

### Fixed
- An exclusion added after release recalls the release, like an advisory or malware (#280).
- A release with no kept sha256 is reported as unchecked, with the reason, instead of being skipped silently (#280).
- `EXCEPTION` re-checks integrity, advisories and policy exclusions before it lifts a block, in the web admin and the CLI. A refused exception says why (#280).

## [0.70.0] - 2026-12-12

### Added
- Unknown git repositories are quarantined per repository: the attempt is recorded as pending, answered `403` with how to release it, and never cloned. `sluis admin allow-git OWNER --repo NAME` (or the admin page) releases one repository; `unallow-git` revokes it; `pending-git` lists what waits; a deny still wins (#456).
- Mirrored git trees are scanned by `clamd` when a sync moves the head commit. A detection blocks the repository for good, no answer holds the fetch back, and an unchanged head is not scanned again (#457).

## [0.69.1] - 2026-12-12

### Changed
- The delay is the primary quarantine (ADR-0003 amended). Spec 002 Req 9 is now the secondary exception path (early release, breaking class). The README and vision lead with the five core features.
- Log classes: `app` goes to Grafana, `security` to MDR; the db-core tables stay the record and are not shipped (ADR-0035, `docs/logging.md`).

## [0.69.0] - 2026-12-12

### Added
- Git fetches are recorded: every git request in `decisions`, and each commit a served fetch hands out in `downloads`, so `sluis sbom check` counts their users.

## [0.68.5] - 2026-12-12

### Fixed
- `sluis mcp` asks the server through the local proxy for each package's state and advisories, and reports unknown facts as unknown, never as risk 0 (#423).

## [0.68.4] - 2026-12-11

### Fixed
- Policy edits in the web admin show read-only, not a 500, when the policy directory is read-only; a refused admin write logs why.

## [0.68.3] - 2026-12-11

### Changed
- `sluis audit` shows the advice for warnings, names the lockfiles each finding comes from (a new `lockfiles` field in `--format json`, schema unchanged), and counts warnings in the summary.

## [0.68.2] - 2026-12-11

### Fixed
- Failed advisory refreshes are retried after 10 minutes, with backoff up to the refresh interval, instead of waiting a full interval.

### Added
- New `sluis_advisory_update_failures_total{registry}` metric, and example Prometheus alert rules for stale or failing advisory data in `docs/web.md`.

## [0.68.1] - 2026-12-11

### Fixed

- `sluis audit`: `[[audit_skip]]` leaves directories such as test fixtures out of the audit.
- `sluis audit` on a terminal groups findings by package, failures first, in colour (`NO_COLOR` and pipes keep the plain form).
- Bump `serde` family to 1.0.230 (1.0.229 was yanked).

## [0.68.0] - 2026-12-10

### Added

- Artifacts list: one row per package with version count, worst state and last change; the dashboard counts packages under their worst state.
- Artifacts list: paging, sorting and package-name search, with the quarantined view keeping its Release forms.

## [0.67.0] - 2026-12-10

### Added

- Records keep the informational kind of an advisory (unmaintained, notice, unsound); the explain page, `sluis audit` (text and JSON `kind`) and `sluis sbom check` show it.
- New policy key `informational = "warn"|"block"` (default `warn`) to refuse unmaintained crates; `sluis audit --informational KIND|all` lists informational advisories.

## [0.66.2] - 2026-12-10

### Fixed

- An informational advisory (RustSec `unmaintained` or `notice`) no longer blocks every version of a crate under `cve_threshold`: it is reported as a warning (#409). `unsound` and unknown kinds still fail.

## [0.66.1] - 2026-12-09

### Fixed

- Releasing a version the baseline hid from the index (#426, no bytes yet) now works from the quarantine list and the artifact page; it was refused with "no bytes were kept".

## [0.66.0] - 2026-12-09

### Added

- Administrators can release a quarantined version from the quarantine list and from its artifact page, with a reason.

## [0.65.2] - 2026-12-09

### Fixed

- Versions hidden from the index by the security baseline are recorded, so the dashboard shows them as quarantined or blocked with their reason.
- The Go "no latest" refusal names the newest held version and why.

## [0.65.1] - 2026-12-09

### Fixed

- The admin-actions guide gives the full `/sluis server release|recall|block` path for `podman exec`, since the image has no `PATH`.

## [0.65.0] - 2026-12-09

### Added

- The artifact page can check the source registry's version list on demand: it shows each version the registry lists, marks those sluis has fetched, and flags yanked (cargo, PyPI) and deprecated (npm) versions.

## [0.64.2] - 2026-12-09

### Fixed

- An administrator's release of a version held only by the delay is now served, and no longer overwritten by the next download. Releases made before this version have no marker and need releasing again.

## [0.64.1] - 2026-12-08

### Changed

- CI: the self-audit jobs (`audit`, `audit-server`) are removed; the supply-chain job gates pull requests.

## [0.64.0] - 2026-12-08

### Added

- The artifact page lists the package's other versions in sluis, and `/artifacts` can be filtered by package.

## [0.63.1] - 2026-12-08

### Fixed

- Updated `serde_json` to 1.0.157 to clear two RustSec advisories.

## [0.63.0] - 2026-12-06

### Added
- The artifact page links advisories to OSV, shows the registry page, an all-versions page, OSV's list for the package and deps.dev, and links the upstream URL.

## [0.62.3] - 2026-12-06

### Fixed

- `sluis sbom check` prints allowed components (policy-allowed git owners and `[[allow_source]]` packages) as `info`: not a warning, hidden by `-q`, with a `level` in the JSON
- `sluis sbom check` without `--lockfile` uses `./Cargo.lock` and `./package-lock.json`, so workspace crates are no longer reported as never through sluis

## [0.62.2] - 2026-12-06

### Fixed
- The local podman stack no longer crash-loops sluis: a `net` holder container owns the shared network namespace, so sluis restarting until Garage answers does not strand Garage and Caddy; `deploy/garage/init.sh` replaces a stale `sluis-key` whose id differs from `state/s3.env` (#415).

## [0.62.1] - 2026-12-06

### Fixed
- An administrator's release of a version the baseline blocked is now listed in the served index, as the download already was (#408). The web release takes the exception path only for a permanent block, as `sluis server release` does.

## [0.62.0] - 2026-12-06

### Changed
- `sluis sbom check --server` judges git owners and allowed sources by the server's policy, not a local file; `--policy FILE` is now an offline override. Needs a server with this change.

## [0.61.0] - 2026-12-05

### Added
- `GET /ready` on the web listener (#358): `200` when the server can do its job, `503` naming each failing check (`advisories`, `snapshot`, `store`, `go_index`). Public like `/health`, answered before sign-in, coarse names only.

## [0.60.0] - 2026-12-05

### Added
- Cargo git dependencies are fetched through sluis from a mirror, pinned by commit; `sluis setup` points cargo at it.
- Git sources are governed by owner (`[[allow_git]]`, `[[deny_git]]`), managed with `sluis admin` and the web admin page.
- `sluis audit` and `sluis sbom check` judge git packages by repository and commit and flag unpinned or unlisted sources.

## [0.59.1] - 2026-12-05

### Fixed
- `sluis sbom check` takes `--lockfile` to leave out the repository's own packages, and `--policy` to honour `[[allow_source]]` (reported as allowed by policy).

## [0.59.0] - 2026-12-05

### Added
- `sluis preflight` lists what the server withholds from a project's lockfiles or named packages, in one read-only run; exits 1 when something is withheld.
- The admin web can fetch and vet a cargo or npm version the server has no record of, with a reason; a recorded fetch goes through the normal checks.

## [0.58.3] - 2026-12-05

### Changed
- CI cancels a PR's superseded runs when a newer push arrives
- The image build runs on a PR only when the Containerfile, build script, `Cargo.lock` or toolchain change; `main` still builds on every Rust change

## [0.58.2] - 2026-12-05

### Added
- `make sbom-source` writes a CycloneDX SBOM of the Cargo workspace to `target/sbom/`

## [0.58.1] - 2026-12-05

### Fixed

- `sluis server release|recall|block` names the book it acts on and refuses on a client machine, where it would act on an empty local book (#386).

## [0.58.0] - 2026-12-05

### Added

- `sluis mcp`: a local, read-only MCP server over stdio that lets a coding agent name the dependencies worth replacing with generated code. Its tools are `dependency_graph` (each locked component with its transitive weight, dependents, advisory history and risk score), `regeneration_candidates` (direct dependencies ranked by risk and the tree they pull in, with reasons) and `regeneration_ticket` (a ticket with an evidence requirement, for the agent to create). It listens on no port, makes no network call and writes nothing; upstream free text is dropped. A project sets how much it shows in `sluis-mcp.toml` (`classification`, `internal` by default). Dependency edges come from `Cargo.lock` and `package-lock.json`; Scorecard, install-time code, size, release frequency and usage count wait for the E10 facts (ADR-0030, #384).

## [0.57.0] - 2026-12-05

### Added

- `clamd = "host:port"` in `server.toml` scans every artifact the gate fetches with ClamAV's `clamd`, after the hash check and before the delay rule counts. A detection blocks the artifact for good (`malware: ClamAV found <signature>`); a scan that gets no answer fails closed and is recorded as an incident. Without the key nothing is scanned. The admin rules page shows `av scanning` as yes or no (ADR-0031).
- The release workflow scans the release tarballs with ClamAV before attaching them.

## [0.56.0] - 2026-12-04

### Added

- `sluis-bar version` (also `--version`, `-V`) prints the version, and the menu bar menu shows it above Quit.

## [0.55.0] - 2026-12-04

### Added

- `sluis-bar`, a macOS menu bar app and service installer written in Swift. `sluis-bar install` runs the proxy as a launchd agent at login with the sluis favicon in the menu bar (in colour while the proxy runs, greyed out when it does not; the menu shows running in green and not running in red), and runs `sluis setup`; `uninstall`, `start`, `stop`, `restart` and `status` do what they say. The icon's Log in… dialog enrolls with an invitation and derives the server from its control URL (port 7273 becomes the gate port 7272), which you can change. Release tarballs and both formulas ship it on macOS.
- `sluis renew` renews this machine's certificate on demand, and a Renew certificate item in the `sluis-bar` menu (`sluis-bar renew`) does the same and restarts the proxy so it uses the new certificate.
- The tap's README is now `packaging/homebrew/README.md` and is pushed to `lab271/homebrew-sluis` by the release workflow.

### Changed

- On macOS the proxy runs as `sluis-bar`'s own launchd agent (`io.lab271.sluis`) and logs to `~/Library/Logs/sluis/proxy.log`; `sluis-bar install` stops the `brew services` agent.

### Removed

- `sluis-menubar` and the SwiftBar plugin.

## [0.54.1] - 2026-12-03

### Added

- Every `200` and `304` carries `X-Cache: HIT | MISS | REVALIDATED | STALE | OFFLINE`, for artifacts and metadata, and the request log line has the same value as `cache=` (`none` for a refusal). `Sluis-Cache` stays on artifacts as before (#368).
- The server and `sluis-build` images carry `org.opencontainers.image.description`, which ghcr.io shows on the package page.

## [0.54.0] - 2026-12-03

### Added

- `sluis-menubar install` sets up SwiftBar, a menu bar plugin and the `brew services` agent on macOS (#364).

### Changed

- `sluis proxy` with no `--server` on an enrolled machine uses the enrolled server's host on gate port 7272, so `brew services start sluis` runs without arguments (#364).

## [0.53.3] - 2026-12-03

### Added
- The web listener (`sluis server --web`, `sluis dev --web`) has its own limits (`Limits::web()`): a 64 KiB body, 5 s per read, 10 s for a whole request, 32 connections (#316)

### Fixed
- `sluis server verify` and `sluis server rescan` take `--config`; the `sluis dev` banner prints the address that works, not `/<token>/` (#279)
- Stale `--help` text, README and comments corrected (#279)
- Over https the sign-in cookies are `__Host-sluis_session` and `__Host-sluis_sso_state`, with `Secure`; the callback compares the state in constant time and a refused callback clears the state cookie. Everyone is signed in again once after upgrading (#300)
- A request head line is read no further than the head limit, so one endless line is refused with `431` instead of being buffered; a peer sending a byte at a time no longer holds a web connection open (#316)

## [0.53.2] - 2026-12-03

### Added
- `--metrics ADDR` on `sluis server` and `sluis proxy` serves Prometheus-text `/metrics` on a loopback port of its own: request, cache, mirror and upstream counters, an upstream latency histogram, and data-age, snapshot and store-size gauges (#203)

## [0.53.1] - 2026-12-03

### Fixed
- Regenerated the MC/DC obligations snapshot after `sluis status` (no user-visible change)

## [0.53.0] - 2026-12-03

### Added
- `sluis status` shows certificate expiry and the last renewal result, and warns when under 25% of the certificate's life remains

## [0.52.1] - 2026-12-03

### Fixed

- `sluis proxy --no-cache` pins the server key that enrollment pinned and refuses a different server.
- A `--no-cache` proxy that enrolls with `--enroll-token` keeps its certificate, key, CA and snapshot key in memory, renews them there, and writes none of them to disk.

## [0.52.0] - 2026-12-03

### Added

- The admin page has a help page (`/admin/help`) with full explanations, how to provision each setting and how to roll back; each (i) panel links to its section.

## [0.51.0] - 2026-12-03

### Added

- The kill switch can be activated and lifted from the admin page, with a reason and a confirmation, and is recorded in the audit log.

## [0.50.0] - 2026-12-03

### Added

- Release binaries for macOS (arm64, x86_64) and Linux (x86_64), built from a `v*` tag and attached to the GitHub release.
- Homebrew tap: `brew tap lab271/sluis && brew install sluis`, with a `brew services` definition for `sluis proxy` (#335).

## [0.49.0] - 2026-12-03

### Added

- Security events (sign-in, sign-out, refused sign-in, admin changes, enrollment) are logged with `class=security`, with no query, code, cookie or form body (#324).
- `docs/logging.md` describes the log streams (#325).

## [0.48.0] - 2026-12-03

### Added

- Admin rules page: each section has a one-line hint and an (i) panel explaining it, including how to activate the kill switch (#329).

## [0.47.3] - 2026-12-03

### Fixed

- The web screens are wider (1024px), so the served report no longer wraps (#336).

## [0.47.2] - 2026-12-03

### Fixed

- The Mint form's control URL starts as the sign-in host on the control port instead of empty (#332).

## [0.47.1] - 2026-12-02

### Fixed

- Clients screen layout: a laid-out mint form and two tables (invited, enrolled) with short dates, no more words broken mid-word.
- The "enrollment is off" page answers 200 instead of 404 and lists the steps to turn enrollment on.

## [0.47.0] - 2026-12-02

### Changed

- Clients screen runs enrollment: the mint form, a row per unused token with its expiry and an Expire button, and the enrolled clients. Clients sits after Served in the menu, Invitations is no longer a menu item (its history is linked from Clients), and Admin is last (ADR-0029).
- `make up` turns enrollment on in the local stack (`init-enroll` once; `server.toml` names the CA).

## [0.46.0] - 2026-12-02

### Added

- The served screen shows who asked (the certificate name, or the local user) and the peer address, and has a header row.

### Changed

- The served screen leaves out a column no row fills, so the server no longer shows empty `cache` and `state` columns.

## [0.45.1] - 2026-12-02

### Fixed

- The query screen offers every log table of its mode: `upstream` is queryable, each table shows its columns and usual `fields`, and the examples run on a server (`downloads`) as well as in `sluis dev` (`served`) (#323).

## [0.45.0] - 2026-12-02

### Added

- Invitations and Clients in the admin menu; a minted invitation can be downloaded as a `.invite` file.

### Changed

- The enrollment screens explain how to turn enrollment on when it is off, instead of answering "not found".

## [0.44.0] - 2026-12-01

### Added

- `sluis proxy --enroll-token VALUE|-|env` enrolls with an invitation, then serves. A restart with the same token skips enrolling because the credentials already exist (#310).
- `sluis admin enroll --list` and `--withdraw ID`: list invitations without their secrets, and withdraw an unused one (#305).
- `sluis admin clients`: the enrolled clients, with when each last renewed its certificate and when it expires. Revoke works from the CLI and from the web (#304).
- Admin web screens `/admin/invitations` and `/admin/clients`: mint an invitation (shown once), withdraw one, and revoke a client. Each change needs a reason and is recorded in `decisions` with the signed-in person (#303, #304, #305).

### Changed

- Sign-out ends the Okta session too. `POST /sso/logout` redirects to the provider's `end_session_endpoint` when discovery names one. Register `<site>/signed-out` as a sign-out redirect URI with Okta (#303).

## [0.43.3] - 2026-12-01

### Changed

- Query screen: dropped the table selector (the table is read from the SQL's `FROM`) and added nine example queries over `served` and `decisions`.

## [0.43.2] - 2026-12-01

### Added

- `GET /health`, a constant liveness answer (`{"status":"ok"}`) for external monitors. It needs no sign-in, so a probe is not redirected to Okta; it carries no version and does no database work.

## [0.43.1] - 2026-12-01

### Changed

- Main page: removed the Packages links; the 24h served and refused counts link to their detail pages.

## [0.43.0] - 2026-12-01

### Added

- Enrollment by one-time code on the server (`sluis server init-enroll`, `sluis admin enroll`, `sluis admin revoke`): short-lived client certificates, revocation through a CRL. `sluis login --code` stores the certificate, the CA and the server's key, and the proxy renews its certificate before it expires.

## [0.42.0] - 2026-12-01

### Added

- Web admin (signed-in admins only): view and edit the exclusion, look-alike and source allowances, release/recall/block a version, and explain a verdict; every change is recorded in `decisions` with who made it.
- `sluis admin` gains allow-name and allow-source commands with their unallow and list counterparts.
- Docs: ADR-0026 catalogues the vetting checks.

## [0.41.0] - 2026-12-01

### Added

- The web screens warn when sign-in is off: a strip on every page and a startup warning in the console and log. Links are easier to read.

## [0.40.1] - 2026-12-01

### Fixed

- The Sign out button works behind a browser: pages send `Referrer-Policy: no-referrer`, so their own forms carry `Origin: null`; a write is now accepted when the browser marks it `Sec-Fetch-Site: same-origin`, and `Origin: null` alone is still refused.

## [0.40.0] - 2026-12-01

### Added

- Web: a menu on every page, artifact lists by state and ecosystem, an artifact page with its record and history, and a sign-out that lands on a signed-out page.

## [0.39.1] - 2026-11-30

### Fixed

- Okta sign-in works: the token exchange no longer sends two `Content-Type` headers, which Okta answered with a 400.
- The sign-in refusal log names the provider's error code when the token exchange fails.

## [0.39.0] - 2026-11-30

### Added

- Okta sign-in for the web screens of `sluis server`: OIDC code flow with PKCE, one admin group from the `groups` claim, an 8 h session cookie. Set `sso-issuer`, `sso-client-id`, `sso-client-secret-file` and `sso-redirect-url` in `server.toml` (ADR-0025, docs/web.md).

## [0.38.2] - 2026-11-29

### Added
- `sluis server`: the served screen (`/served`) and the query screen (`/query`) are on the statistics page too, for the operator behind the reverse proxy's login (#295).

## [0.38.1] - 2026-11-29

### Added
- The statistics page and `/stats.json` show the running sluis version.

## [0.38.0] - 2026-11-29

### Added
- `sluis dev`: a query screen at `/query` and `/query.json`, one read-only SELECT over the served or decisions table, limited to 2 KB of SQL, 500 rows and 5 seconds (#291).

## [0.37.0] - 2026-11-29

### Added
- `sluis dev`: a served screen at `/served` and `/served.json` on the statistics page, listing the newest artifacts handed out (package, version, cache, state), never who asked (#290).

## [0.36.0] - 2026-11-29

### Added
- `sluis server init-tls DIR --name HOST…` writes a CA, a server certificate (365 days), its key and an empty CRL into `DIR`, ready to mount into a container, and the CA key apart from them, to keep offline. It prints the four `server.toml` keys, and refuses to overwrite any existing file (#267).

## [0.35.0] - 2026-11-29

### Added
- Keep-alive on the listeners: a connection serves up to 100 requests and closes on `Connection: close`, HTTP/1.0, or 5 s idle (#141).

## [0.34.0] - 2026-11-29

### Added
- `make assurance` and `make check-assurance` (ADR-0024): each spec requirement links its code and each scenario its tests, and the checker proves the links resolve. Coverage, code quality and MC/DC are shown on the dashboard.

## [0.33.1] - 2026-11-28

### Fixed
- `make sbom` works with podman, and checks the image's crates against `Cargo.lock` and the declared dependencies (#243).

## [0.33.0] - 2026-11-28

### Added
- `sluis proxy --no-cache` keeps nothing: no store, no `served` table, and the pinned key and snapshot in memory only. Snapshot following is unchanged. For a throwaway container build (#266).
- The `sluis-build` image (`make image-build`, a target of `deploy/podman/Containerfile`): the sluis binary on `scratch`, to `COPY --from` into a build or to run as its sidecar. `docs/build-image.md` has the Rust, Go, Python and npm builds, credentials as build secrets, and `make build-smoke` builds a project through a server on `127.0.0.1:7272`; the `image` workflow runs it (#266).

### Changed
- `sluis sbom check` reads the SBOM itself and asks the gate per component with `GET /-/sluis/review?purls=…` (in batches of 25), on the data plane. It needs `--server https://HOST:PORT` (mTLS, with `--server-ca`, `--client-cert` and `--client-key` or the default files, like `sluis audit --server`) in place of `--control`; there is no default server and no plain `http://`. The gate answers at most 4 reviews at once (`503` beyond), 25 package URLs per request, and reads the `downloads` table at most every 10 seconds. The report and exit codes are the same (#268).

### Removed
- `POST /control/v1/sbom`. The control plane has one call left, the policy reload, which runs on the server itself (#268).

## [0.32.0] - 2026-11-28

### Added
- Local stack in podman: `make up` runs the server, Garage and Caddy with mTLS on the data plane; `make stack-test` checks it and `make stack-proxy` runs the proxy against it; `make up S3=0` keeps the artifacts on the filesystem (#243).

## [0.31.0] - 2026-11-28

### Changed
- A proxy deletes the cached bytes of an artifact the server recalls or blocks, at start and after each snapshot. A later release lets it fetch them again (#260).
- A block is permanent: `sluis server release` refuses to lift it. The exception path is `sluis server release PACKAGE_URL --exception-approved-by NAME --reason TEXT`, which records the approver in the `decisions` log (#260).

## [0.30.0] - 2026-11-28

### Added
- Artifact blobs can be kept in S3: `blob-store` for quarantine and `released-blob-store` for released artifacts in `server.toml`. Without them they stay in the data directory (#145).
- `sluis server check` reaches the configured blob stores; a plain `http://` endpoint is refused unless it is loopback.

### Fixed
- `sluis dev` now uses the configured blob stores.

## [0.29.0] - 2026-11-27

### Changed
- The logs (`upstream`, `decisions`, `served`, and the new `downloads`) are db-core column tables under `$XDG_STATE_HOME/sluis/log`, or in S3 with `log-store`. They are queryable with DuckDB. The old JSON-lines files are not read (#241).
- The gate logs each artifact it hands out and to whom (the mTLS certificate's CN, or else the peer address). `sluis sbom check` counts users from this table.
- Building sluis needs Rust 1.89 or newer (was 1.85), for std's file locks.

### Removed
- The proxy's audit-log upload: `/control/v1/audit-log`, `sluis proxy --control` and `--upload-interval-ms`.

## [0.28.0] - 2026-11-27

### Changed
- The statistics page is styled with the Lab271 design system; its Content-Security-Policy allows only the page's own stylesheet, by hash.

## [0.27.1] - 2026-11-27

### Fixed
- `sluis dev --web` serves the statistics page without the per-user token (loopback only, read-only aggregates); ADR-0022 records the accepted residual risk.

## [0.27.0] - 2026-11-27

### Added
- Read-only statistics web page in `sluis server` (`--web`, default `127.0.0.1:7274`) and `sluis dev` (`--web`, default `127.0.0.1:7275`, per-user token required): artifacts by state and ecosystem, served/refused in the last 24 h, advisory count, policy version and kill-switch state. Loopback only; put Caddy in front (see `docs/web.md`, ADR-0022).

## [0.26.0] - 2026-11-27

### Added

- Structured operational logging (ADR-0018): every operational line is one
  logfmt line with a timestamp, level, layer, event and request id. Layer 3
  assigns a `Sluis-Request-Id` and passes it to layers 2 and 1;
  `decisions.jsonl`, `served.jsonl` and `upstream.jsonl` entries carry it as
  `request-id`. Scripts that matched the old free-text lines (`RECALLED:`,
  `INTEGRITY INCIDENT`, ...) must match `event=` and its fields instead.

## [0.25.0] - 2026-10-14

### Added

- `[security_fixes]` in the policy: a version that an OSV advisory of the
  same package names exactly as its fix, with a known severity at or above
  `min_severity` (default `high`), waits `delay_hours` (default 24) instead
  of the delay. Every other rule still applies, and the record of a version
  released early names the advisory. `sluis audit` applies it with offline
  data and in server mode; online, a fix waits the full delay. The policy
  file now also reads `[table]` sections (#190).

### Fixed

- The proxy's request log says why sluis refused a request, on the same
  line: `GET /cargo/index/ra/nd/rand -> 502: sluis: the gate at
  127.0.0.1:7272 is unreachable: …`. Before, a missing gate, an upstream
  error, a timeout and a hash mismatch all logged as a bare `-> 502`. Only
  sluis's own messages are logged, one line and at most 200 characters,
  never a registry's body (#224).

## [0.24.1] - 2026-10-09

### Fixed

- Advisory data whose `all.zip` or `index` went missing under a fresh
  manifest is fetched again on the next refresh, not kept until the manifest
  ages out. Until then every `npm audit` got a 503. `sluis dev` and
  `sluis server` show each registry's advisory data at startup, and say when
  one is missing, incomplete or stale (#225).

## [0.24.0] - 2026-10-04

### Added

- The server logs every refused TLS handshake with the client's address and
  the reason (`revoked`, `unknown CA`, `no certificate`, `expired`, `timeout`).
  That's one line per address per minute; the next line says how many were
  left out. A change to the TLS files that doesn't load is reported again
  every minute until it's fixed, so a revocation that didn't take doesn't
  hide behind one missed line (#221).

## [0.23.0] - 2026-10-04

### Added

- `sluis sbom check FILE` reviews a CycloneDX or SPDX SBOM against the sluis
  server (#215): per component, whether it came through sluis, its state and
  why, first seen, the advisories that applied when it was first fetched and
  those that apply now, and how many users were served it. It fails on a
  component that is recalled, blocked, never came through sluis, or has a
  malware advisory now. The server answers on its control plane
  (`POST /control/v1/sbom`; the control plane now takes up to 16 MiB, an audit-log batch still at most 1 MiB) from the records,
  the offline advisory data and the proxies' uploaded served logs; no index
  is needed yet (#214).

## [0.22.0] - 2026-10-04

### Added

- mTLS between `sluis proxy` and `sluis server` (E8-S1, #141). With
  `tls-cert`, `tls-key`, `client-ca` and `client-crl` in `server.toml`, the
  gate and the control plane listen on any address and require a client
  certificate from sluis's CA. A missing, foreign or revoked certificate fails
  the TLS handshake, before any HTTP is read, metadata included. A new CRL
  takes effect at the next connection, without a restart. `sluis proxy`,
  `sluis audit` and `sluis server reload` take `--server https://HOST:PORT`.
  They pin sluis's CA and present a client certificate (`--server-ca`,
  `--client-cert` and `--client-key`, by default in `~/.local/share/sluis`).
  Over mTLS the per-user token stays on the machine. `sluis server check`
  loads the TLS files too. Certificates are issued by hand for now
  (`docs/mtls.md`); `tools/mtls-fixtures.sh` makes the test set.

### Changed

- `http://` to a server is now refused for anything but loopback, with a
  message pointing at `https://`. Before, every remote server was refused
  "until E8".

## [0.21.0] - 2026-10-04

### Added

- `sluis server check [--policy FILE] [--config FILE]` validates the policy
  and `server.toml` without starting anything, naming the file and line of
  the first problem in each; exit 0 valid, 1 invalid, for the policy
  repository's CI (#205). `sluis server`, `sluis proxy` and `sluis dev` take
  `--config FILE` in place of `$XDG_CONFIG_HOME/sluis/server.toml`, and the
  banner shows the file in use.

## [0.20.0] - 2026-10-03

### Changed

- `sluis audit` leaves the repository's own packages out (#182): a cargo
  package without a source whose `Cargo.toml` is under the lockfile's
  directory, and an npm workspace package linked from inside it. A first
  audit of a cargo workspace no longer fails on its own crates; they needed an
  `[[allow_source]]` entry before. A path or link out of the lockfile's
  directory still fails as a non-registry source.

## [0.19.1] - 2026-10-03

### Added

- Spike 006 (#168): a Go module proxy pass-through for the go command, with
  the checksum database proxied from sum.golang.org and `h1:` computed with
  sluis-core's zip reader; all 18 `go.sum` lines of the demo match. `go.sum`
  is byte-identical with and without the proxy. Main finding: `.info` `Time`
  is the commit time, which an author can backdate, so the delay rule needs
  index.golang.org's first-seen time; that choice goes to an ADR before E6.

### Fixed

- `sluis audit` (#181): a metadata fetch that fails names its package
  (`cannot reach the registry for npm:vitest (Timeout)`), a timed-out fetch
  is tried once more, and fetches through a local sluis wait as long as a
  client of its outermost layer does (25s per read, not 10s), since a cold
  package is fetched and filtered upstream before the first byte.

## [0.19.0] - 2026-10-03

### Changed

- The startup banners of `sluis server`, `sluis proxy` and `sluis dev` say
  what each port is for (`gate`, `upstream`, `control`, `proxy`, with its layer
  and who talks to it) and where the process keeps things: the configuration
  file, the policy file (also when absent), and the XDG data, cache and state
  directories. There is still no `--config`; only the policy has a flag.

## [0.18.0] - 2026-10-03

### Added

- `sluis server reload` (#138, E7-S2): the running server reads its policy
  file (baseline, exclusions, kill switch) again at once, through a new
  control-plane call (`POST /control/v1/reload`), and prints the diff. A file
  that doesn't parse is refused with its line, and the policy in force stays.
  Every reload goes to `decisions.jsonl` with its diff, and the next snapshot
  carries the change. The reload also catches an edit that keeps the file's
  size and modification time, which the check at the next request misses.
  ADR-0008 and spec 002 (Req 15) are amended: reload is this control-plane
  call, not `SIGHUP`, since signal handling needs `unsafe` or a new
  dependency.

## [0.17.0] - 2026-10-03

### Fixed

- The server's proxy port (the gate, layer 2) now holds the data plane's rules
  itself, as layer 3 already did (#137, ADR-0008). It answers `HEAD` as well as
  `GET`, sets no cookies, and relabels an HTML body from a registry as plain
  text with `X-Content-Type-Options: nosniff`. Before, an HTML error page from
  a registry reached whatever talked to the server's port unchanged, which
  matters once E8 puts that port on the network. The listener tests now check
  the server's port as well as layer 3's, and that a flood on the proxy port
  doesn't starve the management port.

## [0.16.0] - 2026-10-03

### Added

- Internal Go modules are served, held to the hash of their first fetch (#173;
  ADR-0017). No database publishes a hash for a module of an internal
  namespace, so the gate keeps the `h1:` of the first fetch in the artifact's
  signed record and refuses a later fetch of that version that differs, on
  every proxy behind the server. `go.sum` is the independent check: `sluis
  prefetch` and `sluis audit --server` compare it with the record. Set
  `GONOSUMDB` for the namespace so go doesn't look the module up publicly.

### Changed

- The 404 sluis answers for an internal module's checksum-database lookup
  tells go to set `GONOSUMDB`.

## [0.15.0] - 2026-10-03

### Added

- `sluis audit` for Go (E6 wave C, #164). `go.sum` is read for the zip and
  `go.mod` hash of each version; the `replace` directives of `go.mod` are
  sources that bypass every registry, flagged unless the policy allows them;
  a vendored project is noted and `vendor/` is not searched. Standalone, the
  checksum database's record is read and proven (signature, inclusion,
  consistency) and each pinned hash must be its; a version it never saw
  fails. Against a server, each file's release state and hash must hold, so a
  recalled module version fails the audit. `--upstream go=URL` and
  `--sumdb-key` point the audit at a test database.
- Prefetch and offline for Go (#165): `sluis prefetch` fetches each `go.sum`
  version's `.info`, zip and `go.mod` through sluis, checks them against the
  pinned hashes and records the references, so `go build` works against
  `sluis dev --offline` from an empty module cache.
- The exit drill for Go and the Go docs (#166): the build survives the proxy
  being cut by the kill switch; onboarding and CI guides cover the token in
  `GOPROXY`, `GOPRIVATE` and `direct`, and `go.sum` in the audit.

MVP 5 is reached: cargo, npm, Python and Go resolve through the gate, with
quarantine, advisories, exclusions and the lockfile audit in force.

## [0.14.0] - 2026-10-03

### Added

- Go's delay rule, from index.golang.org (E6 wave B, #162; ADR-0016).
  `.info`'s `Time` is the commit time, which an author can set, so the delay
  is judged on when the index first listed a version. Layer 1 follows the
  feed (started by the first Go request, kept on disk at 16 bytes a version,
  nothing read when the delay is 0) and gives the gate the time of each
  version. Versions younger than the delay are left out of `list`, a held
  `@latest` becomes the highest version that is not held, and a held
  version's `.info`, `.mod` and `.zip` are refused naming the delay. Until
  the table is complete a version's age is unknown, and unknown is held.
- Advisories, exclusions and internal modules for Go (#163; ADR-0017). OSV's
  `Go` ecosystem is matched as semver (`v` prefix, pseudo-versions,
  `+incompatible`) and a new advisory recalls a cached module version.
  Exclusion ranges are written as npm writes them, with or without the `v`.
  A module in an internal namespace (a module path prefix) is fetched from
  its internal registry only, and the public checksum database is never
  asked about it. There is no typosquat list for Go.

### Changed

- Record package URLs for Go use purl's `golang` type
  (`pkg:golang/example.com/m@v1.0.0?file_name=v1.0.0.zip`).

### Known gap

- An internal Go module is refused rather than served: nothing publishes a
  hash to check it against (#173).

## [0.13.0] - 2026-10-03

### Added

- Go modules go through the gate (E6 wave A, #159, #160, #161; ADR-0015). Go
  is a fourth registry: the module proxy's documents (`list`, `@latest`,
  `.info`, `.mod`, `.zip`) route through all three layers, with the per-user
  token as the first path segment (`GOPROXY=http://127.0.0.1:7271/go/<token>`,
  because go sends no credentials to plain HTTP), moved to `Authorization`
  before the request is logged. Module paths are escaped as go sends them,
  including the percent-encoded `!`.
- `h1:` hashes, computed over a zip's contents (and a `go.mod`'s), and the
  checksum database proven by layer 1 before a lookup is answered: the tree
  head's signature, the record's inclusion in the signed tree (RFC 6962,
  height-8 tiles) and the head's consistency with the latest one accepted. A
  zip or `go.mod` is served only when its `h1:` equals the proven record, and
  a mismatch is never stored. Layer 3 serves `/sumdb/sum.golang.org/` (`supported`,
  `lookup`, `tile`), so go never goes around sluis to the database.
- `sluis setup` and `--undo` for go: `GOPROXY` without `,direct` in the go env
  file, user-only and restored byte for byte, with warnings for `GOPRIVATE`,
  `GONOPROXY`, `GONOSUMDB`, another `GOSUMDB`, a `GOPROXY` in the environment
  and `GOENV=off`.
- Real `go` (`mod tidy`, `build`, a build from a `go.sum`, a module with
  capitals) runs through sluis against the real proxy and checksum database;
  `go.sum` holds no token and no address.

### Not yet

- The delay rule, OSV data and internal modules for Go (wave B), `go.sum`
  audit, prefetch and offline (wave C). Until the delay rule, a Go version's
  age is the time sluis first saw it.

## [0.12.1] - 2026-10-03

### Fixed

- The integration tests' sandbox now points `CARGO_HOME` and the npm
  userconfig (both spellings) inside it (#169). A test that ran `sluis setup`
  with only the sandbox's env used to write the developer's real cargo config
  and npmrc, and one did. A regression test runs setup with both set outside
  the sandbox.

## [0.12.0] - 2026-10-02

### Added

- An internal PyPI index can serve its own files through sluis (#135). A file
  URL on the page's own origin, absolute or relative to the page (devpi,
  Artifactory, a plain directory), is rewritten to `../../files/~/<path on
  that index>`, where before only files on files.pythonhosted.org were kept
  and an internal package resolved but could not be installed. Another
  host, a query, an escape or a path out of the root is still dropped. The
  gate serves that form only from an origin that serves its own files, an
  internal index or a PyPI origin other than pypi.org, and never reaches
  pypi.org with a path a page chose.

## [0.11.0] - 2026-10-02

### Added

- **Python, wave C (E5, #127): audit, prefetch and the exit drill.**
  - `sluis audit` reads `uv.lock`, `pylock.toml` and a `requirements.txt` that
    pins by hash, and judges them by name, version and file hash, never by
    URL: a lock written through sluis, a canonical one and a hash-pinned
    export read the same. Standalone, each version's upload time, yanked
    state and every locked file hash are checked against PyPI's page. In
    server mode the gate answers per file and the audit judges the files the
    lock pins: recalled, blocked, held, never resolved through the server, or
    a lock pinning other bytes than it released. Git, URL, path and the
    project itself (`virtual+.`) are non-registry sources, flagged unless
    allowed, as cargo's path members are (#124).
  - `sluis prefetch` reads the lockfiles the audit reads, including pnpm and
    yarn, which it did not before. A Python lock pins files by hash, so a
    locked version is fetched through its project page: the wheels for this
    machine's operating system and CPU (any Python version), or the sdist,
    with their metadata files, each checked against the pinned hash. `uv pip
    install` and `pip install` with `--require-hashes` then work from empty
    caches against `sluis dev --offline` (#125).
  - The PyPI exit drill: with the index cut by the kill switch, what was
    used installs from a fresh proxy and an empty cache. Onboarding and CI
    docs cover uv and pip, and spec 001 Req 1 states what is true: JSON only,
    file URLs relative to the page (#126).

## [0.10.0] - 2026-10-02

### Added

- **Python, wave B (E5, #127): the gate decides for PyPI.**
  - Delay, yanked and project status: a version younger than the delay
    leaves the page (uv resolves the one before); a version whose files are
    all yanked is recorded as yanked, with the reason (`sluis:yanked`); a
    project PyPI quarantines (PEP 792) is refused, and its released files
    are recalled, which the snapshot takes to every downstream (#119).
  - OSV advisories for PyPI with PEP 440 versions: epochs, pre, post and
    dev releases, local labels, ordered as `packaging` orders them; OSV's
    PyPI ranges and the exclusion list's PEP 440 specifiers (`~=`, `==X.*`
    and the rest) are read with them, and PyPI names in the advisory index
    are normalised. A new advisory recalls a cached file (#120).
  - Look-alikes of the 5000 most downloaded PyPI projects are held
    (hugovk/top-pypi-packages, pinned by commit and hash); exclusions and
    internal namespaces match every PEP 503 spelling, and an internal name
    never reaches pypi.org (#121).
  - Install-time code as a fact: an sdist builds on install, and a wheel's
    top-level `.pth` files run at interpreter start; the record says which
    (`sluis:install-code`), and the policy can refuse either
    (`sdists = "refuse"`, which also serves wheels-only pages, and
    `pth_files = "refuse"`) (#122).

### Fixed

- `logs::rotating_twice_for_one_day_never_overwrites` depended on the date
  it ran on; it dates its file by the day it wrote it.

## [0.9.0] - 2026-10-01

### Added

- **Python, wave A (E5, #127): uv and pip work through sluis.**
  - `sluis setup` configures uv (`uv.toml`: `index-url`, `python-downloads =
    "never"`) and pip (`pip.conf`: `[global] index-url`,
    `disable-pip-version-check`), with the token as the password of the
    index URL, user-only, and `--undo` restoring both byte for byte. Each
    file is written where the tool reads it: `UV_CONFIG_FILE` and
    `PIP_CONFIG_FILE` if set, and on macOS pip's `$HOME/.config/pip`. A
    `--port` other than 7271 warns that `uv.lock` records it (#123).
  - PEP 658 metadata files: a wheel's `.metadata` is verified against the
    page's `core-metadata` hash, kept with its own signed record and gated
    with its version, so uv resolves from it through sluis instead of
    downloading wheels. `sluis server recall`, `block` and `release` on a
    purl without `file_name` apply to every file of the version (#118).
  - Real `uv sync`, `uv sync --frozen`, `pip install` and `pip install
    --require-hashes` run through sluis in the test suite, in both
    topologies, with HTTPS anywhere else refused: `uv.lock` records sluis's
    address and never the token. CI installs uv for them (#132).

## [0.8.0] - 2026-10-01

### Added

- **PyPI through sluis (E5-S1, #117).** uv and pip resolve through all three
  layers at `http://127.0.0.1:<port>/pypi/simple` (ADR-0014): PEP 691 JSON
  project pages from pypi.org, files from files.pythonhosted.org, every file
  verified against the SHA-256 its page lists. The gate serves each page with
  its file URLs relative to the page, so clients fetch every file through
  sluis, and leaves out the files of held versions; `core-metadata` and
  `provenance` are left out until S2. Layer 1 always asks for JSON and never
  passes on a redirect; project names are normalised as PEP 503 says.
- uv and pip present the token as the password of `Basic` credentials, which
  every layer accepts next to the raw and `Bearer` forms.
- One record per artifact: a PyPI version's wheels and sdist each get their
  own signed record, named by the purl `file_name` qualifier (ADR-0012
  amended). cargo and npm records are unchanged.

### Changed

- Per-registry logic lives in the adapters (E5-S0, #116), and adding a
  registry fails to compile wherever it needs a decision.
- Not yet for PyPI, and refused rather than passed: version ranges in the
  exclusion list (S4), the typosquat list (S5), lockfile audit (S8) and
  prefetch (S9). The end-to-end uv and pip tests follow in #132.

## [0.7.1] - 2026-10-01

### Fixed

- A new, empty JSON-lines log takes its day from its first entry, not from
  the clock at open, so a log opened just before midnight no longer rotates
  an empty file away at its first entry after midnight (#115).

## [0.7.0] - 2026-10-01

### Changed

- The gate keeps the filtered metadata view of each package and answers an
  unchanged document without parsing or hashing it: layer 1 is asked with the
  origin's ETag, and a `304` from it, with the released set, the policy, OSV's
  data and the delay unchanged, is answered from the view. A conditional
  request for the `typescript` packument (15.7 MB) goes from 234 ms to 0.5 ms
  (#104). Layer 3's second parse is tracked in #113.

### Fixed

- The log rotation tests no longer depend on the date they run on.

## [0.6.1] - 2026-09-30

### Changed

- `sluis dev`, `server` and `proxy` exit when their stdin closes if
  `SLUIS_EXIT_ON_STDIN_EOF` is set, so the integration tests can stop them
  without losing their coverage profile; `src/cli/dev.rs` goes from 22.8% to
  94% lines (#75).

### Fixed

- Installing advisory data while a server refreshes it no longer fails with a
  NotFound write: each install has its own staging directory (#67).
- The real npm and cargo tests no longer fail with `DirectoryNotEmpty`: they
  stop sluis before they remove its sandbox.

## [0.6.0] - 2026-09-30

### Added

- **Protection and audit, wave B (E4, #100): decisions reach downstreams
  and CI.**
  - ADR-0013, the snapshot format (#87).
  - Rescans and recall: after each OSV refresh the server rescans the
    released artifacts of the packages whose advisories changed, and recalls
    one a new malware advisory (or a CVE at or above the threshold) affects;
    the rescan lifts its own recall when the advisory goes, an administrator's
    stays. `sluis server rescan` does it by hand (#94).
  - Signed snapshots (ADR-0013): the server publishes what is withdrawn and
    its policy's digest at `/-/sluis/snapshot`, signed, with a new sequence
    only when either changes. Every proxy (and `sluis dev`) polls it every
    30 s, refuses a withdrawn artifact even from its own cache, rejects a
    forged or older snapshot, pins the server's key on first use (or takes
    `--server-key`), serves only cached artifacts once its snapshot is 10
    minutes old, and after reconnecting reports what it served offline that
    is withdrawn since. `served.jsonl` records the snapshot sequence (#96).
  - `sluis audit --server URL`: the audit against a sluis server. It verifies
    the server's snapshot (key pinned on first use, or `--server-key`), then
    asks the gate the release state of every locked version, and fails on
    anything recalled, blocked or held, a version the server never saw, and
    a locked hash that differs from the one it released. The checks that
    need only the lockfile (sources, dependency confusion, look-alikes)
    still run. No package is downloaded (#97).
  - Audit breadth: `sluis audit` reads `pnpm-lock.yaml` (lockfile versions 5
    to 9) and `yarn.lock` (v1 and berry) next to `Cargo.lock` and
    `package-lock.json`; git, tarball and directory sources are flagged like
    the others. yarn berry records no registry hash, so its entries are
    checked by name and version and the report says so. Container images
    referenced without a digest in Dockerfiles, compose files and Kubernetes
    manifests are reported (`images` in the JSON output), not failed (#98).
  - CI and onboarding: sluis's own CI runs `sluis audit --server` in a new
    `audit-server` job, against a `sluis server` and `sluis proxy` it starts
    and resolves `Cargo.lock` through; `docs/ci.md` has the server-mode job
    for GitHub and Forgejo Actions, and says to install with `npm ci` and
    `cargo fetch --locked`. `docs/onboarding.md` covers install, setup and
    every refusal sluis gives, with what to do about it (#99).

## [0.5.0] - 2026-09-30

### Added

- **Protection and audit, wave A (E4, #100): the gate decides.**
  - The security baseline: `sluis server` and `sluis dev` read the same
    `sluis-policy.toml` as `sluis audit` (`--policy FILE`, else
    `$XDG_CONFIG_HOME/sluis/sluis-policy.toml`, else the defaults), and judge
    every version with one pure function of the policy, its facts and the
    time. A version the baseline refuses is neither served nor listed in the
    metadata, and its record says why. A policy that doesn't parse stops the
    server, with the line (#88).
  - The delay rule as the quarantine period: a version younger than
    `delay_days` (3 by default) is left out of the index file and packument
    the gate serves, and asked for directly it is held in quarantine with the
    date it is released from. The delay counts from cargo's `pubtime` or
    npm's `time`, else from when the server first saw the version. Once the
    delay has passed the version is listed and released again without an
    administrator. Metadata is served with `Cache-Control: no-cache` (#89).
  - `sluis admin exclude|unexclude|exclusions` edits the exclusion list in the
    policy file as text, keeping comments and everything else. The running
    server reads the file again when it changes and notes each change in
    `decisions.jsonl`; an edit that doesn't parse leaves the policy in force.
    A version the policy blocked is released again when the exclusion goes;
    an administrator's block stays (#90).
  - Internal registries and the dependency-confusion guard: the policy's
    `[[internal]]` tables bind a cargo name prefix or an npm scope to an
    internal registry. Layer 1 fetches those names from it only (never the
    public registry, and never a copy the mirror kept from another origin),
    the gate blocks one that arrives from anywhere else, and `sluis audit`
    fails a lockfile that records one against another registry without
    telling the public registries or OSV the internal names. Layer 1 also
    believes a public registry's 404 for 30 s (spike 005, P15) (#91).
  - OSV advisories at fetch time: the gate checks every artifact against
    OSV's offline data before it releases it. A malware advisory always
    blocks, a CVE at or above `cve_threshold` blocks, and a blocked version is
    left out of the metadata; the advisories found go into the record as
    CycloneDX `vulnerabilities`. The server fetches the data at start and
    daily (`osv-refresh-secs`), and holds artifacts while it has none (#92).
  - `npm audit` is answered by sluis: layer 3 takes npm's bulk advisory POST
    (gzipped or not) on loopback and builds npm's answer from the gate's
    advisories for each package, so the dependency list never goes to the
    public registry; without advisory data it fails with a 503 (#92).
  - The kill switch: the policy's `[[cut]]` tables cut a registry's public
    upstream, a host or a jurisdiction. Nothing is fetched from it, what the
    mirror kept keeps resolving, and anything else is refused naming the cut.
    An exit drill in the test suite builds real cargo and npm projects with
    every upstream cut (#95).
  - The typosquat score: a name one edit (`typosquat_distance`) from one of
    the 5000 most downloaded names of its registry is held by the server and
    fails the audit, unless the policy's `[[allow_name]]` allows it. The
    lists are built in, from crates.io's API and the `npm-high-impact`
    package, and `make popular-names` refreshes them (#93).

### Fixed

- The audit-log upload could lose lines. When the server stored a batch but
  its answer was lost (the server stopped, say), the next attempt sent a
  larger batch from the same offset under the same idempotency key, and the
  server took it for the one it had, dropping the lines added since. A batch
  whose answer was lost is now sent again as exactly that batch (its end is
  recorded in `served.upload`), and the key names where a batch ends as well
  as where it starts.

## [0.4.1] - 2026-09-30

### Changed

- Follow-ups from spike 005 (#17): layer 3 no longer rewrites an unchanged
  metadata copy (#81) and its cache store no longer fsyncs (#82); layer 1 asks
  for metadata gzip-compressed (#83), leaves a registry that stopped answering
  alone for 30 s and answers from the mirror meanwhile (#84), treats metadata
  confirmed within `metadata-ttl-secs` (default 30) as current and revalidates
  once however many clients ask (#85), and keeps idle connections 60 s (#86).

## [0.4.0] - 2026-09-30

### Added

- **Quarantine core (E3, #47), MVP 3: the gate verifies and keeps.**
  - `sluis server` (layers 1 and 2) and `sluis proxy` (layer 3) as separate
    processes on one machine, over plain HTTP on loopback; `sluis dev` keeps
    working, and the integration suite runs in both topologies
    (`make test-split`) (#48).
  - Protocol versioning between the layers: adjacent versions work together,
    two versions apart is refused with a body naming both versions and what to
    upgrade (#49).
  - A minimal control plane on its own listener, with limits, threads and a
    connection cap of its own, and one endpoint: the audit-log upload with an
    idempotency key. The data plane answers `GET` and `HEAD` only, sets no
    cookies and serves no HTML (#50).
  - Layer 1 keeps a raw mirror of everything fetched (fetch once, keep what is
    used), reuses keep-alive connections to the registries, and treats an
    upstream removal as a signal: the kept copy still answers and the removal
    is flagged for review (#51).
  - Quarantine: an artifact is released once it matches the hash its registry
    publishes, or held; metadata served downward lists released versions only,
    under an ETag that follows the set, so `cargo update` and `npm install`
    resolve the previous version. Only `Released` bytes reach layer 3's
    response writer (#52).
  - The signed CycloneDX sidecar next to every stored artifact is its record:
    no database, Ed25519 through `ring`, rewritten (temp file, fsync, rename)
    and signed again at every change, with the index rebuilt from the sidecars
    at startup. `sluis server recall|block|release` change a record by hand:
    recall overrides retention (#53).
  - Periodic re-verification of stored artifacts at a bounded rate, in the
    background and as `sluis server verify` (#54).
  - Three append-only JSON-lines logs (`upstream`, `served`, `decisions`) with
    daily rotation and retention; a downstream uploads its own `served.jsonl`
    to the control plane from a recorded offset, whole lines only, each batch
    once (#55).
  - `server.toml` (`verify-interval-secs`, `verify-rate-bytes-per-sec`,
    `log-retention-days`), documented in the README.

### Changed

- The server's data (mirror, records, key) lives under `$XDG_DATA_HOME/sluis`;
  layer 3's cache stays under `$XDG_CACHE_HOME/sluis`.
- Every HTTP connection sets `TCP_NODELAY`, saving up to 40 ms on requests and
  responses written in two pieces.

## [0.3.0] - 2026-09-30

### Added

- `sluis audit` (E2b, #56): checks a project's locked dependencies with no
  sluis server: non-registry sources against a policy allowlist, the policy's
  exclusion list, OSV advisories, and publish age and hashes against the
  registries. Silent per package on success, one summary line, one explaining
  line per failure; exit 0 passed, 1 findings, 2 couldn't run. `--format json`
  is documented in `docs/audit-json.md`.
  - Lockfile readers flag git, path and off-registry sources instead of
    skipping them (#57).
  - `sluis-policy.toml`: delay, exclusions, CVE threshold, `on_yanked` and an
    allowlist for non-registry sources, read by an in-tree TOML subset parser;
    documented in `docs/policy.md` (#58).
  - OSV advisories online (`querybatch`, `POST` added to the HTTP client) or
    offline from the bulk data that `sluis audit update-db` fetches, read by
    an in-tree zip (zip64) and DEFLATE reader (#59).
  - Publish age and lockfile hash cross-check against crates.io and npm (#60).
  - Fails closed on a stripped lockfile hash, a package the registry has never
    heard of, an npm entry without `resolved`, and (with a `cve_threshold`) an
    advisory of unknown severity; audits an npm alias as the package it is;
    checks package names before they go into a request; offline data is
    verified against its manifest (index too) and refused after 30 days.
- `sluis audit` runs as the first job of sluis's own CI, with `docs/ci.md` for
  GitHub and Forgejo Actions (#62).

### Changed

- Spec 001 Req 10: the audit downloads no package; where advisories come from
  and what each mode sends is stated.

### Fixed

- `sluis dev --port 0` now binds a free port and reports and uses the real
  one (in its startup lines, cargo's `config.json` and the log). The
  integration tests start it that way and read the port from their own
  child, instead of picking a port first, which let parallel tests talk to
  each other's `sluis dev` and fail at random (#71).
- `sluis setup` couldn't upgrade an earlier configuration, and `--undo` could
  edit the wrong file (#64). Re-running `setup` over a 0.1.0 install did
  nothing ("already configured"), so it never got the token or the fixed
  cargo index path. And undo logs didn't record which file they edited, so
  with `$CARGO_HOME` or `$NPM_CONFIG_USERCONFIG` set (or changed since
  setup), `--undo` could revert or delete a file setup never wrote. Undo
  logs now record the file's path; a 0.1.0 log means 0.1.0's `$HOME`
  defaults. `sluis setup` over an existing configuration takes it back out
  of the file it was written to, then applies today's configuration where
  the tools read, so upgrading is just `sluis setup`.

## [0.2.0] - 2026-09-28

### Added

- Spike 004 (#43): a PyPI pass-through proxy for uv and pip, with file URLs
  rewritten to go through it. Main finding: no uv or pip index setting keeps
  `uv.lock` canonical while routing through the proxy. The choice between a
  stable sluis index URL in the lockfile and an `HTTPS_PROXY`-style mode goes
  to an ADR before E5.
- A local test server for adversarial upstreams (E2-S4, #36): committed
  cargo and npm fixtures with their genuine hashes, served genuine,
  tampered, with a forced status, stalled or truncated, per path.
- Universal hashes in the generic model (E2-S1, #37): `ArtifactRecord`
  carries sluis's SHA-256 and a typed `NativeHash` (`Cargo`, `Npm`, `Pypi`)
  with one `verify`. The cargo and npm adapters read `cksum` and
  `dist.integrity` from metadata, and a malformed or non-SHA-512 hash is a
  typed error.
- The content-addressed store in `$XDG_CACHE_HOME/sluis` (E2-S2, #38): blobs
  keyed by sluis's SHA-256, re-hashed on every read, and written atomically
  and user-only. Layer 3 serves a crate or tarball from it only for the hash
  current metadata gives it, so a poisoned or extra entry in a restored
  cache is never served. A warm second `cargo fetch` or `npm ci` downloads
  nothing from upstream, and the log marks those requests `from cache`.
- Offline mode and `sluis prefetch` (E2-S5, #40). `sluis prefetch [DIR]`
  reads `Cargo.lock` and `package-lock.json` and fetches every locked
  artifact through a running `sluis dev`, along with the index files cargo
  needs. Each is verified and cached, and the lockfile hashes are recorded
  in `$XDG_STATE_HOME/sluis/references`. `sluis dev --offline` then serves
  only the cache: artifacts only for a lockfile hash, and metadata as last
  seen. It never contacts layers 2 or 1, and every request is logged
  `(offline)`. Anything uncached fails fast with a hint to run
  `sluis prefetch`. The retro-check after reconnecting moves to E3/E4.
- Local protection (E2-S6, #41). `sluis dev` answers only on loopback, and
  every layer refuses a `Host` other than `127.0.0.1` or `localhost` with 421,
  which stops DNS rebinding. Every layer also requires the per-user token (32
  random bytes, 0600, in `$XDG_DATA_HOME/sluis/token`) and answers 401
  without it: layer 3 on every request except cargo's `config.json`, and
  layers 2 and 1 from the layer in front of them, so another local process
  can't use sluis through any of its ports. `sluis setup`
  gives the token to cargo (`auth-required` plus the `cargo:token` provider)
  and to npm (`_authToken`), and `--undo` takes it back. The token is never
  logged or echoed.

### Fixed

- `sluis setup` (0.1.0) wrote cargo's registry as `…/cargo/` instead of
  `…/cargo/index/`, so cargo configured by it couldn't find `config.json`.
- `sluis setup` (0.1.0) always wrote `~/.cargo/config.toml` and `~/.npmrc`,
  even when `$CARGO_HOME` or `$NPM_CONFIG_USERCONFIG` points elsewhere
  (common with XDG-style dotfiles). Neither tool then read the config, so
  both went around sluis without any warning. It now writes where each
  tool reads (#41).
- **Every artifact is verified before it is stored or served** (E2-S3, #39),
  resolving 0.1.0's known limitation (#33). The gate checks each crate and
  tarball against the hash its registry publishes. A mismatch, or no
  published hash at all, is refused with a message cargo and npm show ("…
  doesn't match its published hash (expected …, got …); refused, nothing
  stored"), and `sluis dev` logs it as an integrity incident. Bytes are
  `Tainted` until `verify` relabels them `Verified`, and only `Verified`
  bytes reach the store or a response. `cargo mvl check` (rust-ifc) rejects
  any other path at build time (ADR-0004).
- `--upstream cargo=…` now moves crate downloads too, not only the index;
  before, downloads always went to static.crates.io (#36).
- A registry's 5xx is now an explaining refusal ("the cargo registry at …
  answered 502 Bad Gateway") instead of its own error page (#36).
- A stalled registry's refusal now reaches the package manager: each layer
  waits 5s longer than the one behind it, so layer 1 times out first instead
  of every layer at once (#36).

## [0.1.0] - 2026-09-28

### Added

- Epic #15 (E1, MVP 1): cargo and npm resolve through sluis's three layers,
  running in one `sluis dev` process against the real registries.
  - Workspace, folder structure and CI gates (#6).
  - HTTP core: request/response parsing, chunked decoding, TLS client (#7).
  - Layers 1–3 wired together in one process with `sluis dev` (#8).
  - The cargo sparse protocol, straight through: `config.json`, the index
    and downloads (#9).
  - The npm registry protocol, straight through: packuments and tarballs,
    no URL rewriting (#10).
  - `sluis setup` and `--undo` for cargo and npm (#11).
  - Refusals that explain: one `Refusal` type carries every error path's
    reason and a human-readable message, shown to cargo as plain text and
    to npm as a JSON error body it can actually surface (#12).
- Spikes proving the approach: a cargo pass-through proxy (001), an npm
  pass-through proxy (002), and cargo's `pubtime` for the delay rule (003).
- MC/DC obligations, discharged by tagged tests (#14, ADR-0011):
  `cargo-mvl-mcdc` extracts every multi-condition decision in
  `crates/*/src` into a committed snapshot (`tests/mcdc/obligations.json`);
  tagged `mcdc__<id>__v<N>` unit tests discharge them; `make test-mcdc`
  reports the result and gates `make test`. `make mcdc-obligations` and
  `make check-mcdc-fresh` are the separate prep/freshness steps.
- `make test-slow`: the two adversarial "unreachable upstream" tests
  (macOS only, ~60s each via `sandbox-exec`) moved out of `make test` into
  their own target, so the everyday test loop stays fast.
- `make version`: prints the workspace version.

### Fixed

- The README's cargo quick-start example pointed the sparse registry at
  `/cargo/` instead of `/cargo/index/`, so `cargo build` couldn't resolve
  `config.json` through a real `sluis dev`.
- Pre-release review (#33): HTTP request/response smuggling guard (reject
  `Content-Length` + `Transfer-Encoding` together, or differing duplicate
  `Content-Length` values); a write timeout on server sockets, alongside
  the existing read timeout; a length cap on chunk-size and trailer lines,
  and a bound on trailer count; `read_response` now classifies EOF before
  the status line the same way `read_request_head` already did; `--upstream`
  now warns to stderr when pointed at a non-loopback plaintext origin;
  `Origin::parse` now handles bracketed IPv6 literals (`https://[::1]:8443`).

### Known limitations

- Universal-hash verification (`hash.rs`) is implemented and unit-tested but
  not yet wired into the fetch path: the content-addressed store (`store.rs`)
  is a stub for a later milestone (#33). `sluis dev` forwards bytes from
  upstream to client without checking them against the registry's native
  hash. Track in #33. **Resolved after 0.1.0 by #39** (see Unreleased).

### Changed

- `mvl-rust` bumped to v0.11.1 (from v0.10.0).
