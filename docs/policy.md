# The policy file

`sluis-policy.toml` lives on the server (and, for a standalone audit, in a git
repository). `sluis audit` with no flags asks the server this machine is enrolled with and applies that server's policy, so one list rules; `--policy <path>` names a file instead, and a standalone audit (`--standalone`) reads `sluis-policy.toml` from the working directory.

The server enforces the same file as its security baseline (spec 002, Req 3):
`sluis server` and `sluis dev` read it with `--policy <path>`, or from
`$XDG_CONFIG_HOME/sluis/sluis-policy.toml`. A version the baseline refuses is
not served, and doesn't appear in the index file or packument the gate
serves, so the package manager resolves around it. A policy file that doesn't
parse stops the server from starting. With no file, the defaults below apply,
the 3-day delay included.

The running server reads the file again when it changes, at the next
request, and notes each change in the `decisions` log (docs/logs.md). An edit that doesn't
parse is refused there too, and the policy in force stays. A version the
policy blocked or held is released again once the policy no longer holds
it; a block an administrator made (`sluis server block`) stays until an
administrator lifts it.

## Checking the policy before it is used

`sluis server check` reads the policy and the server's `server.toml` as the
server would, without starting anything, and names the file and line of the
first problem in each:

```sh
sluis server check --policy sluis-policy.toml          # exit 0 valid, 1 invalid
sluis server check --policy sluis-policy.toml --config server.toml
```

Run it in the policy repository's CI, so a typo is caught in review rather
than on the server. Without `--policy` and `--config` it checks the files in
`$XDG_CONFIG_HOME/sluis`; an absent default file is valid (the defaults
apply), a file named on the command line must exist. `sluis server`,
`sluis proxy` and `sluis dev` take `--config FILE` too, in place of
`$XDG_CONFIG_HOME/sluis/server.toml`.

## `[[internal]]`: internal registries and their namespaces

A name in an internal namespace resolves from its internal registry only
(spec 002, Req 20): never from the public registry, not even when the
internal one doesn't have it or is down, which is what stops dependency
confusion. The gate also refuses such a name from any other origin, and
`sluis audit` fails a lockfile that records one against another registry
(and doesn't ask the public registries or OSV about internal names).

| Key | Value |
|---|---|
| `registry` | Required. `"cargo"`, `"npm"` or `"pypi"`. |
| `namespace` | Required. For cargo a name prefix (`"acme-"`, matched as cargo matches names); for npm a scope (`"@acme"`); for PyPI a name prefix, compared PEP 503-normalised (`"acme"` owns `ACME.Tools`). |
| `origin` | Required. The internal registry, `https://host[:port]` (or `http://` on the server's own network), without a path. It serves the names' metadata and their artifacts, at the same paths as the public registry. |
| `jurisdiction` | Optional. Where it is (`"NL"`, `"EU"`), for the kill switch. |

## `[[allow_name]]`: look-alikes that are what you meant

A name within `typosquat_distance` of a popular one (`crossenv` and
`cross-env`) is held by the server and fails the audit. Names shorter than
six characters, names that differ from the popular one in digits only
(`gtk4`, `gtk3`), and npm names in the popular one's own scope don't count.
The lists of popular names are built into sluis (`make popular-names`
refreshes them). When a look-alike is the package you meant, allow it:

| Key | Value |
|---|---|
| `registry` | Required. `"cargo"`, `"npm"`, `"pypi"` or `"go"`. |
| `name` | Required. |
| `reason` | Required. |

## `[[cut]]`: the kill switch

A cut stops the server fetching from an upstream (spec 002, Req 8). What the
mirror kept keeps resolving, so builds that only use what they used before
keep working; anything else is refused with a body that names the cut and
its reason. The server applies a change to the file at the next request, or at
once with `sluis server reload`, which prints the diff (or the line a broken
file fails at; the policy in force stays).

| Key | Value |
|---|---|
| `registry` | `"cargo"`, `"npm"`, `"pypi"` or `"go"`: that registry's public upstream (its internal registries stay). |
| `host` | A host name: every origin on it. |
| `jurisdiction` | Every origin there: crates.io and the npm registry are `"US"`; an internal registry's is its `jurisdiction`. |
| `reason` | Required. Shown in every refusal. |

Each cut names exactly one of `registry`, `host` or `jurisdiction`.

A signed-in admin can cut and lift from `/admin` (`docs/web.md`): the form
adds a `[[cut]]` table, Lift removes it, both with a reason and a confirmation
and an audit record. The page shows the change at once; commit the file to git
afterwards.

## Advisories on the server

The gate checks every artifact against OSV's advisories before it releases
it, from the offline data (`$XDG_CACHE_HOME/sluis/osv`, the same that
`sluis audit update-db` fetches), so no dependency list leaves the server.
A malware advisory (`MAL-`) always blocks; a CVE blocks at or above
`cve_threshold`. The advisories found go into the artifact's record as
CycloneDX `vulnerabilities`, and a blocked version is left out of the
metadata.

An advisory with no severity fails when `cve_threshold` is set: an
unlabelled advisory can't be shown to be below it. The exception is an
OSV *informational* advisory (`database_specific.informational` of
`unmaintained` or `notice`, as RustSec marks them): it has no severity by
design, so it only warns and is recorded, whatever `cve_threshold` is.
`RUSTSEC-2026-0192` ("ttf-parser is unmaintained") once blocked every
ttf-parser version this way (#409). `unsound` is a real
soundness bug, so it keeps failing like any other advisory (#410). The
artifact record keeps the kind beside the advisory, and the explain page and
`sluis audit` show it. A team that wants no unmaintained crates sets
`informational = "block"`: such an advisory then blocks the version and
fails the audit. `sluis audit --informational KIND` (`unmaintained`,
`notice`, `unsound` or `all`) lists only the informational advisories of the
locked packages.

`npm audit` through sluis is answered from the same data: layer 3 takes
npm's POST on loopback and asks the gate about each package, so the
dependency list never goes to the public registry. Without data it fails
(503) rather than report nothing.

After each refresh the server **rescans** the artifacts it already
released, for the packages whose advisories changed, and **recalls** one a
new advisory now affects: kept, never served, and gone from the metadata.
When the advisory is withdrawn, the next rescan releases it again (a recall
by an administrator stays). `sluis server rescan` rescans everything now.

The server fetches the data itself at start and every `osv-refresh-secs`
(`server.toml`, one day by default; 0 turns it off, for a server that gets
the data copied in). Without current data an artifact is held, not
released, and the refusal says why.

## Malware scan

With `clamd = "127.0.0.1:3310"` in `server.toml`, the server sends every
artifact it fetches from a registry to ClamAV's `clamd`, after the hash check
and before the delay rule counts. A detection blocks the artifact for good
(`malware: ClamAV found <signature>`); only an administrator's release lifts
it. If `clamd` gives no answer, the artifact is refused and scanned again on
the next request. Without the key nothing is scanned. The admin rules page
shows `av scanning` yes or no. `clamd` limits a stream to 25 MB by default
(`StreamMaxLength`); raise it in `clamd.conf` if you serve larger artifacts.
Run it as a service of its own, not the host's nightly scan. See ADR-0031.

The same `clamd` scans mirrored git repositories (#457). After a sync, the
head commit's tree (`git archive HEAD`) is scanned; the clean head is kept in
`<mirror>/sluis-scanned`, so an unchanged head is not scanned again. A
detection writes `<mirror>/sluis-blocked` and blocks the repository for good
(`403`, security event `git-blocked`); to lift it, an administrator deletes
that file. If `clamd` gives no answer, the fetch is held back (`git-held`),
nothing is recorded, and the next request scans again. The 25 MB stream limit
above applies to a whole tree.

## `[security_fixes]`: a fix waits hours, not days

When an advisory is published, the version that fixes it is usually as new
as the advisory, so the delay holds it while the vulnerable version stays in
use. With this table, a version that an OSV advisory of the same package
names **exactly** as its `fixed` version waits `delay_hours` instead of the
delay:

```toml
[security_fixes]
delay_hours = 24        # 0 to 8760; default 24
min_severity = "high"   # low, medium, high or critical; default high
```

- Only the exact fixed version qualifies. A later version, which anyone
  could publish once the fix is known, waits the full delay.
- Only an advisory of **known** severity at or above `min_severity`
  qualifies: not malware (`MAL-`), not a withdrawn one, not one without a
  severity label.
- It is a short wait, not none: the hours right after a fix is published are
  when a poisoned "fix" would do the most harm.
- Only the delay is shortened. Integrity, malware and other advisories,
  exclusions, internal namespaces, look-alikes and the install-code rules all
  still apply, and a recall reaches it like any other version. A
  `delay_hours` at or above the delay changes nothing.
- The record of a version released early says so and names the advisory:
  `released after 24 hours, before the 3-day delay: it fixes RUSTSEC-… (high)`.

`sluis audit` applies it the same way with `--offline` advisory data and in
server mode. Online, OSV's batch query answers what affects a version, not
what it fixes, so there a fix waits the full delay.

## Changing the policy: `sluis admin`

Every check, its policy key, where it runs and whether an administrator can
change it without a policy commit are listed in ADR-0026
(`.openspec/adr/0026-vetting-checks-catalogue.md`).

A signed-in admin can make the same changes from the web (`/admin`, see `docs/web.md`); it edits this file in place with the same code.

On the server's machine, `sluis admin` edits the same file as text, keeping
comments and everything else as they were:

```sh
sluis admin exclude npm left-pad --versions ">=1.3.0 <1.4.0" --reason "malicious release"
sluis admin unexclude npm left-pad --versions ">=1.3.0 <1.4.0"
sluis admin exclusions

sluis admin allow-name npm crossenv --reason "our own fork"     # [[allow_name]]
sluis admin unallow-name npm crossenv
sluis admin allowed-names

sluis admin allow-source tool "git+https://example.com/tool#abc" --reason "pinned and reviewed"
sluis admin unallow-source tool "git+https://example.com/tool#abc"
sluis admin allowed-sources

sluis admin allow-git Lab271 --reason "our own repositories"
sluis admin deny-git evil --repo tool --reason "known bad"
sluis admin pending-git                                         # repositories held in quarantine
sluis admin allow-git stranger --repo tool --reason "reviewed"  # release one repository
sluis admin unallow-git stranger --repo tool                    # revoke that release
sluis admin unallow-git Lab271
sluis admin undeny-git evil --repo tool
sluis admin allowed-git
sluis admin denied-git                                          # git owners (ADR-0032)
```

`--reason` is required: it is what every refusal shows. The date is today's.
`unexclude` takes the range exactly as it was excluded, and `unallow-source`
takes the source exactly as it was allowed. Every command takes
`--policy FILE`; commit the file to git afterwards.

With no policy file the defaults apply: a 3-day delay, no exclusions, no
allowlist, and CVEs and withdrawn versions warn only. An OSV `MAL-` (malware)
advisory always fails an audit; no key turns that off.

Unknown keys and tables are errors, so a typo never silently disables a rule.
The file is a small TOML subset: `key = value` lines, `[[table]]` and
`[table]` sections, strings (`"…"`, with `\"` and `\\` only), whole numbers and `YYYY-MM-DD` dates.
Comments start with `#`.

## Top-level keys

| Key | Value | Default |
|---|---|---|
| `delay_days` | Whole days, 0 to 3650. A version younger than this fails. | `3` |
| `cve_threshold` | `"low"`, `"medium"`, `"high"` or `"critical"`. An advisory at or above it fails. | absent: advisories warn only |
| `on_yanked` | `"warn"` or `"fail"`: what happens to a locked version the registry has withdrawn (cargo: yanked; npm: unpublished, so no longer in the packument). | `"warn"` |
| `informational` | `"warn"` or `"block"`: what an informational advisory (`unmaintained`, `notice`) does. `block` refuses the version and fails the audit; there is no `hold`, since a notice never stops holding. | `"warn"` |
| `typosquat_distance` | `0`, `1` or `2`: how many edits from one of the 5000 most downloaded names of its registry make a name a look-alike; `0` turns the check off. The server holds a look-alike, the audit fails it. | `1` |
| `sdists` | `"allow"` or `"refuse"`. A PyPI sdist builds from source on install, running its build backend. Refused, the server blocks sdists and serves pages with wheels only, so uv and pip pick a wheel. Either way the record says which files build. | `"allow"` |
| `pth_files` | `"allow"` or `"refuse"`. A wheel's top-level `.pth` file runs at every interpreter start (the LiteLLM case). Refused, the server blocks such wheels. Either way the record names the `.pth` files. | `"allow"` |

## `[[exclude]]`: packages that must not be used

| Key | Value |
|---|---|
| `registry` | Required. `"cargo"`, `"npm"`, `"pypi"` or `"go"`. |
| `name` | Required. |
| `versions` | Optional. The excluded versions in the registry's own range syntax; absent means every version. |
| `reason` | Required. Shown in the audit's one-line failure. |
| `date` | Required. When it was excluded, `YYYY-MM-DD`. |

Version ranges follow each ecosystem: cargo requirements are comma-separated
(`">=0.2, <0.5"`, `"^1.2"`); npm ranges are space-separated with `||` between
alternatives (`">=1.3.0 <1.4.0 || 2.x"`). The policy checks a range's shape;
the audit does the matching.

## `[[allow_source]]`: non-registry sources that are allowed

A locked package fetched from outside the registry (a cargo `git+` source, an
npm git URL or `file:` path) bypasses every registry, and therefore sluis.
The audit flags it unless it is listed here.

Which checks read it:

| Check | Reads `[[allow_source]]` | Leaves out the repository's own packages |
|---|---|---|
| `sluis audit` (with or without `--server`) | yes, by name and source | yes, from the lockfile |
| `sluis sbom check` | yes, by name only: a package URL carries no source; the server's policy, or `--policy FILE` | with the working directory's `Cargo.lock` or `package-lock.json`, or `--lockfile FILE` |
| the gate (proxy and server) | no: it sees registry requests only | not applicable |

`sluis sbom check` reports a listed package as `allowed by policy`. The
server judges it with its own policy; `--policy FILE` judges by a local file
instead and does not ask the server about it.

| Key | Value |
|---|---|
| `name` | Required. The package name. |
| `source` | Required. The source as the lockfile records it, for example `"git+https://github.com/mvl-lang/mvl-rust"`. |
| `reason` | Required. Why it is acceptable. |

The repository's own packages need no entry: a cargo package without a source
whose `Cargo.toml` is under the lockfile's directory (a workspace member, or
another crate in the tree), and an npm workspace package (`link`, a relative
`resolved` that stays inside). They are not dependencies, so the audit leaves
them out. A path or link that leaves the lockfile's directory
(`path = "../elsewhere"`) is a non-registry source like any other: list it
here with source `"path"` for cargo, or the `resolved` path for npm.

## `[[allow_git]]` and `[[deny_git]]`: which git repositories a cargo dependency may come from

ADR-0032. A cargo `git+` dependency is judged by its repository's owner, not
by package name. The URL is normalised first (case, a trailing `.git` or
slash, a `?rev=` or `#commit` suffix, a doubled slash), so spelling cannot get
round the list. Only `https://HOST/OWNER/REPO` is a repository: a URL with a
userinfo, a port, another scheme or a different path depth is denied.

| Table | Key | Value |
|---|---|---|
| `[[allow_git]]` | `owner` | Required. A repository owner, served without a prompt. |
| | `repo` | Optional. Release one repository of the owner from quarantine; without it, all of them. |
| | `host` | Optional. A bare host name, default `github.com`. |
| | `reason` | Required. Why the owner or repository is trusted. |
| `[[deny_git]]` | `owner` | Required. The owner to refuse. |
| | `repo` | Optional. One repository of the owner; without it, all of them. |
| | `host`, `reason` | As above. |

A deny wins over an allow. A repository whose owner is on neither list is
quarantined until an administrator releases it. No policy means every git
source is quarantined.

**Quarantine and release (#456).** Quarantine holds the request, not contents:
an unknown repository is never cloned. Its first attempt is written to
`<data>/git/pending.txt` (once per repository, whatever the URL spelling) and
answered `403` with the command that releases it. `sluis admin pending-git`
and the "Git repositories in quarantine" table of the admin page list what is
waiting. A release is an `[[allow_git]]` entry with a `repo`
(`sluis admin allow-git OWNER --repo NAME --reason TEXT`, or the Release
button); the first fetch afterwards clones it. Removing that entry
(`unallow-git OWNER --repo NAME`, or Remove) holds the repository again, and a
`[[deny_git]]` entry wins over a release. Attempts are logged as
`class=security` (`git-quarantined`, `git-denied`); releases and revocations
are policy edits, recorded in the admin audit log.

### Pointing cargo at it

Cargo replaces a git source per URL, so there is no block per owner.
`sluis setup --lockfile Cargo.lock` (repeatable) reads the git dependencies
of a lockfile and writes, into cargo's `config.toml`, a `[source.git-…]` block
for each repository, replaced by a `[source.sluis-git-…]` block on the data
plane (`http://127.0.0.1:7271/git/HOST/OWNER/REPO`). `sluis setup --undo`
takes the blocks out again. Run setup again when a new git dependency appears.

### How the gate enforces it

The data plane serves a repository at `/git/HOST/OWNER/REPO/`: `GET
info/refs?service=git-upload-pack` and the one `POST git-upload-pack` (ADR-0008,
amended). An allowed repository is mirrored on first use into
`<data>/git/HOST/OWNER/REPO.git` and refreshed on every ref advertisement; a
fetch is answered from the mirror by `git upload-pack`. A denied or unlisted
owner gets a `403` and is never cloned; the refusal is logged as a security
event (`git-denied`, `git-quarantined`). The `git` binary must be on the
server's `PATH`.

`git-origin` in `server.toml` sets where mirrors come from. The default is
`https://`, so `github.com/owner/repo` is cloned from
`https://github.com/owner/repo`. Point it at a directory to serve from local
repositories, as the tests do:

```toml
git-origin = "/srv/git-origins/"
```

## `[[audit_skip]]`: directories the audit leaves out

`sluis audit` finds every lockfile under the directory it is given. A
repository that keeps lockfiles on purpose where they are not dependencies,
such as test fixtures that are tampered with to test the audit, or spikes
locked long ago, lists them here. The audit then neither reads nor counts
them.

```toml
[[audit_skip]]
path = "tests/fixtures"
reason = "test fixtures, some tampered on purpose"
```

| Key | Meaning |
|---|---|
| `path` | Required. A directory relative to the audited root, `/`-separated, no `..`. It leaves out every lockfile below it, and only there: `crates/x/tests/fixtures` is not `tests/fixtures`. |
| `reason` | Required. |

Only the audit reads it. The server ignores it, and a lockfile named on the
command line is audited whatever this says.

A terminal gets the report grouped: failures first, each package once with
its findings under it, in colour. A pipe, a file or `NO_COLOR` gets the plain
one-line-per-finding report, which does not change.

## Example

See `tests/fixtures/policy/sluis-policy.toml`.
