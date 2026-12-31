# `sluis audit --format json`

One JSON object and a newline, on standard output. The exit code is the same
as for text output: 0 passed, 1 a finding fails the policy, 2 the audit
couldn't run (then nothing is printed to standard output, and the reason is on
standard error).

```json
{
  "schema": 1,
  "result": "fail",
  "packages": 214,
  "lockfiles": 2,
  "policy": { "delay_days": 3 },
  "findings": [
    {
      "rule": "delay",
      "registry": "cargo",
      "package": "cfg-if",
      "version": "1.0.0",
      "fails": true,
      "detail": "published 1h ago; the policy delay is 3d",
      "advice": "pin the previous version, or wait until the delay has passed",
      "lockfiles": ["Cargo.lock"]
    }
  ],
  "images": [
    { "file": "deploy/app.yaml", "line": 12, "image": "ghcr.io/acme/app:1.2" }
  ],
  "newer": [
    {
      "rule": "newer-version",
      "registry": "cargo",
      "package": "libsqlite3-sys",
      "version": "0.38.2",
      "fails": false,
      "detail": "0.41.0",
      "advice": "move to it when your requirements allow"
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `schema` | The schema version, `1`. A change that removes or renames a field raises it. |
| `result` | `"ok"` if no finding has `fails: true`, else `"fail"`. |
| `packages` | Distinct registry, name and version across all lockfiles. |
| `lockfiles` | How many lockfiles were read. |
| `policy.delay_days` | The delay in force. |
| `findings` | Every finding, failing or not, **sorted** by package, version, registry and rule, so two runs over the same input print the same bytes. |
| `images` | Container images referenced without a digest (`FROM` in Dockerfiles and Containerfiles, `image:` in compose files and Kubernetes manifests), sorted by file and line. Reported, never failing: a tag can move to other bytes; pin it as `image@sha256:…`. |
| `newer` | Locked versions the registry lists a newer version for, sorted. Each has the fields of a finding: `version` is what is locked, and `detail` is the newest version listed above it. It is the newest that is neither yanked or deprecated nor a pre-release. Read through sluis, a version the policy withholds is not listed. They are never among `findings` and never fail the audit. |

## A finding

| Field | Meaning |
|---|---|
| `rule` | Which check: see below. |
| `registry` | `"cargo"`, `"npm"` or `"pypi"`. |
| `package`, `version` | What was locked. |
| `fails` | Whether it fails the audit under the policy. |
| `detail` | What was found, in one sentence. |
| `kind` | Only on an informational `advisory`: `unmaintained`, `notice` or `unsound`. Absent for a vulnerability. |
| `advice` | What to do about it. |
| `lockfiles` | The lockfiles that lock this package, as the paths the audit read, sorted by discovery order. Empty for a finding about no one package (a lockfile note, a server-side record). |

Rules:

| `rule` | Fails when |
|---|---|
| `source` | A package comes from outside the registry (cargo path, npm git or `file:`, PyPI git, URL, path or the project itself, such as `uv.lock`'s `virtual+.`) and the policy has no `[[allow_source]]` for it. |
| `git-denied`, `git-unlisted`, `git-unpinned` | A cargo `git+` source: its owner is on `[[deny_git]]`, or on neither git list (so sluis does not serve it), or the lockfile pins no full commit. The finding names the repository and commit. An allowed owner with a pinned commit is clean; an `[[allow_source]]` entry still wins. |
| `excluded` | The package and version are on the policy's `[[exclude]]` list. |
| `dependency-confusion` | A name in an internal namespace (`[[internal]]`) is locked against another registry than its internal one. |
| `typosquat` | The name is within `typosquat_distance` of one of the most downloaded names of its registry, and not allowed by `[[allow_name]]`. |
| `malware` | OSV has a `MAL-` advisory for it. Always. |
| `advisory` | OSV has another advisory at or above `cve_threshold`; otherwise it is reported with `fails: false`. With a threshold set, an advisory of unknown severity fails; with none, it is reported. An informational advisory (`unmaintained`, `notice`) is reported, and fails only under `informational = "block"`. `sluis audit --informational KIND|all` prints only these findings (same format). |
| `delay` | It was published less than `delay_days` ago, or, for a fix that `[security_fixes]` lets through early, less than its `delay_hours` ago. |
| `security-fix` | Never: it is younger than the delay, but it fixes an advisory and has waited the hours `[security_fixes]` asks (offline data only). Reported with `fails: false`. |
| `hash` | The lockfile's hash differs from the registry's. |
| `missing` | The registry has no package by that name. |
| `no-lock-hash` | A registry entry has no hash in the lockfile, so nothing can be cross-checked. A yarn berry entry is reported with `fails: false`: its format records yarn's own checksum, not the registry's. |
| `recalled`, `blocked` | Server mode: the sluis server recalled or blocked it (the detail gives the reason and the snapshot). |
| `held` | Server mode: the sluis server holds it in quarantine (too young, advisories not yet checked, a look-alike). |
| `unknown` | Server mode: the sluis server never saw it; it was resolved without sluis. |
| `hash` (server mode) | The lockfile's hash differs from the one the sluis server released. |
| `yanked` | The registry yanked it, or no longer lists it, and the policy says `on_yanked = "fail"`. |
| `no-publish-time`, `no-registry-hash`, `not-checked` | Never: the registry gave no publish time or hash, or the package is from a registry the audit doesn't ask. Reported so nothing is skipped silently. |

Withdrawn OSV advisories are dropped, not reported.

## What each mode sends

With `--server`, the audit asks only the sluis server: its signed snapshot
(verified first), and the release state of each locked package. Nothing goes
to OSV or the registries, and the local checks (sources, dependency
confusion, look-alikes) still run.

Online (the default), the audit sends every locked registry name and version
to api.osv.dev, and asks the registries about each package. With `--offline`
it reads the bulk data fetched earlier by `sluis audit update-db`, and sends
nothing to OSV; it still asks the registries for publish times and hashes.
