# sluis audit in CI

`sluis audit` checks every locked name, version and hash before the build runs,
so a dependency bot's bump to something published an hour ago, a package on
your exclusion list, a malware advisory or a tampered lockfile fails the pull
request, not the release. It needs no sluis server, no cache and no proxy. Put
it in **the first job**, and make every other job wait for it.

sluis's own CI no longer runs this job (it gates on cargo-deny and cargo-vet);
`sluis-policy.toml` is kept as a policy example.

## The policy

Keep `sluis-policy.toml` in the repository, so a change to the rules is
reviewed like any other change. See [policy.md](policy.md). With no file the
defaults apply: a 3-day delay, no exclusions, `MAL-` advisories fail, other
advisories are reported only.

## GitHub Actions

Pin every action by full commit SHA, never by tag (a tag can be moved), and
check the sluis binary against a digest you wrote down when you reviewed the
release.

```yaml
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: Install sluis, verified by digest
        env:
          SLUIS_VERSION: "<version>"        # a release you have reviewed
          SLUIS_SHA256: "<sha256 of the release tarball>"
        run: |
          curl -fsSL -o sluis.tar.gz \
            "https://<release host>/sluis-${SLUIS_VERSION}-x86_64-unknown-linux-gnu.tar.gz"
          echo "${SLUIS_SHA256}  sluis.tar.gz" | sha256sum -c -
          tar -xzf sluis.tar.gz sluis
      - run: ./sluis audit --standalone

  build:
    needs: audit          # nothing else runs until the audit passes
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - run: cargo build --locked
```

sluis has no published releases yet, so the placeholders above are not
filled in. Until then build it from source, as sluis's own CI does: that
fetches the dependencies the audit is about to check, so the audit protects
the jobs after it, not its own build.

## Forgejo Actions

The same, in `.forgejo/workflows/audit.yml`. Forgejo runs GitHub-style
workflows; use the action mirror your instance provides and pin it by SHA
too.

```yaml
on: [pull_request, push]

jobs:
  audit:
    runs-on: docker
    steps:
      - uses: <your mirror of actions/checkout>@<full commit SHA>
      - name: Install sluis, verified by digest
        run: |
          curl -fsSL -o sluis.tar.gz "<release URL>"
          echo "<sha256>  sluis.tar.gz" | sha256sum -c -
          tar -xzf sluis.tar.gz sluis
      - run: ./sluis audit --standalone

  build:
    needs: audit
    runs-on: docker
    steps:
      - uses: <your mirror of actions/checkout>@<full commit SHA>
      - run: make build
```

## Against a sluis server

`sluis audit --server URL` asks the organization's sluis server instead of the
registries and OSV: it verifies the server's signed snapshot, then asks the
release state of every locked version. It fails on anything the server
recalled, blocked or holds, a version it never saw (resolved without sluis,
by a dependency bot say), and a locked hash that differs from the one it
released. The checks that need only the lockfile (sources, dependency
confusion, look-alikes) still run. Against a remote server it is
`--server https://HOST:7272` over mTLS, with a client certificate
([mtls.md](mtls.md)); `http://` is for a server on the same machine, where it
presents the token. The server's key is pinned with `--server-key`,
else on first use.

A job that starts `sluis server` and `sluis proxy`, resolves `Cargo.lock`
through them into an empty cargo home, then audits:

```yaml
  audit-server:
    needs: audit
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - run: |                     # install sluis as above
          ./sluis server > server.log 2>&1 &
          ./sluis proxy --server http://127.0.0.1:7272 > proxy.log 2>&1 &
      - env:
          CARGO_HOME: ${{ runner.temp }}/cargo-home
        run: |
          ./sluis setup
          cargo fetch --locked
      - run: ./sluis audit --server http://127.0.0.1:7272 Cargo.lock
```

In CI, install from the lockfile, never re-resolve: `npm ci` and
`cargo fetch --locked` (or `cargo build --locked`) fetch exactly what the
lockfile records, which is what the audit checked, and send fewer requests.

### Python

The same job for a uv project resolves the lock through sluis, then audits
it. A `uv.lock` names the index it was written through (ADR-0014), and sluis
in the job listens on the default port 7271, so one lockfile installs on a
laptop and in CI:

```yaml
      - run: |
          ./sluis setup
          uv sync --frozen
      - run: ./sluis audit --server http://127.0.0.1:7272 uv.lock
```

`sluis audit` reads `uv.lock`, `pylock.toml` and a `requirements.txt` that
pins by hash, and judges them by name, version and file hash, never by URL:
a dependency bot that rewrites a lock's URLs back to pypi.org changes nothing
the audit sees. Standalone, it checks each version's upload time and every
locked file hash against PyPI's page. A uv project's own root package is a
non-registry source like a cargo workspace member; allow it once:

```toml
[[allow_source]]
name = "my-project"
source = "virtual+."
reason = "the project itself"
```

For a container build that runs without sluis, install from the portable
form (`uv export --format requirements-txt`, pinned by hash) and audit that.

### Go

The same job for a Go project. `go.sum` records contents hashes and no URL,
so it is portable: it names neither sluis nor its address, and the lock
written on a laptop is the one CI audits. `sluis setup` writes
`GOPROXY=http://127.0.0.1:7271/go` to go's env file, with no token in it, so
a public CI log may print `go env`. The job's own sluis still makes a token,
which its proxy presents to the server in the job over plain HTTP; it is in
none of the settings `sluis setup` writes:

```yaml
      - run: |
          ./sluis setup
          go mod download
      - run: ./sluis audit --server http://127.0.0.1:7272 go.sum go.mod
```

`sluis audit` reads `go.sum` (the hash of each module's zip and of its
`go.mod`) and the `replace` directives of `go.mod`. Against a server, every
module version must be released by the gate, not recalled, and have the hash
the lock pins. Standalone, it reads the checksum database's record of each
version, proves it (the tree head's signature, the record's inclusion in the
signed tree, and consistency with the last head it saw), and fails on a hash
that differs or a version the database never saw. It does not judge Go's
delay: the publish time is the time index.golang.org first served a version,
which only a sluis that follows the feed knows, so use `--server` for that. A
`replace` to a local path or another module is flagged unless the policy
allows that source; a vendored project (`vendor/modules.txt`) is noted, and
`vendor/` is not searched.

```toml
[[allow_source]]
name = "example.com/m"
source = "replaced by a local path, ../m"
reason = "developed next door"
```

sluis's own CI runs the real-`go` suite (`tests/integration/go.rs`) in the
`test` job with the Go the runner has.

The same job in Forgejo Actions differs only in `runs-on` and the checkout
action's mirror, pinned by SHA, as above.

## Seeing the blockers before an install

`sluis preflight` reads a project's lockfiles (the ones `sluis prefetch`
reads) and asks the server about every locked registry package, so a
recalled, blocked or held version shows up before the install stops on it:

```sh
sluis preflight . --server https://sluis.example:7272 \
  --server-ca server-ca.pem --client-cert client.pem --client-key client.key
```

It prints one line per package the server withholds (`FAIL cargo:NAME@VER
recalled: REASON`) and per package it has no record of (`new`: held when it
is first fetched), then a summary. Exit 1 when something is withheld, 0
otherwise, 2 when it couldn't run. `--purl PURL` (repeatable) asks about named
versions instead of a lockfile. It changes nothing on the server: it only
`GET`s the review route, over mTLS, like `sluis sbom check` below. A version
that is `new` can be fetched and vetted from `/admin` (see
[admin-actions](admin-actions.md)).

## Reviewing an SBOM

`sluis audit` judges lockfiles; `sluis sbom check` judges what a build
actually contains, from its SBOM (CycloneDX or SPDX JSON, as Syft or cdxgen
write it), against the sluis server:

```sh
syft dir:. -o cyclonedx-json > sbom.json
sluis sbom check sbom.json --server https://sluis.example:7272 \
  --server-ca server-ca.pem --client-cert client.pem --client-key client.key
```

Per component it says whether it came through sluis, its state on the
server and why, when it was first seen, the advisories that applied when it
was first fetched and those that apply now, and how many users were served
it. It fails (exit 1) on a component that is recalled, blocked, never came
through sluis, or has a malware advisory now; a held version, a CVE (marked
when it is new since the first fetch) and a package type sluis doesn't serve
(Maven, Debian, …) are warnings. A package from outside the registry that the policy's `[[allow_source]]` lists is reported as `allowed by policy`, as an `info` line (not a warning, hidden by `-q`; the JSON gives each finding a `level`). A component with a `vcs_url` qualifier (or a `pkg:github/` URL) is judged by its owner under `[[allow_git]]` and `[[deny_git]]` and its commit. The server judges both with its own policy, the one that decides what builds can fetch (the match for a source is by name, as a package URL has no source). A server from before this (#413) is refused with a message asking to upgrade it. `--policy FILE` judges them by a local file instead, for use without the server's policy. The repository's own packages, such as a cargo workspace member, are no dependencies and are left out by the lockfile: the `Cargo.lock` and `package-lock.json` of the working directory, or `--lockfile FILE` (repeatable) in place of them. With no lockfile at all they fail as "never came through sluis". `--format json` gives the server's answer
whole. It reads the SBOM on your machine and asks the server's gate about its components with `GET`s (the data plane, so any client the gate accepts can do it). It always uses mTLS: the certificate is the credential, and the flags default to the files `sluis audit --server` uses. The gate answers at most 4 reviews at once and 25 components per request; the command asks in batches and says so if the server is busy. It needs `sluis server`, not `sluis dev`.

## What a failure means

Each failure is one line: the package, the rule, why, and what to do.

| Line starts | What happened | What to do |
|---|---|---|
| `FAIL … delay` | A locked version was published less than the policy's delay ago. Usually a dependency bot's pull request. | Wait, or pin the previous version. Do not lower the delay to get the PR through. |
| `FAIL … malware` | OSV has a malware advisory for it. | Remove it. Treat anything that installed or ran it (a laptop, a CI runner) as compromised and rotate its secrets. |
| `FAIL … advisory` | An OSV advisory at or above `cve_threshold`. | Upgrade to a fixed version. |
| `FAIL … hash` | The lockfile's hash differs from the registry's. | The lockfile was altered, or the registry diverged. Regenerate it from a trusted checkout and find out who changed it. |
| `FAIL … excluded` | The package is on the policy's exclusion list. | Move to a version outside the excluded range, or remove it. |
| `FAIL … source` | A package comes from a path, a URL or another off-registry source, so no registry check applies. | Use the registry release, or allowlist it in `[[allow_source]]` with a reason. |
| `FAIL … git-unlisted`, `git-denied`, `git-unpinned` | A git dependency whose owner the git policy does not allow, refuses, or whose commit is not pinned in full. The line names the repository and commit. | `sluis admin allow-git <owner>`, pin `rev = "..."` and regenerate the lockfile, or allowlist it in `[[allow_source]]`. |
| `FAIL … recalled`, `blocked`, `held` | Server mode: the sluis server recalled, blocked or holds it; the detail says why. | Move to a version the server releases. See [onboarding.md](onboarding.md) for each reason. |
| `FAIL … unknown` | Server mode: the server never saw it, so nothing checked it before it was locked. | Resolve it through sluis (`sluis setup`) and commit the lockfile that gives. |
| `warn image …` | A container image referenced without a digest: a tag can move. | Pin it as `image@sha256:…`. |
| `warn …` | Something worth knowing that doesn't fail the audit. | Read it; usually nothing to do. |

The exit code tells a failing audit from a broken one: `1` means findings, `2`
means the audit couldn't run (the network, an unreadable lockfile or policy),
and CI should treat both as red.

## Keeping the dependency list private

By default the audit sends every locked name and version to api.osv.dev. To
keep the list on your side, run the audit with `--offline`, which reads OSV's
bulk data instead. A scheduled job refreshes that data and caches it:

```yaml
on:
  schedule:
    - cron: "17 3 * * *"

jobs:
  refresh-osv:
    runs-on: ubuntu-latest
    steps:
      - run: ./sluis audit update-db          # install sluis as above
      - uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v4
        with:
          path: ~/.cache/sluis/osv
          key: osv-${{ github.run_id }}
```

and the audit job restores the newest `osv-` cache before running:

```yaml
      - uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v4
        with:
          path: ~/.cache/sluis/osv
          key: osv-none
          restore-keys: osv-
      - run: ./sluis audit --standalone --offline
```

An audit with `--offline` and no data fails (exit 2) rather than pass. The
audit still asks the registries for publish times and hashes; only the
dependency list stays out of OSV's hands. The npm data is about 220 MB, so
cache it rather than fetch it on every run.
