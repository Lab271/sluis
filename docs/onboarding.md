# Getting started with sluis

sluis sits between your package managers and the public registries. cargo, npm,
uv, pip and go resolve through it; it checks every artifact before you get it (the hash
the registry publishes, advisories, a delay for new versions, the exclusion
list, look-alike names) and keeps what you use. Your lockfile records each
artifact's hash, so every later install, in CI or on another machine, gets
exactly those bytes.

## 1. Install

With Homebrew (macOS and Linux):

```sh
brew tap lab271/sluis
brew install sluis
sluis version
```

(`brew install lab271/sluis/sluis` does both steps at once.) To build the head
of main from source instead, `brew install --HEAD sluis-source`; it conflicts
with `sluis`, so pick one.

On macOS, `sluis-bar install` keeps `sluis proxy` running in the background
(below); on Linux, `brew services start sluis` does. Enroll first with `sluis
login`. Or build it from a checkout you trust:

```sh
cargo install --locked --path .
sluis version
```

### Run it as a service on macOS, with a menu bar icon

The service runs `sluis proxy` with no arguments. Without `--server` or
`--offline`, `sluis proxy` on an enrolled machine uses the server it enrolled
with: the host of the control URL in the invitation (see `sluis status`), on the
gate port 7272, the default. A server whose gate listens elsewhere needs
`--server URL`: set it in the menu bar icon's Log in… dialog (below), or run
`sluis proxy --server URL` by hand instead. A machine that is not enrolled still
fails with "--server URL is required", so the service stays off until you log in.

```sh
brew install lab271/sluis/sluis
sluis login --code 'sluis-invite:...'     # once
sluis-bar install
```

`sluis-bar install` (a Swift program that comes with the formula, built from
`packaging/macos/SluisBar`; it is not part of the `sluis` binary: sluis starts
no other programs) does the rest:

- writes two launchd agents in `~/Library/LaunchAgents`: the proxy, `io.lab271.sluis`, and the menu bar icon, `io.lab271.sluis-bar`. Both start at login; launchd restarts the proxy if it stops;
- runs `sluis setup` to point cargo, npm, uv, pip and go at the proxy, once you are enrolled;
- starts both. Without a login yet, the proxy stays off (launchd would restart a failing proxy forever) and the icon says "not enrolled";
- stops `brew services` for `sluis` if it runs, and removes the plugin the old `sluis-menubar` wrote into SwiftBar. SwiftBar itself stays.

It is safe to run again: nothing changes twice. `--no-setup` leaves the package
managers alone, `--no-bar` installs the service without the icon, and
`--dry-run` prints what would change and changes nothing. Stop any proxy you
started by hand first: both want port 7271.

The commands, in a terminal or from the icon:

| Command | Menu | Does |
|---|---|---|
| `sluis-bar install` | Install service | the steps above |
| `sluis-bar uninstall` | Uninstall service… | stops the proxy, removes both agents and the icon, runs `sluis setup --undo` (`--keep-setup` skips that) |
| `sluis-bar start`, `stop`, `restart` | Start, Stop, Restart | the proxy; `stop` keeps it off across logins until `start` |
| `sluis-bar status` | the menu's header | whether the proxy runs, `sluis status` (certificate expiry), and the server |
| | Log in… | enrolls with an invitation (below) |
| | Open the log | the text log |
| `sluis-bar renew` | Renew certificate | `sluis renew` now, then restarts a running proxy so it uses the new certificate |
| `sluis-bar version` | the greyed line above Quit | the version of `sluis-bar` (also `--version`, `-V`); after `brew upgrade`, a running icon shows the old one until it restarts |

The icon is the sluis favicon (`docs/favicon.svg`: a canal lock, two water levels
and a gate), in colour while the proxy runs and in greys when it does not. The
first line of the menu says so too, in green ("running") or red ("not running").

**Log in…** asks for the invitation, `sluis-invite:URL#FINGERPRINT:SECRET`, and
shows the server it derives from it: the control URL's host with the port
changed from the control port 7273 to the gate port 7272. Change it only if your
gate listens elsewhere; a server that differs from the derived one is written
into the proxy's launchd agent as `--server`. Then it runs `sluis login`,
`sluis setup` and starts the proxy.

Two logs, and they are different things:

| What | Where | For |
|---|---|---|
| Text log (the `ts=… level=…` lines) | `~/Library/Logs/sluis/proxy.log` | `tail -f`; launchd needs a fixed path |
| Log tables (`served`, `upstream`, `decisions`) | `$XDG_STATE_HOME/sluis/log`, by default `~/.local/state/sluis/log` | queries ([logs.md](logs.md)) |

Nothing rotates the text log; add a `newsyslog` rule if it grows.

`sluis-bar` is not code-signed. Homebrew installs it without the quarantine
flag, so macOS runs it; a copy you download in a browser needs
`xattr -d com.apple.quarantine sluis-bar` first.

## 2. Point cargo, npm, uv, pip and go at sluis

On your own machine, `sluis dev` runs everything in one process:

```sh
sluis dev &            # listens on 127.0.0.1:7271
sluis setup            # edits ~/.cargo/config.toml, your npmrc, uv.toml, pip.conf and go's env file
```

In front of a team's sluis server, run the proxy instead:

```sh
sluis proxy --server https://sluis.example.org:7272 --server-key <the server's key> &
sluis setup
```

The easiest way in: whoever runs the server gives you an invitation, and
`sluis login --code 'sluis-invite:...'` stores everything below, the server's
key included ([enrollment.md](enrollment.md), which also covers cleaning up; [mtls.md](mtls.md#enrollment-by-invitation) has the CA side); skip the rest of
this paragraph, and `--server-key`. To skip the separate login too, start the
proxy with `--enroll-token -` (token on stdin) or `--enroll-token env`
(`$SLUIS_INVITE`): it enrolls, then serves.

Otherwise, the proxy reaches the server over mTLS. Whoever runs the server gives you
three files for `~/.local/share/sluis`: `server-ca.pem`, and `client.pem` for
the key you made yourself, `client.key` (see [mtls.md](mtls.md#3-each-machine)).
Ask them for the server's key too (`cat $XDG_DATA_HOME/sluis/keys/server.pub`
on the server). Without `--server-key` the proxy trusts the key it sees first
and refuses any other afterwards.

`sluis setup` records what it changed; `sluis setup --undo` puts every file
back byte for byte. It edits the config each tool itself reads: with
`NPM_CONFIG_USERCONFIG`, `UV_CONFIG_FILE` or `PIP_CONFIG_FILE` set, those are
the files it edits (pip on macOS reads `~/.config/pip/pip.conf`, not
`XDG_CONFIG_HOME`). go's env file is the one `go env GOENV` names, or
`~/Library/Application Support/go/env` on macOS and `$XDG_CONFIG_HOME/go/env`
elsewhere. The files for npm, uv, pip and go hold your sluis token, so they
are user-only.

Check it works:

```sh
cargo fetch --locked
npm ci
uv sync --frozen        # or: pip install -r requirements.txt
go mod download
```

**Go and the token.** go sends no credentials to a plain-HTTP URL, so the
token is part of the `GOPROXY` URL's path: `sluis setup` writes
`GOPROXY=http://127.0.0.1:7271/go/<token>`, with no `,direct` after it (a 404
would otherwise send go to the module's own host, around sluis). go prints
that URL in its own error output, which is why go's env file is user-only: keep
it out of CI logs that are public. sluis serves the checksum database too
(`/sumdb/sum.golang.org/…`), so go never contacts sum.golang.org, and checks
every module against it itself. `go.sum` records contents hashes and no URL,
so it is portable: it names neither sluis nor the token.

Three things send modules around sluis, and `sluis setup` warns about each:
`GOPRIVATE` and `GONOPROXY` (modules matching them are fetched directly) and
`GONOSUMDB` or a `GOSUMDB` other than sum.golang.org (they are not checked
against the checksum database). A `GOPROXY` set in your environment overrides
go's env file. A `replace` in `go.mod` to a local path or a fork also bypasses
every registry, and `sluis audit` flags it.

**Internal Go modules.** A module path in one of the policy's internal
namespaces comes from your internal registry only, and sluis never asks the
public proxy or checksum database about it. No database has a hash for it, so
sluis keeps the hash of the first fetch in the module's record and refuses a
later fetch of that version that differs. Tell go not to look the module up in
the public database: `go env -w GONOSUMDB=corp.example/*` (not `GOPRIVATE`,
which also sends go around sluis). Commit `go.sum`: it is the second check,
and `sluis prefetch` and `sluis audit --server` compare it with what the server
holds.

**Python and the port.** PyPI has no way to keep a lockfile free of the index
it was resolved through, so a `uv.lock` written through sluis names
`http://127.0.0.1:7271/pypi/simple` (the token is not written to it). Keep sluis
on its default port, 7271, on every machine and in CI, so that one lockfile
installs everywhere; `sluis setup --port N` warns when you don't. For builds
that run without sluis, such as a container build, export the portable form:
`uv export --format requirements-txt` pins names, versions and hashes, and no
URLs. `pylock.toml` records file URLs on files.pythonhosted.org that pip
fetches directly, so sluis audits it but cannot gate its installs.

## 3. Every day

Install from the lockfile:

- **`npm ci`**, not `npm install`, and **`cargo build --locked`** or
  **`cargo fetch --locked`**. They resolve nothing: they fetch exactly what
  the lockfile records, which is what sluis and your CI checked. They also
  ask sluis for less (no resolution), so they are faster through it.
- Add or upgrade a dependency as usual (`cargo add`, `npm install foo`):
  resolution goes through sluis too, and the lockfile it writes is portable:
  it names the public registries, not sluis's address.
- `npm audit` works, answered by sluis from its own advisory data; your
  dependency list doesn't go to the public registry.
- **`uv sync --frozen`** and **`pip install --require-hashes -r requirements.txt`**
  for Python. Both fetch exactly the files the lock pins by hash.
- **`go build`** and **`go mod download`** with a committed `go.sum`: go checks
  each module against `go.sum`, and sluis checks it against the checksum
  database before it serves it. A version released less than the delay ago is
  left out of `go list -m -versions` and of `@latest`, so go resolves the
  version before.

## 4. When sluis refuses

Every refusal is one message that says what and why; cargo and npm print it.
The same checks run in CI with `sluis audit` (see [ci.md](ci.md)).

### Held: not yet, or not without a person

`… is quarantined and is not served: …`, HTTP 403. The artifact is kept on the
server and released when the reason goes away.

| The reason says | What it means | What to do |
|---|---|---|
| `published …, younger than the N-day delay; it is released from …` | The version is newer than the policy's delay. Most malicious releases are found and pulled within days. | Use the previous version, or wait until the date it names. Metadata sluis serves already leaves it out, so a fresh resolution picks the previous one. |
| `first seen by this sluis server …, younger than the N-day delay` | The registry gives no publish time, so the delay counts from when sluis first saw it. For Go this also holds for the first minutes after sluis starts, while it reads index.golang.org's feed of when each version was first served. | As above; for Go, retry in a few minutes. |
| `its advisories can't be checked: …` | The server has no current OSV data, so it can't tell whether the version is known malware. | Nothing on your side: tell whoever runs the server. It releases on its own once the data is there. |
| `it runs code at interpreter start (….pth), and the policy refuses .pth files` or `it builds from source on install, and the policy refuses sdists` | A wheel with a top-level `.pth` file runs code every time Python starts; an sdist runs its build backend at install. The policy refuses them. | Use a wheel (for sdists, pages then list wheels only), or another version. |
| `… looks like the popular … (1 edit away)` | The name is one edit from a much more popular package: the most common way malware gets installed. | Check you meant this package and not the popular one. If you did, ask for an `[[allow_name]]` in the policy. |
| `integrity mismatch: …` or `its record can't be trusted` | The bytes didn't match what the registry publishes, or the server's record of them was altered. | Tell whoever runs the server: this is an incident, not a mistake on your side. |

### Blocked or recalled: never served

`… is blocked …` or `… is recalled …`, HTTP 403. Kept, never served.

| The reason says | What it means | What to do |
|---|---|---|
| `on the exclusion list since …: …` | The security team excluded the package or these versions. | Move to a version outside the excluded range, or remove the package. |
| `OSV advisory MAL-… (malware): …` | Known malware. | Remove it. Treat any machine that installed or ran it as compromised and rotate its secrets. |
| `OSV advisory … (high): …` | A vulnerability at or above the policy's threshold. | Upgrade to a fixed version. |
| `… is in the internal namespace …, but came from …` | A name your organization owns internally was offered by another registry: a dependency-confusion attack. | Remove it, and tell the security team. |
| `… is quarantined by PyPI (its project status)` | PyPI itself quarantined the project (PEP 792), usually for suspected malware. What sluis had released of it is recalled too. | Remove it, as for malware. It is served again only when PyPI lifts the quarantine and an administrator releases it. |
| `recalled by an administrator` or `… (snapshot N)` | Recalled after it was released, possibly after you cached it: sluis refuses it from your own cache too. | Move to another version. `sluis audit` fails every lockfile that still pins it. |

### sluis or a registry can't be reached

| Message | What it means | What to do |
|---|---|---|
| `… cut off by the kill switch (…)` | The security team cut that upstream. What sluis kept still resolves; anything new doesn't. | Use versions you already use, or wait. |
| `… is unreachable: it didn't answer just now; not asking again for N s` | The registry stopped answering; sluis answers from what it kept and tries again shortly. | Wait, or use a version you already have. |
| `… is unreachable: …` or `… answered 502 …` | The registry (or the sluis server) failed. | Retry later. |
| `… hasn't had a current snapshot from its server for N s` | Your proxy can't reach its server, so it only serves what it has cached. | Check the server is up and reachable. |
| `sluis (offline): … is not in the cache` | You run sluis offline and this isn't cached. | Go online and run `sluis prefetch` in the project. |
| `the registry has no … (it said so less than 30 s ago)` | The package doesn't exist upstream. | Check the name. |

### Configuration

| Message | What to do |
|---|---|
| `this request has no valid sluis token; run sluis setup` | Run `sluis setup` again; something replaced your cargo, npm, uv, pip or go configuration (for go, check `go env GOPROXY`). |
| `this server only answers requests for 127.0.0.1 or localhost` | Point the tool at `127.0.0.1`, not another name. |
| `protocol version mismatch …: upgrade …` | Your proxy and the server are too far apart in version: upgrade the one it names. |
| `… is not a registry path` | A tool is configured with the wrong URL: sluis serves `/cargo/`, `/npm/`, `/pypi/` and `/go/`. |

## 5. Asking for an exception

The policy is a file in git (`sluis-policy.toml`, see [policy.md](policy.md)),
so an exception is a pull request the security team reviews: an
`[[allow_name]]` for a look-alike you meant, an `[[allow_source]]` for a git
dependency. A recalled or held artifact is released on the server by an
administrator (`sluis server release PACKAGE_URL`), and a proxy that deleted
its copy fetches it again. A **block is permanent**: `release` refuses it. The
one way out is an exception, with an approver and a reason that land in the
`decisions` log (`sluis server release PACKAGE_URL --exception-approved-by NAME
--reason TEXT`); a second approver follows with the management interface.
