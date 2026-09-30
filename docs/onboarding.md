# Getting started with sluis

sluis sits between your package managers and the public registries. cargo and
npm resolve through it; it checks every artifact before you get it (the hash
the registry publishes, advisories, a delay for new versions, the exclusion
list, look-alike names) and keeps what you use. Your lockfile records each
artifact's hash, so every later install, in CI or on another machine, gets
exactly those bytes.

## 1. Install

sluis has no published releases yet. Build it from a checkout you trust:

```sh
cargo install --locked --path .
sluis version
```

## 2. Point cargo and npm at sluis

On your own machine, `sluis dev` runs everything in one process:

```sh
sluis dev &            # listens on 127.0.0.1:7271
sluis setup            # edits ~/.cargo/config.toml and your npmrc
```

In front of a team's sluis server, run the proxy instead:

```sh
sluis proxy --server http://127.0.0.1:7272 --server-key <the server's key> &
sluis setup
```

Ask whoever runs the server for its key (`cat $XDG_DATA_HOME/sluis/keys/server.pub`
on the server). Without `--server-key` the proxy trusts the key it sees first
and refuses any other afterwards.

`sluis setup` records what it changed; `sluis setup --undo` puts every file
back byte for byte. It edits the npm config npm itself reads, so with
`NPM_CONFIG_USERCONFIG` set, that is the file it edits.

Check it works:

```sh
cargo fetch --locked
npm ci
```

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

## 4. When sluis refuses

Every refusal is one message that says what and why; cargo and npm print it.
The same checks run in CI with `sluis audit` (see [ci.md](ci.md)).

### Held: not yet, or not without a person

`… is quarantined and is not served: …`, HTTP 403. The artifact is kept on the
server and released when the reason goes away.

| The reason says | What it means | What to do |
|---|---|---|
| `published …, younger than the N-day delay; it is released from …` | The version is newer than the policy's delay. Most malicious releases are found and pulled within days. | Use the previous version, or wait until the date it names. Metadata sluis serves already leaves it out, so a fresh resolution picks the previous one. |
| `first seen by this sluis server …, younger than the N-day delay` | The registry gives no publish time, so the delay counts from when sluis first saw it. | As above. |
| `its advisories can't be checked: …` | The server has no current OSV data, so it can't tell whether the version is known malware. | Nothing on your side: tell whoever runs the server. It releases on its own once the data is there. |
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
| `this request has no valid sluis token; run sluis setup` | Run `sluis setup` again; something replaced your cargo or npm configuration. |
| `this server only answers requests for 127.0.0.1 or localhost` | Point the tool at `127.0.0.1`, not another name. |
| `protocol version mismatch …: upgrade …` | Your proxy and the server are too far apart in version: upgrade the one it names. |
| `… is not a registry path` | A tool is configured with the wrong URL: sluis serves `/cargo/` and `/npm/`. |

## 5. Asking for an exception

The policy is a file in git (`sluis-policy.toml`, see [policy.md](policy.md)),
so an exception is a pull request the security team reviews: an
`[[allow_name]]` for a look-alike you meant, an `[[allow_source]]` for a git
dependency. A release of a single held or blocked artifact is done on the
server by an administrator (`sluis server release PACKAGE_URL`); a break-glass
procedure with a second approver follows with the management interface.
