# sluis

**A sovereign software supply chain proxy.**

A *sluis* is a Dutch canal lock: boats get in, but only through a chamber where the water level is checked and set before the next gate opens. sluis does that for packages. Every crate, npm package, wheel or Go module reaches your build through a quarantine where it's verified, then kept, before it's released downstream.

> **Status: early.** MVP 5 is done (v0.15.0): compromised versions stay out, on laptops and in CI, for Rust, JavaScript, Python and Go. The gate enforces a security baseline from a policy file in git: a delay for new versions, an exclusion list, internal registries against dependency confusion, OSV advisories, a typosquat score and a kill switch per upstream. A new advisory recalls an artifact already released, signed snapshots carry the recall to every proxy, which refuses it even from its own cache, and `sluis audit` fails every lockfile that pins it, standalone or against the server. It runs as `sluis server` and `sluis proxy`, or all in one as `sluis dev`, and answers any local program, on loopback only. Next is M4, one shared server for the organization, which is under way. See the [roadmap](#roadmap).

## Why

Every build pulls code from strangers, and the attacks come in exactly that way:

- **Poisoned new versions** from hijacked maintainer accounts. In March 2026 **Axios** (about 100M weekly downloads) had two versions that installed a remote access trojan through a `postinstall` hook. They were live for **18 hours**.
- **Code that runs at install time.** **LiteLLM** on PyPI shipped a `.pth` file, which runs on every interpreter start without being imported.
- **Mutable references.** **Trivy**, a security scanner, was itself the attack vector, through a repointed GitHub Actions tag.
- **Malware that goes unnoticed after you've pinned it:**
  - `faster_log` on crates.io, 4 months
  - `event-stream` on npm, about 2.5 months
  - a backdoored `boltdb-go` module, more than 3 years
  - xz-utils

Pinning and lockfiles don't protect you from something that was already bad when you pinned it.

- **The registries are a dependency too.** crates.io serves its index and crates from AWS S3 behind Fastly. npm sits behind Cloudflare. When a provider pulls the plug, your builds stop.

## What sluis promises

sluis does five things. Everything else is secondary.

1. **It serves your packages.** A proxy for the native tools: your usual `cargo`, `npm`, `uv` and `go` commands, and no rewritten lockfiles. (Python's lockfile names sluis's fixed loopback address, ADR-0014; Go's `go.sum` stays portable.)
2. **It keeps them on your premises.** A cache on your own servers, so builds keep working when an upstream doesn't.
3. **It quarantines what's compromised.** Evaluation is explicit, and the delay is the primary mechanism: "latest" resolves to the newest version at least *N* days old. Advisories, the security baseline and the typosquat check decide when a version is quarantined for good. A recall pulls it back from every cache, and every lockfile that pins it fails the audit.
4. **Only vetted machines get it.** A local proxy over mTLS, enrolled with a registration token. A quarantine destroys the bytes on the machine too.
5. **One portal runs it.** User management, statistics (packages found, installed, quarantined) and per-user information. SSO comes last.

*Secondary:* the typosquat scoring, the audit and lockfile scanning, the MCP advisor, SBOM output, the kill switch per upstream, offline mode and the policy rule backlog. They are useful, but they are not what sluis is for.

## How it works

The five core features above run on the three layers below. The rest of this section is secondary.

![sluis overview: registries and your own GitHub projects feed the sluis server, which quarantines and releases packages into two stores; the proxy on your machine, with the sluis-bar menu bar icon, pulls over mTLS into a local cache and serves cargo. Below: the Homebrew install and the one-time invitation that becomes a 7-day mTLS certificate.](docs/overview.svg)

*Where things live: the server's quarantine and released stores (S3 buckets, or the `sluis-state` volume), and each machine's local cache in `$XDG_CACHE_HOME/sluis`. Enrolling is covered in [Enrolling a machine](docs/enrollment.md), the install in [Homebrew](docs/homebrew.md).*

This is the design; M1 builds the skeleton of all three layers and M2 fills in the gate. sluis has three layers (see [ADR-0003](.openspec/adr/0003-three-layers-quarantine.md)):

```
 cargo / npm / uv / go
          │  native protocols on 127.0.0.1
┌─────────▼──────────┐
│ 3  downstream      │  cache · offline · team rules (stricter only) · lockfile audit · fail fast
└─────────┬──────────┘
          │  pull, never push; signed snapshots; fail closed after 10 min
┌─────────▼──────────┐
│ 2  gate            │  quarantine: fetched → quarantined → released ⇄ recalled / blocked
└─────────┬──────────┘  delay rule · computed facts · security baseline · universal hashes
┌─────────▼──────────┐
│ 1  upstream        │  the only layer that talks to registries · mirror · kill switch
└─────────┬──────────┘
          ▼
 crates.io · npmjs · PyPI · proxy.golang.org
```

- **The quarantine.** What's served downstream is only a view of the released set. The **delay rule** resolves "latest" to the newest version at least *N* days old. A 3-day delay would have kept the Axios versions out. **A recall overrides retention**: an artifact that turns out to be bad is withdrawn even when it's pinned (the boltdb-go lesson).
- **Universal hashes.** Every artifact carries sluis's own SHA-256 alongside its native hash:
  - cargo `cksum`
  - npm `integrity`
  - PyPI SHA-256
  - Go `h1:`
- **Verified bytes by type.** Bytes move from `Tainted` to `Verified` to `Released` as information-flow labels, so that the mvl-rust `ifc` gate can check that no unverified byte reaches a client ([ADR-0004](.openspec/adr/0004-ifc-verified-bytes.md)).
- **One binary, several modes** ([ADR-0006](.openspec/adr/0006-one-binary-three-layers.md)):

  | Mode | Layers | For |
  |---|---|---|
  | `sluis dev` | 1 + 2 + 3 | a single laptop, all in one process |
  | `sluis server` | 1 + 2 | the shared organization server |
  | `sluis proxy` | 3 | a developer machine in front of a server |
  | `sluis ci` (planned) | 3 | a CI job in front of a server |

- **Two planes** ([ADR-0008](.openspec/adr/0008-planes-and-access.md)):
  - **The data plane** is read-only, GET and HEAD only, on the proxy port.
  - **The control plane** is a separate port (default `127.0.0.1:7273`; 443 is the intended public deployment behind a reverse proxy).
  - **Human access** falls back in this order: Okta SSO (OIDC), local accounts with TOTP, private access, the configuration files.
- **Never anonymous** ([ADR-0007](.openspec/adr/0007-public-server-identity-ci.md)):
  - A public server only talks to sluis clients: developers over mTLS, CI jobs through an OIDC exchange.
  - CI is protected first by `sluis audit` against its lockfiles; the CI proxy comes on top of that.
- **An advisor for coding agents (planned).** `sluis mcp` will be a local, read-only MCP server, started by your own MCP client over stdio, with no login of its own: it reads what your enrolled proxy already holds ([ADR-0030](.openspec/adr/0030-mcp-is-local-stdio-read-only.md)). It will tell a coding agent which dependencies are candidates to regenerate rather than keep ([ADR-0009](.openspec/adr/0009-mcp-regeneration-advisor.md)).

## Quick start

**macOS with Homebrew:** the proxy as a launchd service, with a menu bar icon. The proxy talks to a sluis server: you need an invitation.

```sh
brew install lab271/sluis/sluis
sluis login --code 'sluis-invite:...'     # once
sluis-bar install                         # the service, the menu bar icon, `sluis setup`
```

No invitation yet? `sluis-bar install` still works, and the proxy stays off until you use "Log in…" in the menu bar icon.

`sluis-bar` (a Swift program that comes with the formula, in [packaging/macos](packaging/macos/SluisBar)) runs the proxy on `127.0.0.1:7271`, started at login. `sluis setup` is what makes your package managers use it; `sluis setup --undo` puts their config files back byte for byte, and `sluis-bar uninstall` does that and removes the service. Start, stop, restart and status are `sluis-bar start | stop | restart | status` or the menu bar icon.

The service runs `sluis proxy` with no arguments, so it uses the server you enrolled with: the host from `sluis status` on the gate port 7272. That assumes the server's gate listens on 7272, the default. If yours doesn't, change the server in the Log in… dialog.

The logs are the text log in `~/Library/Logs/sluis/proxy.log` and the log tables under `$XDG_STATE_HOME/sluis/log`; see [Homebrew](docs/homebrew.md).

**From source.** You build it yourself. You need a Rust toolchain; the version is pinned in `rust-toolchain.toml`.

```sh
cargo build --release
./target/release/sluis setup          # configure cargo, npm, uv, pip and go for sluis
./target/release/sluis dev            # default port 7271
```

`sluis setup` points cargo, npm, uv, pip and go at `sluis dev`. It writes where each tool reads its user config: `$CARGO_HOME` (or `~/.cargo`), `$NPM_CONFIG_USERCONFIG` (or `~/.npmrc`), uv's `uv.toml`, pip's `pip.conf` and go's env file (`go env GOENV`). `sluis setup --undo` restores those files byte for byte. The proxy asks no program on your machine for a token: it answers any local process, on loopback only, and refuses (421) a request whose `Host` header is not `127.0.0.1` or `localhost`, which keeps web pages out. So none of the files `sluis setup` writes holds a secret. The token still exists, user-only in `$XDG_DATA_HOME/sluis/token`, and `sluis dev`, `sluis proxy` or `sluis server` makes it: it is what sluis presents to a server over plain HTTP on the same machine, not something a package manager sends. Any process under your account can use the proxy; a machine shared by several people is not a case sluis designs for.

**Server and proxy.** `sluis dev` runs everything in one process. The same layers also run split, on one machine over plain HTTP on loopback:

```sh
sluis server                                  # layers 1 and 2: data plane :7272, control plane :7273
sluis proxy --server http://127.0.0.1:7272    # layer 3, what the package managers talk to (:7271)
sluis setup                                   # points the package managers at the proxy
```

The server keeps a mirror of everything that is used and holds each new artifact in quarantine until it matches the hash its registry publishes. Every stored artifact has a signed CycloneDX record next to it (no database), metadata served downward lists only released versions, and the logs are queryable column tables under `$XDG_STATE_HOME/sluis/log`, or in S3 (`upstream`, `decisions`, `downloads`; a proxy keeps its own `served`), with the gate recording each artifact it hands out and to whom ([docs/logs.md](docs/logs.md)). An administrator on the server's machine can `sluis server recall|block|release PACKAGE_URL --reason TEXT` an artifact (a block is permanent; the way out is `release … --exception-approved-by NAME --reason TEXT`, and a proxy deletes what the server recalls or blocks), `sluis server reload` makes the server read its policy file again now and prints the diff, and `sluis server verify` re-hashes every stored artifact (a background job does it on the interval in `$XDG_CONFIG_HOME/sluis/server.toml`).

All keys of `server.toml` are optional:

```toml
verify-interval-secs = 86400          # re-hash every stored artifact this often (0: never)
verify-rate-bytes-per-sec = 20971520  # ...reading at most this fast
log-retention-days = 30               # rotated log files older than this are deleted
```

**Upgrading from 0.1.0:** run `sluis setup` with 0.2.1 or later. It takes 0.1.0's configuration back out of `$HOME` and writes today's where the tools read. (With 0.2.0 itself, follow the manual steps in its [release notes](https://github.com/lab271/sluis/releases/tag/v0.2.0).)

**Upgrading from 0.74.0 or earlier:** run `sluis setup` again (with the same `--lockfile` arguments, if you used them, so cargo's git sources are rewritten too). The earlier version wrote your token into the settings of cargo, npm, uv, pip and go; this one writes settings without it, and removes the token an earlier setup left in `~/.cargo/credentials.toml` (while its undo log under `$XDG_STATE_HOME/sluis/setup` is still there). Until you do, go and cargo's git sources get a 404 from the proxy, because their address still has the token in it; pip, uv, npm and cargo keep working, and the proxy keeps the token out of its log. If cargo then says `authenticated registries require a credential-provider`, it has cached the old proxy's `config.json`; clear the cache with `rm -rf "$CARGO_HOME/registry/index/127.0.0.1-"*` (default `$CARGO_HOME`: `~/.cargo`), run cargo again; settings whose undo log is lost are tracked in #500.

What `sluis setup` writes, if you'd rather do it by hand:

**cargo:** `config.toml`:

```toml
[source.crates-io]
replace-with = "sluis"

[source.sluis]
registry = "sparse+http://127.0.0.1:7271/cargo/index/"
```

**npm:** in your user `.npmrc`:

```ini
registry=http://127.0.0.1:7271/npm/
```

npm's `resolved` URLs in `package-lock.json` keep pointing at `registry.npmjs.org`, on purpose: npm's `replace-registry-host` sends them through sluis anyway, and the lockfile stays portable for people without sluis (spike 002).

**Other upstreams:** point a registry somewhere else, such as a mirror or a local test server:

```sh
sluis dev --upstream npm=http://127.0.0.1:4873
```

**Offline:** while online and with `sluis dev` running, cache everything a project's lockfiles pin (`Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `pylock.toml` and a hash-pinned `requirements.txt`); then restart sluis offline:

```sh
sluis prefetch path/to/project
sluis dev --offline
```

Offline, sluis serves only what's cached and verified, and refuses anything else with a hint to prefetch. For Python, prefetch takes each locked version's wheels for this machine's operating system and CPU (any Python version), or its sdist if there is no wheel, with their metadata files; run it on each platform you build on.

`sluis help` lists the commands; `sluis version` prints the version.

## Development

```sh
make tools    # install the pinned mvl-rust tools, cargo-deny and cargo-vet
make check    # every gate CI runs
make          # list all targets
```

| Group | Target | What it does |
|---|---|---|
| Everyday | `check` | Run all CI gates |
| | `fmt` | Format the code |
| | `version` | Print the workspace version |
| Tests | `test` | Unit + integration tests, MC/DC discharge |
| | `test-unit` | Unit tests (offline) |
| | `test-integration` | Integration tests (end to end, through the `sluis` binary) |
| | `test-split` | Integration tests, split server and proxy |
| | `test-slow` | Slow adversarial tests (macOS only, ~60s each) |
| | `test-mcdc` | MC/DC discharge report ([ADR-0011](.openspec/adr/0011-mcdc-obligations.md)) |
| Code quality | `lint` | clippy, fmt check, no `mod.rs` |
| | `mvl-check` | mvl-rust gate: limit, total, refine, effect, ifc |
| MC/DC coverage | `mcdc-obligations` | Regenerate the MC/DC obligations snapshot |
| | `check-mcdc-fresh` | Obligations snapshot is fresh |
| Supply chain | `deny` | cargo-deny: licences, advisories, sources |
| | `vet` | cargo-vet audits |
| Support | `tools` | Install the pinned dev tools |
| | `stop` | Stop any running `sluis dev` processes |
| | `clean` | Remove build artifacts (`target/`, `.sandbox/`) |

**CI** (`.github/workflows/ci.yml`) runs `lint`, `test`, `deny` + `vet` and `mvl-check`. Every action is pinned by commit SHA, never by tag.

### Engineering rules

- **Minimal dependencies** ([ADR-0001](.openspec/adr/0001-dependency-policy.md)):
  - `rustls`, `ring` (hashes and the token's randomness), `webpki-roots` and `mvl` only.
  - HTTP and JSON are written in-tree.
  - Every dependency is licence-checked (`deny.toml`) and vetted (`supply-chain/`).
  - A supply chain proxy should practise what it preaches.
- **Strict lints:**
  - `unsafe_code` is forbidden.
  - `unwrap`, `expect`, `panic`, unchecked indexing, unchecked arithmetic and ignored `#[must_use]` results are denied.
- **mvl-rust gates** on every product source file: bounded resources (`limit`), termination (`total`), refinement types (`refine`), effects (`effect`) and information flow (`ifc`).
- **A generic model with pure adapters** ([ADR-0010](.openspec/adr/0010-generic-model-registry-adapters.md)):
  - One artifact model.
  - One pure adapter per registry, dispatched through `enum Registry` without `dyn`.
  - Rust 2018 module layout: `name.rs` next to `name/`, never `mod.rs`.
- **Real registries in tests** ([ADR-0005](.openspec/adr/0005-testing-strategy.md)): no fake upstream harness. A temporary local test server covers only what the real upstream can't produce on demand, such as a tampered artifact.

### Layout

```
src/                     the sluis binary: main.rs, cli.rs, cli/<command>.rs
crates/sluis-core/src/
  model.rs               the generic artifact model
  registry.rs            enum Registry + registry/{cargo,npm}.rs adapters
  upstream.rs gate.rs downstream.rs   the three layers
  protocol.rs            the Sluis-Protocol header between layers, and its version negotiation
  http.rs http/          in-tree HTTP/1.1 client and server, TLS through rustls
  hash.rs                sluis's SHA-256 and the typed native hashes
  verified.rs            the Tainted -> Verified relabel, checked by rust-ifc
  store.rs               the content-addressed store in the XDG cache (layer 3)
  mirror.rs              layer 1's mirror: what was fetched, kept for as long as it is used
  record.rs book.rs keys.rs   the signed CycloneDX artifact record, the index built from it, the server key
  filter.rs facts.rs     metadata from the released set; publish time and licence
  control.rs             the control plane: policy reload
  logs.rs servedlog.rs objstore.rs   the log tables (db-core), what was served and downloaded, S3
  reverify.rs serverconfig.rs   periodic re-hashing, and server.toml
  references.rs          which hash current metadata or a lockfile gives an artifact
  lockfile.rs            the lockfile readers, for sluis prefetch and sluis audit
  guard.rs               the loopback Host check, and the token a server on loopback requires
  refusal.rs dirs.rs json.rs setup.rs
tests/unit/              offline unit tests      (make test-unit)
tests/integration/       end to end through the binary (make test-integration)
tests/spike/             spikes, each with its own Makefile and FINDINGS.md
.openspec/               vision, plan, ADRs and specs
```

### Spikes

Spikes are experiments that answer one question, and they're kept as evidence:

| Spike | Question | Finding |
|---|---|---|
| [001_proxy_rust](tests/spike/001_proxy_rust/FINDINGS.md) | Can cargo go through a local proxy transparently? | Yes, through source replacement. crates.io is on AWS S3 behind Fastly. |
| [002_proxy_npm](tests/spike/002_proxy_npm/FINDINGS.md) | And npm? | Yes. Don't rewrite `dist.tarball`, which keeps lockfiles portable. |
| [003_publish_time](tests/spike/003_publish_time/FINDINGS.md) | Where does the delay rule get a publish time for crates? | From the sparse index: every entry carries `pubtime`, so no extra request is needed. |
| [004_proxy_python](tests/spike/004_proxy_python/FINDINGS.md) | Can uv and pip go through a local proxy? | Yes, but only with the file URLs rewritten, which puts the proxy into `uv.lock`. Keeping lockfiles portable needs an ADR before E5. |
| [006_proxy_go](tests/spike/006_proxy_go/FINDINGS.md) | And the go command, checksum database included? | Yes, and `go.sum` stays portable. sluis computes `h1:` itself. The delay rule can't use `.info` `Time`, which is a backdatable commit time. |

`tests/spike/run_all.sh` runs every spike's offline check. Step into a spike's folder to run it in full.

## Roadmap

sluis is built **from working to working**: every MVP works end to end against the real registries and has a value signal to measure. The full breakdown is in [.openspec/plan.md](.openspec/plan.md).

| Milestone | MVPs |
|---|---|
| **M1 Local, Rust + JS** | **MVP 1** cargo and npm through sluis ✓ (v0.1.0) · **MVP 2** cached, verified, offline ✓ (v0.2.0) |
| **M2 The gate** | **MVP 3** the gate verifies and keeps ✓ (v0.4.0) · **MVP 4** compromised versions stay out, on laptops and in CI ✓ |
| **M3 More languages** | **MVP 5** Rust, JavaScript, Python and Go protected ✓ (v0.15.0) |
| **M4 Shared** | **MVP 6** one server for the organization ✓ (live) · **MVP 7** public, with SSO: the web screens sign in through Okta ✓, enrolling through Okta is still to do ([#237](https://github.com/Lab271/sluis/issues/237)); machines enroll by invitation |
| **M5 Added value** | **MVP 8** every team and CI job behind sluis, with SBOMs: the SBOM check and the `sluis-build` image are in, `sluis ci` is not ([#383](https://github.com/Lab271/sluis/issues/383)) · **MVP 9** sluis advises what to regenerate, planned ([#384](https://github.com/Lab271/sluis/issues/384)) · **MVP 10** containers through sluis, planned ([#385](https://github.com/Lab271/sluis/issues/385)) |

**Where it stands:** the core, a gate that quarantines, verifies and recalls for cargo, npm, Python and Go, on laptops, in CI and on a shared server with mTLS and SSO, is released and runs as a public instance. M5 is added value on top and is not done.

**Later:** OS packages (apt, dnf, apk), a Nix binary cache and toolchains. These would be the first stopgap when a provider pulls the plug.

## Documentation

Also published as a site: <https://lab271.github.io/sluis/>.

**Guides**

- [Getting started](docs/onboarding.md): install, setup, and what every refusal means
- [Homebrew](docs/homebrew.md): the tap, the macOS service and menu bar icon, upgrade and removal
- [Enrolling a machine, and cleaning up](docs/enrollment.md), also served at `/help` on the server's web page; [mTLS and the CA](docs/mtls.md)
- [The policy file](docs/policy.md), [the audit in CI](docs/ci.md), [the audit's JSON](docs/audit-json.md)
- [The statistics page and its proxy setup](docs/web.md) (`--web`), [logging](docs/logging.md), [the log tables](docs/logs.md)
- [The local stack](docs/local-stack.md) (`make up`), [container builds](docs/build-image.md) (`sluis-build`, `sluis proxy --no-cache`)

**Design** ([OpenSpec](.openspec/README.md))

- [Vision](.openspec/vision.md): the problem, the promises, what sluis is and isn't
- [Plan](.openspec/plan.md): milestones, epics, MVPs
- [ADRs](.openspec/adr/index.md): the decisions and their reasons
- Specs:
  - [001 downstream](.openspec/specs/001-downstream/spec.md)
  - [002 server](.openspec/specs/002-server/spec.md)
  - [003 audit](.openspec/specs/003-audit/spec.md)
  - [004 policy](.openspec/specs/004-policy/spec.md)
  - [005 operations](.openspec/specs/005-operations/spec.md)
  - [006 observability and storage](.openspec/specs/006-observability-and-storage/spec.md)

## Licence

[Apache-2.0](LICENSE)
