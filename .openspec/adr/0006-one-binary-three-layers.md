# 0006: One binary, three layers, a slim downstream build later

**Status:** Accepted · **Date:** 2026-09-26

## Context

sluis has three layers (ADR-0003) and several deployments: everything in one process for development and tests, a server with layers 1 and 2, and a downstream with layer 3 on every laptop and CI job. Building from working to working (see [plan.md](../plan.md)) means the whole stack must run on one machine from the first MVP, and the layers must split cleanly later.

A separate downstream binary would keep upstream access and signing code off laptops, but it means two products to build, test and release from day one.

## Decision

**One binary, `sluis`**, in a cargo workspace:

| Crate | Kind | Contents |
|---|---|---|
| `sluis` | binary, the root package | The CLI and the wiring of the three layers; also the home of the test crates `tests/unit/` and `tests/integration/` |
| `sluis-core` | library, in `crates/sluis-core` | The generic model and the registry adapters (ADR-0010), HTTP, verification and labels, stores, snapshot format, policy evaluation, the layers |

The full folder structure, in Rust 2018 module style without `mod.rs`, is in ADR-0010.

The CLI selects which layers run:

| Command | Layers | Purpose |
|---|---|---|
| `sluis dev` | 1 + 2 + 3 in one process | Development, tests, solo use |
| `sluis server` | 1 + 2 | The organization's server |
| `sluis proxy` | 3 | A downstream on a laptop or in a team deployment |
| `sluis ci` | 3 | A downstream in a CI job (ADR-0007) |
| `sluis setup` / `--undo`, `offline`, `prefetch`, `audit` | — | Developer and CI tooling |

Each layer is a cargo feature: `upstream`, `gate`, `downstream`, all on by default. A **slim downstream build** (`--no-default-features --features downstream`) contains no upstream-fetching or signing code; it becomes the distributed laptop and CI binary when footprint or attack surface calls for it.

**Files follow XDG** for layer 3 and for `sluis dev`, on every platform including macOS:

| What | Location | Default |
|---|---|---|
| Configuration: server URL, team rules | `$XDG_CONFIG_HOME/sluis/` | `~/.config/sluis/` |
| The content-addressed store | `$XDG_CACHE_HOME/sluis/` | `~/.cache/sluis/` |
| State: the `served` log table, snapshot sequence number, backups for `sluis setup --undo` | `$XDG_STATE_HOME/sluis/` | `~/.local/state/sluis/` |
| Credentials: client certificate and key (mode 0600), unless the OS keychain is used | `$XDG_DATA_HOME/sluis/` | `~/.local/share/sluis/` |
| Runtime: pid, port, short-lived token | `$XDG_RUNTIME_DIR/sluis/` | `$XDG_STATE_HOME/sluis/run/` where it isn't set |

`sluis setup` writes each tool's configuration where that tool looks for it (cargo `~/.cargo/config.toml`, npm `~/.npmrc`, uv and pip under `$XDG_CONFIG_HOME`, go under its own config directory), and records what it changed in the state directory so `--undo` can restore it byte for byte. `sluis server` run as a system service uses `/etc/sluis`, `/var/lib/sluis` and `/var/cache/sluis`. The server's own files, whose mirror lives under the data directory rather than the cache, are laid out in ADR-0012.

## Consequences

- One artifact to build, test and release until the slim build is needed; the slim build comes from the same code, not a fork.
- Layers talk to each other through the same protocol whether they're in one process or on different machines, so every test of `sluis dev` also exercises the split deployment's interfaces.
- Feature flags must keep the layers genuinely separable: CI builds and tests the slim build from the moment it exists.
