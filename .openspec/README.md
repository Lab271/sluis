# OpenSpec: sluis

Specifications and architectural decisions for **sluis**, a sovereign software supply chain proxy.

*Sluis* is Dutch for a canal lock. A lock holds traffic in a chamber, checks the level, lets it through under control, and keeps the land dry when the water outside rises. sluis does the same for packages: nothing goes straight from a public registry into a build, a new version waits in quarantine before it's released, and when an upstream registry disappears, builds keep working.

## Goal

Block compromised packages from reaching developer machines and CI, without slowing developers down and without depending on any single upstream service.

- **Default allow, quarantine, recall.** No human approval per package (unless a team opts in).
- **Facts once, policy per team.** The expensive work (hashing, advisories, scoring) happens once, in the gate. Teams only tighten the security baseline, in their own downstream.
- **Survives upstream.** What a build has used is kept forever. Each upstream has a kill switch.
- **Works anywhere.** A laptop builds on a plane; any CI system uses it over the public internet, without a VPN and never anonymously.
- **The safest Rust we can write.** Minimal dependencies, and the key security properties are checked at compile time with [mvl-rust](https://github.com/mvl-lang/mvl-rust).

## Architecture: three layers, one binary

```
            ┌───────────────────────────────────────────────────┐
 1 UPSTREAM │ fetch from crates.io, npm, PyPI, Go · raw mirror   │  keep what's used, kill switch
            ├───────────────────────────────────────────────────┤
 2 GATE     │ QUARANTINE → gates → RELEASED  ⇄ recall on rescan  │  facts once, security baseline
            ├───────────────────────────────────────────────────┤
 3 DOWNSTR. │ native protocols · cache · team rules · offline    │  laptop, CI job, team deployment
            └───────────────────────────────────────────────────┘
   every layer caches; a miss asks the layer above, never one further up
```

One binary runs any combination of layers (ADR-0006):

| Deployment | Layers | Where |
|---|---|---|
| **Everything in one process** | 1 + 2 + 3 | Development, tests, solo use |
| **Server** | 1 + 2 | Public internet, one per organization, redundant |
| **Downstream** | 3 | Every laptop, every CI job (`sluis ci`), and optional team deployments |

The server has two listeners (ADR-0008): a **one-way, read-only data plane** on the proxy port, where only sluis downstreams fetch content, authenticated with mTLS or a short-lived token; and a **control plane** on 443 for every state change: machine calls (enrollment, the OIDC exchange, audit-log upload) and human access in a cascade of four levels, from configuration files on the server, through private-only access and local accounts with one-time codes, up to Okta SSO. Native tools only ever talk to a downstream on `127.0.0.1` (ADR-0007).

## Vision and plan

- [vision.md](vision.md): the problem, what sluis promises, how it works, how bad packages are found, and what spike 001 taught us.
- [plan.md](plan.md): four milestones, twelve epics, six MVPs, from working to working, Rust first.

## Decisions

See [adr/index.md](adr/index.md).

## Specifications

| Spec | Scope |
|---|---|
| [001-downstream](specs/001-downstream/spec.md) | Layer 3: registry protocols, cache, offline, team rules, lockfile audit, CI |
| [002-server](specs/002-server/spec.md) | Layers 1 and 2: upstream, quarantine, gates, facts, SBOM, identity, sovereignty |

Specs are in draft. `**Implementation:**` and `**Tests:**` lines name the *planned* paths; they become real links as the code lands.
