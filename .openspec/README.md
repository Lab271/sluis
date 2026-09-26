# OpenSpec: sluis

Specifications and architectural decisions for **sluis**, a sovereign software supply chain proxy.

*Sluis* is Dutch for a canal lock. A lock holds traffic in a chamber, checks the level, lets it through under control, and keeps the land dry when the water outside rises. sluis does the same for packages: nothing goes straight from a public registry into a build, a new version waits before it is let through, and when an upstream registry disappears, builds keep working.

## Goal

Block compromised packages from reaching developer machines and CI, without slowing developers down and without depending on any single upstream service.

- **Default allow, automatic gates, retroactive block.** No human approval per package (unless a team opts in).
- **Facts once, policy per team.** The expensive work (hashing, CVE scanning, scoring) happens once, centrally. Teams only tighten the security baseline.
- **Survives upstream.** What a build has used is kept forever. Each upstream has a kill switch.
- **Works offline.** A laptop builds on a plane from its local cache.
- **The safest Rust we can write.** Minimal dependencies, and the key security properties are checked at compile time with [mvl-rust](https://github.com/mvl-lang/mvl-rust).

## Architecture

```
 cargo   uv / pip   npm / pnpm / yarn / bun   go        native tools, one line of config each
    \        |              |                /
     sluis local  (127.0.0.1:7271)                       /cargo  /pypi  /npm  /go
     · content-addressed cache, hash re-checked on read
     · offline mode
     · client certificate, pulls policy and facts
              │ mTLS
     sluis central  /t/<team>/...                        one per organization
     · fact factory: fetch once, verify, scan, score
     · security baseline + each team's stricter rules
     · one store: filesystem or S3, with CycloneDX sidecars
     · the only component that talks to upstream
              │
     crates.io · PyPI · registry.npmjs.org · proxy.golang.org + sum.golang.org
```

Two components. A separate team gateway exists only for segregated networks (for example a customer environment), and it speaks the same protocol as a local proxy.

## Vision and plan

- [vision.md](vision.md): the problem, what sluis promises, how it works, and what spike 001 taught us.
- [plan.md](plan.md): the MVP ladder, from working to working, Rust first.

## Decisions

See [adr/index.md](adr/index.md).

## Specifications

| Spec | Scope |
|---|---|
| [001-local-proxy](specs/001-local-proxy/spec.md) | The laptop and CI entry point: registry protocols, cache, offline mode, local protection |
| [002-central](specs/002-central/spec.md) | The organization server: facts, policy, storage, sovereignty, distribution |

Specs are in draft. `**Implementation:**` and `**Tests:**` lines name the *planned* paths; they become real links as the code lands.
