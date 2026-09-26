# 0005: Testing: fake upstream, six levels, adversarial suite as acceptance

**Status:** Partially superseded by ADR-0006 (real upstreams instead of a fake upstream) · **Date:** 2026-09-26

## Context

sluis sits between real package managers and real registries, and its value is in what it refuses. Tests must therefore use the real client tools, must be deterministic, and must prove that nothing bypasses the proxy. Tests that depend on the live internet are slow, flaky and can't produce malicious inputs on demand.

## Decision

**Automated tests never touch the real internet.** They run against a **fake upstream**: a small fixture registry, served from `tests/fixtures/`, that speaks all four protocols (cargo sparse index, PyPI simple API, npm registry, GOPROXY including `/sumdb/`). It holds a handful of real, small packages plus deliberately malicious fixtures, and it logs every request it receives.

**Six levels:**

| Level | What runs | How | Proves |
|---|---|---|---|
| 1. Unit | Pure functions: parsers, URL rewriting, policy evaluation, cache addressing | `cargo test` | Correctness; property tests on parsers |
| 2. Component | Local, central and fake upstream in one process on loopback | `cargo test` | Protocol, mTLS, snapshot pull, retro-block |
| 3. Native end-to-end | **Real** cargo, uv, pip, npm and go → local (native) → central (native) → fake upstream. Each test runs with its own temporary `HOME`, `CARGO_HOME`, npm cache and `GOPATH`. | `make e2e` | The real clients work with minimal config; the fake upstream's log shows that only central fetched |
| 4. Central in a container | Local native; central and Garage (S3) in Podman | `make e2e-container` | A real network boundary and real S3 storage |
| 5. Egress proof | Everything in containers. Client containers sit on an `--internal` network with no route to the internet; only sluis is reachable. | CI | Nothing bypasses the proxy |
| 6. Live smoke | Small real projects against the real registries | `make smoke-live`, opt-in only | Early warning of upstream protocol drift |

**The adversarial suite is the acceptance test.** Every gate has a fixture that must be refused:

- an artifact whose bytes don't match the upstream-published hash
- a typosquat name
- a package with a malware advisory
- a package on the exclusion list, and one cut by an upstream kill switch
- install-time code, under a policy that forbids it
- dependency confusion: an internal namespace name published upstream
- a new version younger than the delay
- a connection to central without a client certificate
- a local request without the per-user token, and one with a foreign `Host` header (DNS rebinding)
- a snapshot with a bad signature, and one with a lower sequence number (rollback)
- policy older than 10 minutes, via an injectable clock
- offline mode with an artifact that isn't cached
- a team rule that tries to loosen the baseline

**CI gates:** `cargo test`, `cargo mvl check`, `cargo-deny`, `cargo-vet`, `cargo fmt --check`, `cargo clippy`. Later: `cargo-mutants` on the policy engine and fuzzing of every parser.

## Consequences

- Fixtures must be maintained as the protocols evolve; level 6 tells us when.
- Level 5 needs a container runtime in CI. Levels 1 to 3 run anywhere, including on a laptop without containers.
