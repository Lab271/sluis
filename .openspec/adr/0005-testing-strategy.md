# 0005: Testing: real registries, a temporary test server, the adversarial suite as acceptance

**Status:** Accepted · **Date:** 2026-09-26

## Context

sluis sits between real package managers and real registries, and its value is in what it refuses. Tests must therefore use the real client tools against the registries developers actually use, and must prove that nothing bypasses the proxy. sluis is built from working to working (see [plan.md](../plan.md)), so every MVP has to be shown to work against the real thing, not against a model of it.

The real upstream can't produce every case on demand. Spike 001 needed a tampered crate, a forced 502 and a stalled connection; each was produced in minutes with a throwaway local server or by denying outbound traffic.

## Decision

**Normal flows run against the real registries** with the real clients: cargo against crates.io first, then npm, PyPI and Go as they're added.

**Adversarial and failure cases use a temporary local test server**, started by the test on a loopback port and stopped afterwards. It serves exactly what a case needs: a genuine index entry with a tampered artifact, a forced 404 or 502, a connection that stalls. It is test support, not a product component. **Upstream unreachability** is tested by denying outbound traffic to the process under test (for example `sandbox-exec` on macOS, a network namespace on Linux).

**Levels:**

| Level | What runs | How | Proves |
|---|---|---|---|
| 1. Unit | Pure functions: parsers, URL rewriting, policy evaluation, cache addressing | `cargo test` | Correctness; property tests on parsers |
| 2. End-to-end, native | **Real** cargo (later npm, uv, pip, go) → `sluis` → `sluis-central`, both native on one machine → the real registry. Each test runs with its own temporary `HOME`, `CARGO_HOME` and caches. | `make e2e` | The real clients work with minimal config; everything goes through central |
| 3. Adversarial | The same topology with the temporary test server, or with outbound traffic denied | `make e2e` | Every gate refuses what it must |
| 4. Central in a container | Local native; central and Garage (S3) in a container (from E9) | `make e2e-container` | A real network boundary and real S3 storage |
| 5. Egress proof | Clients in a container on an `--internal` network with no route to the internet; only sluis is reachable (from E9) | CI | Nothing bypasses the proxy |

**The adversarial suite is the acceptance test.** Each gate gets a case that must be refused, added in the epic that introduces the gate:

- an artifact whose bytes don't match the upstream-published hash
- a new version younger than the delay
- a package with a malware advisory, and one on the exclusion list
- a local request without the per-user token, and one with a foreign `Host` header (DNS rebinding)
- a snapshot with a bad signature, and one with a lower sequence number (rollback)
- policy older than 10 minutes, via an **injectable clock** (a generic parameter, not a trait object)
- offline mode with an artifact that isn't cached
- a stalled upstream, which must fail fast instead of hanging the client
- later: a typosquat name, install-time code under a policy that forbids it, dependency confusion, a connection to central without a client certificate, a team rule that tries to loosen the baseline, an upstream cut by the kill switch

**CI gates:** `cargo test`, `cargo mvl check`, `cargo-deny`, `cargo-vet`, `cargo fmt --check`, `cargo clippy`. Later: `cargo-mutants` on the policy engine and fuzzing of every parser.

## Consequences

- Tests that touch the real registries need network access and can be affected by upstream availability. They're marked as such, so CI can retry them and a laptop without network can skip them.
- Protocol drift upstream shows up in normal test runs instead of in a separate smoke test.
- Every adversarial case needs a small server script. That's cheaper than maintaining a fake registry.
- Levels 4 and 5 need a container runtime and arrive with E9; levels 1 to 3 run anywhere.
