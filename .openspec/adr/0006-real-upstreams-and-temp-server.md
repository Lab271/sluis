# 0006: Test against the real registries, plus a temporary local test server

**Status:** Accepted · **Date:** 2026-09-26 · Supersedes the fake-upstream part of ADR-0005

## Context

ADR-0005 put a fake upstream fixture registry at the center of testing, so that no automated test would touch the internet. Building sluis from working to working (see [plan.md](../plan.md)) needs the opposite: every MVP must be shown to work against the registries developers actually use. A fixture registry also drifts from the real protocols, and it would be the first thing built instead of the first working system.

Spike 001 showed what the real upstream can't give on demand: a tampered crate, a nonexistent version at the right moment, a 502, or a stalled connection. Those were produced with a throwaway local server and `sandbox-exec`, in minutes.

## Decision

- **Normal flows run against the real registries** with the real clients: cargo against crates.io first, then npm, PyPI and Go as they're added.
- **Adversarial and failure cases use a temporary local test server**, started by the test on a loopback port and stopped afterwards. It serves exactly what a case needs: a genuine index entry with a tampered artifact, a forced 404 or 502, a connection that stalls. It is test support, not a product component.
- **Upstream unreachability** is also tested by denying outbound traffic to the process under test (for example `sandbox-exec` on macOS, a network namespace on Linux).
- The rest of ADR-0005 stands: the level structure, the adversarial suite as the acceptance test, the injectable clock and the CI gates.

## Consequences

- Tests that touch the real registries need network access and can be affected by upstream availability. They're marked as such, so CI can retry them and a laptop without network can skip them.
- Protocol drift upstream shows up in normal test runs instead of in a separate smoke test.
- Every adversarial case needs a small server script. That's cheaper than maintaining a complete fake registry.
