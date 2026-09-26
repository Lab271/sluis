# ADR index

| ADR | Title | Status |
|---|---|---|
| [0001](0001-dependency-policy.md) | Minimal dependencies: rustls with ring, webpki-roots, mvl; everything else in-tree | Accepted |
| [0002](0002-pull-not-push.md) | Pull policy and facts down, push logs up; no message broker | Accepted |
| [0003](0003-facts-once-policy-stricter-only.md) | Facts once centrally; security baseline, teams only tighten; two components | Accepted |
| [0004](0004-ifc-verified-bytes.md) | Upstream bytes are Tainted; only hash verification makes them Verified | Accepted |
| [0005](0005-testing-strategy.md) | Testing: real registries, a temporary test server, the adversarial suite as acceptance | Accepted |
| [0006](0006-two-binaries.md) | Two binaries (`sluis`, `sluis-central`), one workspace (`sluis-core`) | Accepted |
