# ADR index

| ADR | Title | Status |
|---|---|---|
| [0001](0001-dependency-policy.md) | Minimal dependencies: rustls with ring, webpki-roots, mvl; everything else in-tree | Accepted |
| [0002](0002-pull-not-push.md) | Pull policy, release state and facts down, push logs up; no message broker | Accepted |
| [0003](0003-three-layers-quarantine.md) | Three layers: upstream, gate (quarantine), downstream; a one-way data plane and a separate control plane; team rules stricter-only in every downstream | Accepted |
| [0004](0004-ifc-verified-bytes.md) | Upstream bytes are Tainted; only verification makes them Verified, only release makes them Released | Accepted |
| [0005](0005-testing-strategy.md) | Testing: real registries, a temporary test server, the adversarial suite as acceptance | Accepted |
| [0006](0006-one-binary-three-layers.md) | One binary, three layers, a slim downstream build later; XDG file locations | Accepted |
| [0007](0007-public-server-identity-ci.md) | A public server for sluis clients only; mTLS and OIDC identity; sluis in every CI job, with lockfile audit and safe caching | Accepted |
| [0008](0008-planes-and-access.md) | A one-way data plane, a control plane, and a cascade of human access: configuration files, private only, local accounts with one-time codes, Okta SSO | Accepted |
