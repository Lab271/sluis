# ADR index

| ADR | Title | Status |
|---|---|---|
| [0001](0001-dependency-policy.md) | Minimal dependencies: rustls with ring, webpki-roots, mvl; everything else in-tree | Accepted |
| [0002](0002-pull-not-push.md) | Pull policy, release state and facts down, push logs up; no message broker | Accepted |
| [0003](0003-three-layers-quarantine.md) | Three layers: upstream, gate (quarantine), downstream; recall overrides retention; a one-way data plane and a separate control plane; team rules stricter-only in every downstream | Accepted |
| [0004](0004-ifc-verified-bytes.md) | Upstream bytes are Tainted; only verification makes them Verified, only release makes them Released | Accepted |
| [0005](0005-testing-strategy.md) | Testing: real registries, a temporary test server, the adversarial suite as acceptance | Accepted |
| [0006](0006-one-binary-three-layers.md) | One binary, three layers, a slim downstream build later; XDG file locations | Accepted |
| [0007](0007-public-server-identity-ci.md) | A public server for sluis clients only; CI protected by auditing lockfiles; a CI proxy as added value | Accepted |
| [0008](0008-planes-and-access.md) | A one-way data plane, a control plane, and a cascade of human access: configuration files, private only, local accounts with one-time codes, Okta SSO | Accepted |
| [0009](0009-mcp-regeneration-advisor.md) | `sluis mcp`: a local, read-only regeneration advisor for coding agents, with data classification | Accepted |
| [0010](0010-generic-model-registry-adapters.md) | A generic artifact model, and one pure adapter per registry; enum dispatch; folder structure without `mod.rs` | Accepted |
| [0011](0011-mcdc-obligations.md) | MC/DC obligations, discharged by tagged tests, the report gates `make test` | Accepted |
| [0012](0012-no-database.md) | No database: the sidecar is the record, TOML configuration, append-only logs, memory for the rest | Accepted |
| [0013](0013-snapshot-format.md) | The snapshot: one signed document of what is withdrawn, full every time; release state asked per package; the server key pinned on first use until E7 | Accepted |
| [0014](0014-python-lockfile-portability.md) | Python: a fixed loopback index URL in `uv.lock`; no TLS interception | Accepted |
| [0015](0015-go-token-sumdb-and-no-direct.md) | Go: the token in the GOPROXY path; the checksum database through sluis and verified by sluis (inclusion proof); no `direct` | Accepted |
| [0016](0016-go-publish-time-from-the-index.md) | Go: the publish time comes from index.golang.org (not `.info`, which an author can backdate), which layer 1 follows | Accepted |
| [0017](0017-go-internal-modules-and-no-typosquat-list.md) | Go: an internal module never reaches the public proxy or checksum database; no typosquat list | Accepted |
| [0018](0018-structured-operational-logging.md) | Operational lines are logfmt with time, level, layer, event and a request id that layer 3 mints and passes down in `Sluis-Request-Id`; the log tables carry it too; item 10 and shipping amended by 0035 | Accepted |
| [0019](0019-derived-query-index.md) | A derived query index in a db-core row table on the server, rebuildable from the signed records and logs, never the truth; amends 0012 | Proposed |
| [0020](0020-x509-in-tree.md) | X.509 certificates, CSRs and CRLs encoded in-tree for one key type (P-256) and three profiles; ring signs and verifies; the CSR gives only its key; outputs checked by webpki and openssl | Accepted |
| [0021](0021-bucket-layout.md) | Bucket layout: a quarantine bucket and a released bucket, ecosystem as prefix; release copies, verifies and deletes; amends 0012 | Accepted |
| [0022](0022-statistics-page-loopback-only.md) | The statistics page listens on loopback only, behind Caddy and an IP restriction; the dev page needs the per-user token; no exception to ADR-0007 | Accepted |
| [0023](0023-log-tables.md) | The logs are db-core column tables (`upstream`, `decisions`, `downloads`, `served`), written in-process, local or in S3, queried with db-core; the gate logs who downloads; no JSON lines, no upload; the nothing-next-to-the-server rule amended by 0035 | Accepted |
| [0024](0024-spec-assurance.md) | Spec assurance taken from FRANK (its ADR-021, -023, -025): `scripts/assurance.py` checks `**Implementation:**` and `**Tests:**` links, shows coverage, quality and MC/DC boxes; `make check-assurance` gates them | Accepted |
| [0025](0025-okta-sso-for-the-web-screens.md) | Okta sign-in for the web screens: OIDC code flow with PKCE in sluis, ID token only, one admin group from the `groups` claim, opaque session cookie; amends 0022 and 0008 | Accepted |
| [0026](0026-vetting-checks-catalogue.md) | The vetting checks in one catalogue: rule id, policy key, verdict, where it runs and whether an administrator can change it | Accepted |
| [0027](0027-web-admin-write-surface.md) | Web admin: the first write path on the web screens; edits the policy file in place through the CLI's code, admin group, POST with Origin and form token, audited; amends 0025 and 0008 | Accepted |
| [0028](0028-enrollment-by-invitation.md) | Enrollment by invitation: an intermediate CA on the server, the root fetched and checked against the invitation's fingerprint, the snapshot key delivered with it; amends 0008, 0013, 0020 | Accepted |
| [0029](0029-clients-screen-runs-enrollment.md) | The Clients screen runs enrollment: mint form, open tokens with expiry and Expire, enrolled clients, next to Served; Admin last; the local stack turns enrollment on; amends 0027, 0028 | Accepted |
| [0030](0030-mcp-is-local-stdio-read-only.md) | `sluis mcp` is local, stdio and read-only: started by the user's MCP client, no login of its own, reads the enrolled machine's local data, no control-plane call; amends 0009 | Accepted |
| [0031](0031-clamav-scan-in-the-gate.md) | Malware scan in the gate: every fetched artifact goes to a clamd after the hash check; a detection is a permanent block, no answer fails closed; one key, `clamd`, in `server.toml` | Accepted |
| [0032](0032-git-dependencies-through-sluis.md) | Git dependencies through sluis: bare mirror over git smart-HTTP, `sluis setup` writes the cargo source replacement, owner allow-list, commit pins only, public cargo repos in v1; egress to be checked on the host; amends 0009 | Accepted |
| [0033](0033-registry-version-list-on-the-artifact-page.md) | Registry version list on the artifact page: asked of layer 1 in process on demand, known packages only, cached 60 s, no dashboard egress; amends 0027 | Accepted |
| [0034](0034-artifacts-list-by-package.md) | Artifacts list by package, with paging, sort and search: dashboard counts packages under their worst state; amends 0022 | Accepted |
| [0035](0035-two-log-classes-shipped.md) | Two log classes shipped from the journal: `app` to Grafana, `security` to MDR, labels and retention fixed; the db-core tables stay the record and are not shipped; amends 0018, 0023 | Accepted |
| [0036](0036-request-identity.md) | Every request identified by what it presented: certificate and CA fingerprints plus a stable enrolment ID, or Okta `sub` and session; no client address in any app row; old rows kept and marked; amends 0023 | Accepted |
