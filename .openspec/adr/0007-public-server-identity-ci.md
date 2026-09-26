# 0007: A public server for sluis clients only; identity through mTLS and OIDC; sluis in every CI job

**Status:** Accepted · **Date:** 2026-09-26

## Context

The server (layers 1 and 2) must be usable by any CI/CD system and any developer, without a VPN. That puts it on the public internet. Native tools support client authentication unevenly: cargo and go can't present a client certificate at all, and their token mechanisms differ per tool. Ephemeral CI jobs have no persistent disk and no installed software. The March 2026 attacks harvested exactly the long-lived CI secrets a naive setup would store.

## Decision

**The server is public, never anonymous, and talks only to sluis.** Native tools never talk to the server; they talk to a layer-3 downstream on `127.0.0.1` (ADR-0003). There is one client type to authenticate and harden against.

- **No anonymous access, including metadata.** An open endpoint is a free mirror for anyone, and the list of what an organization pulls reveals its technology stack, internal package names included.
- **Two credentials, one path:**
  - **mTLS** for long-lived downstreams (laptops, persistent CI runners, team deployments): a client certificate that identifies the machine.
  - **A short-lived token** for CI jobs, obtained by exchanging the job's **OIDC token** (GitHub Actions, GitLab CI, Forgejo and others issue one per job). Its claims (organization, repository, branch) are recorded in the audit log. No long-lived secret is stored in CI.
- **Reject early.** A missing certificate fails the TLS handshake; a missing or invalid token gets `401` after reading only the request line and minimal headers, before any registry logic.
- **Hardening is a requirement, not an option.** The in-tree HTTP code faces the internet: header and body limits, timeouts and slow-client protection, no request smuggling, rate limits per identity, and a fuzz target per parser. A security review precedes the first public deployment.
- **Ingress isn't egress.** The server is reachable from outside; its own outbound traffic goes only to allowed upstreams, and the kill switch cuts it.
- No CDN in front by default: the ones that matter are non-EU, which contradicts the purpose. The caches in every downstream absorb most load.

**sluis runs inside every CI job.** `sluis ci` is one step that:

1. verifies its own binary digest and signature,
2. exchanges the job's OIDC token for a short-lived server token,
3. restores its content-addressed store from the CI platform's cache,
4. starts a downstream on `127.0.0.1` and runs `sluis setup` for the job's tools,
5. **audits the lockfiles** against the latest snapshot and fails the job if anything is recalled, excluded or blocked,
6. waits until the downstream answers, then hands over to the build.

**Bootstrap is supply chain too.** `sluis ci` is delivered as a CI component pinned by **commit SHA** (a GitHub Action, a GitLab CI component, a Forgejo action), as a container image pinned by **digest**, or baked into the runner image. Never by a mutable tag: that's how the Trivy action was hijacked in March 2026. Releases come from our own code hosting.

**Caching in CI.**

- **Cache sluis's store, keyed by the lockfile hash.** It's safe by construction: every hash is re-checked on read, and a digest is only served when a fresh index or lockfile from the server references it. A poisoned entry is rejected or never used.
- **Don't cache cargo's registry** (`~/.cargo/registry`) or its equivalents. With a lockfile and a warm cargo cache, cargo makes no requests (spike 001, finding 12), so sluis never sees the build, and cargo doesn't re-check extracted sources. The lockfile audit restores the gate even then, but the store is the better cache.
- **Save caches only from trusted branches.** Restore on every run; save only on the default branch. Caches written by workflows with elevated rights on untrusted input are a known poisoning path.
- Build output (`target/` and equivalents) may be cached for speed, saved only from trusted branches, because compiled artifacts can't be verified.

**Bypass is detected, not only prevented.** Nothing forces a job on a hosted runner to use sluis. So: required workflows or rulesets on the CI platform make the `sluis ci` step mandatory; before merge or deploy, the build's SBOM is checked through sluis's enrichment API ("did every component come through sluis?"); and on self-hosted runners, an egress firewall blocks the public registries outright.

## Consequences

- One authentication surface on the server, and a narrow one: sluis clients only.
- The server needs an OIDC trust configuration per CI platform (issuer, audience, allowed claims).
- Every CI job pays a few seconds for `sluis ci`; the restored store and the lockfile audit make the rest of the job faster and safer.
- The lockfile audit is also useful outside CI: `sluis audit` on a laptop.
