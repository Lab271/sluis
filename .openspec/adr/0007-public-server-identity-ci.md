# 0007: A public server for sluis clients only; CI protected by auditing lockfiles; a CI proxy as added value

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
- **No CDN.** For an organization of about 700 people the load is small, the downstream caches absorb most of it, and a CDN would hurt more than it helps. See *Capacity and why there's no CDN* below.

**Capacity and why there's no CDN.** An order-of-magnitude estimate for an organization of about 700 people, about 350 of whom write code, with about 3,000 CI jobs a day:

| Source | What misses the downstream cache | Per day |
|---|---|---|
| Laptops | New projects and updates; with a lockfile and a warm cache, cargo makes no requests (spike 001, finding 12) | 350 × ~100 MB ≈ 35 GB |
| CI jobs | Only jobs whose lockfile changed miss the restored store; assume 20% | 600 × ~200 MB ≈ 120 GB |
| **Total** | | **~150–200 GB a day, ~5–6 TB a month** |

That is about 2 MB/s on average and 150–200 Mbit/s at a tenfold peak: well within one server on a 1 Gbit line. Large ML artifacts (a PyTorch wheel with CUDA is 1–2 GB) can dominate the volume for a few teams; that's a reason for a 10 Gbit line, not for a CDN. Thread-per-connection (ADR-0001) holds: 50 concurrent CI jobs with a handful of connections each is a few hundred threads.

Where a CDN would help, sluis has better answers:

- **Latency to distant CI runners** (hosted runners are often in another continent, and a resolve makes many small requests): a **bulk fetch by lockfile**, where the downstream sends its lockfile once and receives every missing artifact in one stream; and, where measurements show it's needed, a **read-through layer 3 near the runners**, which caches, verifies and applies rules like any downstream and is, in effect, our own CDN node (ADR-0003).
- **DDoS on a public server:** an EU host with network-level DDoS protection included, early rejection of unauthenticated requests, and a design that degrades gracefully: during an outage every downstream keeps building from its cache, and only new artifacts stop, after the 10-minute staleness limit.

And a CDN would make things worse: every request is authenticated, so edge caching needs signed URLs or edge tokens; a CDN is a third party that sees exactly which packages the organization pulls, the list this ADR keeps private; and the CDNs that matter are non-EU, the same dependency that crates.io and the Nix binary cache have on Fastly.

The server therefore runs as **two instances** at an EU host with DDoS protection and a 1 to 10 Gbit uplink depending on ML volume.

**CI is protected by auditing lockfiles, first.** A developer resolves through sluis and the lockfile records each artifact's hash (cargo `checksum`, npm `integrity`, uv hashes, `go.sum`). CI then installs exactly those bytes, whichever registry it fetches them from; the quarantine did its work when the developer resolved. What pinning doesn't cover is what changed since:

- **A version that turns out to be malicious after it was pinned.** This happens, and for long periods: `faster_log` and `async_println` on crates.io were malicious for four months (May to September 2025) before discovery; `event-stream` 3.3.6 on npm for about two and a half months (September to November 2018); a backdoored `boltdb-go` Go module for more than three years (November 2021 to January 2025); xz-utils 5.6.0 and 5.6.1 for one to two months (February to March 2024). The delay rule doesn't catch these; a recall does.
- **A lockfile changed without sluis:** by a pull request, or by a dependency bot that resolves directly against a public registry.

So every CI job runs **`sluis audit`**: it checks every locked name, version and hash against the gate and fails on anything recalled, excluded, blocked, younger than the delay, or not known to the gate. It downloads nothing, needs no cache and no OIDC exchange, and runs standalone (against OSV, publish age and the exclusion list in git) before a shared server exists. The upstream registry stays a dependency of such a CI job; removing that dependency is what the CI proxy below adds.

Sources: [crates.io on faster_log and async_println](https://blog.rust-lang.org/2025/09/24/crates.io-malicious-crates-fasterlog-and-asyncprintln), [Snyk on event-stream](https://snyk.io/blog/a-post-mortem-of-the-malicious-event-stream-backdoor/), [Socket on boltdb-go](https://socket.dev/blog/malicious-package-exploits-go-module-proxy-caching-for-persistence), [the xz-utils backdoor](https://en.wikipedia.org/wiki/XZ_Utils_backdoor).

**The CI proxy is added value: sluis inside every CI job.** For survival when an upstream is gone, speed, and one identity per job, `sluis ci` is one step that:

1. verifies its own binary digest and signature,
2. exchanges the job's OIDC token for a short-lived server token,
3. restores its content-addressed store from the CI platform's cache,
4. starts a downstream on `127.0.0.1` and runs `sluis setup` for the job's tools,
5. **audits the lockfiles** against the latest snapshot and fails the job if anything is recalled, excluded or blocked, then **bulk-fetches** what the restored store is missing in one request,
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
- Every CI job gets protection from the audit alone, which costs seconds and needs no server infrastructure. The CI proxy adds survival and speed for organizations that want CI independent of public registries.
- The lockfile audit is also useful outside CI: `sluis audit` on a laptop.
