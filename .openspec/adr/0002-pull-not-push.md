# 0002: Pull policy, release state and facts down, push logs up; no message broker

**Status:** Accepted · **Date:** 2026-09-26

## Context

Policy (the security baseline, exclusion lists, kill switches), the release state of artifacts (released, recalled, blocked) and facts (per-artifact scan results) change in the gate (layer 2) and must reach every downstream (layer 3). An earlier design considered pushing change events, first with ZeroMQ, then with a broker (NATS JetStream, RabbitMQ, Kafka) because ZeroMQ has no store-and-forward.

That analysis assumed push without questioning it. The actual requirement is "a node that was offline must catch up". Pull meets that natively, with no extra infrastructure to run, secure and keep sovereign.

## Decision

**Policy and facts are pulled.**

- The server publishes policy, release-state and fact updates as **signed, versioned snapshots** (Ed25519, monotonically increasing sequence number), in the same storage that holds the artifacts. This follows the pattern of cargo's sparse index and GOPROXY: static, cacheable metadata.
- Downstreams poll every 30 to 60 seconds with a conditional GET (`ETag` / `If-None-Match`). A poll with no change costs one small request.
- A downstream rejects a snapshot with a bad signature or a sequence number lower than the one it holds (rollback protection).

**Staleness fails closed after 10 minutes.** If a downstream cannot refresh for more than 10 minutes, it stops serving artifacts that aren't cached yet. It never keeps resolving new artifacts on old policy indefinitely.

**Offline mode is explicit.** A developer switches it on (`sluis offline`), for example on a plane:

- Only artifacts already in the local content-addressed cache are served. Each one passed every gate when it was cached.
- Nothing new is resolved. A missing artifact fails with a clear message naming `sluis prefetch`.
- `sluis prefetch` resolves a project's lockfiles through the server while online and warms the cache.
- Builds made offline are marked as offline in provenance, with the snapshot version they ran under.
- On reconnect, every artifact used while offline is checked against the latest snapshots. If one has been excluded meanwhile, the developer and the security team are alerted.

**Who fetched what is logged where it is served.** The gate writes each artifact it hands to a downstream, and to whom (the client certificate's name, else the address), in its `downloads` table (ADR-0023); nothing is pushed up. This feeds the blast-radius query ("X@Y is malicious; who pulled it?") without a live event stream, and the data plane stays read-only (ADR-0008).

## Consequences

- Exclusion latency equals the poll interval. That's acceptable because the delay rule already holds new versions back for days.
- No broker to operate. Everything is HTTPS against the server.
- The 10-minute limit must be tested with an injectable clock (ADR-0005).
- The same snapshots drive the lockfile audit (ADR-0007): a lockfile entry that's recalled, excluded or blocked in the latest snapshot fails the audit, even when every artifact is already cached.
