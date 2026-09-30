# 0013: The snapshot: one signed document of what is withdrawn, full every time; release state asked per package

**Status:** Accepted · **Date:** 2026-09-30

## Context

Downstreams pull what the server decides (ADR-0002): a layer 3 on a laptop or in CI must refuse an artifact that was recalled after it cached it, and must stop taking new artifacts when it hasn't heard from the server for too long (spec 001, Req 7). `sluis audit` in server mode must fail a lockfile that pins anything recalled, blocked, held or never seen by the gate (spec 001, Req 10). ADR-0012 put snapshots under `$XDG_DATA_HOME/sluis/snapshots/`; nothing yet says what is in them.

Three kinds of state change at very different rates:

- **Withdrawals** (recalled or blocked artifacts): rare, a handful a week, and each one matters within a poll interval.
- **The released set**: grows with every artifact the organization first uses, thousands a day on a busy server, into the hundreds of thousands.
- **Facts** (Scorecard, install-time code, risk; E10): nothing reads them before E10.

A snapshot carrying the released set would be 100 000 artifacts × about 150 bytes, some 15 MB, and would change on every first fetch: every downstream would download it again every poll. A delta format fixes the size but brings its own protocol (a base, a chain, resynchronisation after a gap, rollback across deltas).

## Decision

**One snapshot document, one sequence number, full every time, carrying only what downstreams must refuse.**

```json
{
  "format": 1,
  "sequence": 42,
  "issued": "2026-09-30T12:00:00Z",
  "policy": "sha256:…",
  "withdrawn": [
    {"purl": "pkg:cargo/cfg-if@1.0.0", "sha256": "…", "state": "recalled",
     "reason": "policy: OSV advisory MAL-2026-0100 (malware): …", "since": "2026-09-30T11:58:00Z"}
  ],
  "signature": {"algorithm": "Ed25519", "keyId": "…", "value": "…"}
}
```

- **What is withdrawn, not what is released.** A layer 3 needs to know what to refuse from its own cache; everything else it gets through the gate, which applies the released set itself. The withdrawn set grows with recalls, not with the store, so the whole document stays small and a change is one small download.
- **Full, not delta.** Small enough that the simplest format is the right one: a downstream holding sequence 41 that misses 42 loses nothing by taking 43.
- **One sequence number** across everything in it. It goes up by one whenever the withdrawn set or the policy digest changes, never otherwise, and never down. The server keeps it in `snapshots/sequence` and writes every snapshot it issues to `snapshots/<seq>.json` (ADR-0012). **Rollback** means a validly signed document with a lower sequence than one already accepted: refused.
- **The policy is referenced by digest**, not copied: the gate enforces it; a downstream only needs to notice that it changed, and team rules (E8) will need the digest to say which baseline they were checked against.
- **Signing** is the sidecars' scheme (ADR-0012): Ed25519 with the server's key over the JSON document as the in-tree writer emits it, without its `signature` member, which is appended last. The writer is deterministic (object members in the order written, no whitespace), so there is one encoding and nothing to canonicalise.
- **Served** on the data plane as `GET /-/sluis/snapshot` with an `ETag` of its sequence, polled with `If-None-Match` every 30 to 60 seconds (spec 002, Req 13): an unchanged snapshot is a `304` with no body.
- **Facts** are not in it; E10 decides whether they are a second document with its own sequence or members of this one.

**Release state is asked per package.** `sluis audit --server` asks the gate `GET /-/sluis/state/<registry>/<name>?versions=a,b`, and the gate answers each version's state (released, held, recalled, blocked, or unknown) with its native hash, from the book of records. It is a read on the data plane like any other (ADR-0008), costs one request per locked package, and needs no copy of the released set anywhere. An audit in server mode therefore needs the server; the standalone mode (E2b) is what works without one.

**The staleness rule** (spec 001, Req 7): a downstream that hasn't refreshed its snapshot for 10 minutes refuses artifacts it hasn't cached, and keeps serving cached ones not in the withdrawn set. A server that is merely slow must not stop builds that only need what they already have; one that is gone must not let a downstream take new artifacts it can't check against a recall.

**The server's key, until E7.** The downstream verifies every snapshot against the server's public key. Until E7 brings key management, it **pins the key it sees first** (`/-/sluis/key`, recorded in `$XDG_STATE_HOME/sluis/server.pub`) and refuses any other afterwards; `sluis proxy --server-key HEX` pins it explicitly instead, which is what a deployment should do. Trust on first use is a known weakness: a downstream whose first contact is with an impostor pins the impostor. On loopback in M2 that requires an attacker already on the machine; E7 replaces it with keys distributed with the enrollment, and rotation with overlap.

## Consequences

- Polling costs a `304` almost always, and a change costs one small document for every downstream.
- A recall reaches every downstream within a poll interval and is enforced even for artifacts in their own caches.
- Server-mode audit makes one request per locked package. For a large lockfile that is hundreds of requests to a nearby server: fine on loopback and on the organization's network; if it is ever too slow for distant CI, a batch endpoint is the fix, not a bigger snapshot.
- A downstream offline for longer than 10 minutes serves only its cache, and on reconnect checks what it served offline against the new snapshot (retro-check).
- Trust on first use for the server's key stays until E7, stated as such.
