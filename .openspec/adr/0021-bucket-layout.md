# 0021: Bucket layout: a quarantine bucket and a released bucket, ecosystem as prefix

**Status:** Accepted · **Date:** 2026-11-27 · **Issue:** #242 · **Amends:** ADR-0012 choice 1 · **Amended:** 2026-12-03 (third bucket for the logs)

## Context

#145 puts blobs in S3 (Garage in tests, STACKIT Object Storage in production). ADR-0012 choice 1 keeps an artifact's state as a field in the signed sidecar, because S3 has no rename: the path never changes and release is a re-signed sidecar. The proposal was one bucket per ecosystem plus a quarantine bucket. That makes release a copy and delete across buckets. Is the gain worth it?

| | One bucket, state in sidecar (ADR-0012) | Two buckets: quarantine + released, ecosystem prefix | Five buckets: one per ecosystem + quarantine |
|---|---|---|---|
| Release | re-sign one sidecar | copy blob and sidecar, verify hash, delete | same as two |
| Data plane credential | reads everything, including quarantined bytes | reads `released` only; cannot serve quarantine | same as two |
| Lifecycle | one rule set | quarantine expires by rule; released keeps | same as two |
| Blast radius of a leaked key | everything | one bucket | one ecosystem |
| Buckets, key sets, rules to run | 1 | 2 | 5 |

The gate is one process that holds the credentials for all ecosystems, so splitting released per ecosystem only shrinks the blast radius of the data-plane key, and that key is already read-only (ADR-0008). Four more buckets would buy little. Splitting quarantine from released buys something real: **the credential that serves the internet physically cannot read unreleased bytes.**

## Decision

**Two buckets, `sluis-quarantine` and `sluis-released`** (suffixed per deployment, e.g. with the account id, as bucket names are global). Inside each, the object key is `<ecosystem>/sha256/<2>/<hash>` for the blob and `…/<hash>.cdx.json` for its sidecar (cargo, npm, pypi, go). Ecosystem is a prefix, not a bucket.

### Access scoping

| Principal | quarantine | released | Notes |
|---|---|---|---|
| Data plane (serves downstreams) | none | `GetObject`, `ListBucket` | cannot serve quarantine, whatever a bug does |
| Gate (intake, scan, release, recall) | read, write, delete | write on release only; read | the one writer (below) |
| Backup | read | read | no write, no delete |
| Gate, logs | none | none | `sluis-logs` only: read, write, delete, on a key of its own |

On STACKIT these are separate access keys on separate credential groups with bucket-scoped policies; on Garage, separate keys with per-bucket allow flags. While the data plane and the gate are one process (today), the split is enforced by which key each code path uses; it becomes a process boundary when they split (E8-S6).

### Release and recall

Release, in this order:

1. Copy the blob quarantine → released.
2. Read the copy back and **verify its hash** (the bucket is outside sluis's control).
3. Write the sidecar into released, signed, `state = released`. **This is the commit point.**
4. Delete the quarantine blob and sidecar.

Sidecars still carry state (ADR-0012 stands): `quarantined` lives in the quarantine bucket, `released` in the released bucket, `recalled` and `blocked` as a re-signed sidecar in place. A released-bucket object is served only if its sidecar says `released`.

**Crash recovery**, decided at startup and on every rescan by what exists where:

| Found | Meaning | Action |
|---|---|---|
| Blob in quarantine only | not released | still quarantined |
| Blob in released, no sidecar | crash before step 3 (ADR-0012: interrupted, treated as quarantined) | never served; delete it, release is retried |
| Sidecar `released` in released, blob also in quarantine | crash before step 4 | delete the quarantine copy |
| Blob and sidecar in both | same, resolved by the released sidecar | as above |

So the artifact is never visible in neither place (the quarantine copy is deleted only after the released sidecar exists) and never served from both (only a released sidecar makes it servable).

**Recall** is a state change in place: the sidecar is rewritten and re-signed `recalled`, the server stops serving it. The data-plane key could still read the bytes, which is why serving checks state in the server, not in IAM alone. A later sweep may copy a recalled blob back to quarantine; that is housekeeping, not part of the recall's guarantee.

### Where the rest lives

- **Sidecars:** next to their blob (same bucket, same prefix).
- **Logs:** the gate's local disk, or with `log-store = "s3://bucket/prefix"` a third bucket, **`sluis-logs`** (suffixed like the others), one folder per table under the prefix: `logs/<table>/` for `upstream`, `decisions`, `downloads`, `served` (ADR-0023). Not the artifact buckets: the data plane has no business reading who downloaded what. Its key is a third one, held by the gate only, with no access to the artifact buckets and the data-plane key none to this one. The write-ahead log and lock stay on the gate's local disk (ADR-0023), so the bucket holds only closed hours (`live/`) and closed days (`archive/`).
  - **Retention** is sluis's: it drops days past `log-retention-days` (30 by default). A lifecycle rule on `logs/<table>/live/` and `logs/<table>/archive/` (`log-retention-days` + 5 days) is a backstop only; never one on `logs/<table>/` as a whole, which would expire the table manifest.
  - **Backup:** no versioning, no replication by default. The logs are an account, not the record (ADR-0012); a lost log bucket loses history, never state. Turn versioning on for `decisions` if that history is audit evidence.
- **Signing key, snapshots, metadata mirror, configuration:** the gate's local disk, as in #145 phase 1. **The signing key never goes in a bucket the data plane can read**; if snapshots or the mirror move to S3 later, they go in a third bucket the data plane may read only for snapshots, never next to the key.
- **No local filesystem cache** in front of the buckets: every read is re-verified anyway, a cache would be one more copy of released bytes to recall.

### One writer

One gate process writes a given bucket and prefix. S3 conditional writes are not on every backend (Garage ignores `If-Match`), so sluis does not rely on them: it uses the in-memory per-artifact lock of ADR-0012 and one writer instance; a second instance serves reads only (E8-S6).

### Backup and restore (#144)

- `sluis-released`: bucket versioning on, so an overwritten or deleted object can be restored; optionally replication to a second region.
- `sluis-quarantine`: no versioning; a lifecycle rule expires objects not released within the quarantine retention (suggest 30 days), the intake can refetch.
- **Restore test:** restore a prefix into a scratch bucket, re-verify every blob against its hash and every sidecar against its signature, compare the count with the sidecars' index. A restore that fails this is not a backup.

### Crash-mid-release test (implementation lands with #145)

Against the in-process fake S3 (#145 level 2), inject a failure after each of steps 1, 2, 3 and 4 in turn. After each: restart, run the recovery above, and assert (a) the artifact is served at most from released and only once its sidecar says `released`, (b) no object remains in both buckets, (c) a retried release succeeds and the result equals an uninterrupted one.

## Cost note (STACKIT Object Storage)

Expected size: an assumption, to be replaced by the first measured mirror. Take 500 GB released and 20 GB in quarantine.

- **Storage:** STACKIT Object Storage Premium-EU01 lists €0.0000369777 per GB-hour, about **€0.027 per GB-month**, so ≈ €14 per month for 520 GB. Versioning counts old versions, so it is bounded by how often sidecars are re-signed; sidecars are a few KB.
- **Requests:** I found no per-request charge in STACKIT's published pricing; to be confirmed in the price list when the bucket is created. Release adds one copy, one read, one write and one delete per artifact, a handful of requests, negligible against intake.
- **Egress:** not found in the pages checked (the pricing whitepaper has an egress section whose rates I could not read). To be confirmed. The data plane serves downstreams from the bucket through sluis, so egress is the cost to watch; this is the argument for a cache layer only if the figure turns out to matter.
- Splitting into two buckets does not change the bill: storage and requests are per byte and per call, not per bucket. The log bucket adds compressed Parquet, small beside the artifacts; measure it with the first month of `downloads`.

## Consequences

- Release costs a copy, a hash check and a delete instead of a rewrite; paid once per artifact.
- A leaked data-plane key exposes released bytes only, which downstreams can fetch anyway.
- The gate's key is the sensitive one: it holds write on both buckets. It lives in the gate's environment, never on a downstream.
- ADR-0012 choice 1 is amended, not reversed: state is still a sidecar field, and "released" now also means "located in the released bucket".
- #145 implements this layout; where it differs from the text above:
  - **Sidecars stay on the gate's local disk** in #145, not next to their blobs. Only blobs are in the buckets. The release steps are the same, with the signed local sidecar as the commit point; sidecars in buckets belong to #146 (two instances on one store).
  - **Configuration** is `blob-store` (the quarantine) and `released-blob-store`, each an `s3://bucket/prefix?endpoint=…&region=…`, not a `[storage]` table. `released-blob-store` needs `blob-store`. Without them everything stays local.
  - **Keys:** `<ecosystem>/sha256/<2>/<hash>` in a bucket only; the local layout is `sha256/<2>/<hash>`, so existing stores stay valid.
  - **Crash recovery** runs when the book opens: a released record's quarantine copy is deleted, and a released object no record claims is deleted.
  - **Plain `http://`** is refused unless the endpoint is loopback; `sluis server check` lists the bucket, writes a marker object and deletes it.
  - The blob code is db-core's `Store` (SigV4, credentials from the environment, shared file or IMDSv2), not an in-tree S3 client.
