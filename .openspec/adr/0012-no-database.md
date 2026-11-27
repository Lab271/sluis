# 0012: No database: the sidecar is the record, TOML configuration, JSON-lines logs, memory for the rest

**Status:** Accepted · **Date:** 2026-09-30

## Context

E3 makes the gate real: artifacts enter quarantine, get released, and later can be recalled (ADR-0003); each has a signed CycloneDX sidecar (002/Req 6). The vision and spec 002 assumed a database as the source of truth for the artifact record, with the sidecar generated from it.

A database is one more thing to secure, back up and keep consistent with the files next to it, and every candidate (sqlite through rusqlite, an embedded store, an event-log store) is a dependency that ADR-0001 would have to admit. Meanwhile every piece of state sluis keeps already has an obvious home: artifacts are immutable blobs, one artifact's record is small and self-contained, configuration is edited by humans and belongs in git, and logs are append-only.

## Decision

**sluis has no database.** The filesystem (or, from E8-S5, S3) is the truth; whatever needs fast lookup is an in-memory index rebuilt from it.

| What | Where (XDG, ADR-0006) | Written | Changes |
|---|---|---|---|
| Artifact | `$XDG_DATA_HOME/sluis/store/sha256/<2>/<hash>` | once, on first fetch | never; deleted only by garbage collection |
| **Sidecar = the artifact record** | `…/<hash>.cdx.json`, CycloneDX + an Ed25519 signature | on first fetch | rewritten (temp file + rename) and **re-signed** at every state or fact change |
| Upstream metadata (the mirror of 002/Req 7) | `$XDG_DATA_HOME/sluis/metadata/<registry>/<name>` + ETag | per package | when upstream publishes versions |
| Configuration: server, policy, exclusions, kill switch, team rules, CI trust | `$XDG_CONFIG_HOME/sluis/*.toml`, kept in git | by humans (`sluis admin`, editor) | reload on `sluis server reload` (ADR-0008), diff logged to `decisions.jsonl` (002/Req 15 level 0) |
| Snapshots: policy, release state, facts | `$XDG_DATA_HOME/sluis/snapshots/<seq>.json` + signature | on change | never (next sequence number instead) |
| Logs | `$XDG_STATE_HOME/sluis/log/{upstream,served,decisions}.jsonl` | appended | never; rotated daily |
| Ephemeral: released-versions index per package, rate limits, sessions, one-time codes | memory | constantly | constantly |

The server's store lives under `$XDG_DATA_HOME`, not `$XDG_CACHE_HOME` like the downstream's (ADR-0006): the server's mirror is retained data that must survive (002/Req 7), the downstream's store is a cache it can refill from the layer above. Accordingly the downstream's store writes without `fsync` (a torn entry is refused when it is read, because every read re-hashes, and fetched again), while everything the server keeps, the mirror, the sidecars, the keys and the logs, is synced. As a system service the server uses `/var/lib/sluis` for both store and metadata.

**The sidecar holds everything about one artifact:**

- package URL (purl), sluis hash, native hash, origin, first-seen time, publish time, licence
- advisories and other facts
- **state**: `quarantined` / `released` / `recalled` / `blocked`, with reason and time

"Available" means `state = released`.

**At startup** the server reads all sidecars once and builds the in-memory index. The index is a cache of the filesystem, never the other way round. For about 100k sidecars that takes seconds.

**History** ("who recalled this, when, why") is in `decisions.jsonl`, not in the sidecar, which only holds the current state.

### Three choices

1. **State as a field in the sidecar, not a folder move.** A rename between `quarantine/` and `released/` is atomic on a filesystem, but S3 (E8-S5) has no rename, only copy + delete. A field works on both, and the blob path stays the hash.
2. **Re-signing at every state change.** A downstream must be able to trust a recall. It costs one Ed25519 signature per change, with `ring` (ADR-0001).
3. **One writer process for sidecars.** Concurrent changes to one artifact (a rescan and a recall) are serialised by an in-memory lock per artifact. With two instances (E8-S6), the second serves reads only.

### Logs: decoupled at the file

- sluis only appends JSON lines. Batching, Parquet and object storage belong to an external shipper, later: Fluent Bit (CNCF), an OpenTelemetry Collector, or a small own tool on t-rust-db/db-core#566. None of them is a sluis dependency.
- The in-app and hybrid (OpenTelemetry SDK) routes are rejected: they bring in the arrow/parquet/object_store/TLS dependencies that ADR-0001 excludes.
- A downstream uploads its own `served.jsonl` by tailing it (E3-S8), because a laptop can't be assumed to run a shipper.

### Not needed

A database engine (db-storage, sqlite, rusqlite), an event-log store, a new crypto ADR (ADR-0001 already lists `ring`'s Ed25519), and the db-core table format for sluis itself. db-core#566/#567 remain possible destinations for shipped logs, nothing more.

## Consequences

- **Backup is a copy** (002/Req 19): the store with its sidecars, the metadata, the snapshots, the configuration and the keys, plus the logs. There's no database dump to keep consistent with the files; a sidecar written after the copy started is at worst one state change behind, and the next re-verification or rescan catches up.
- **Crash safety is per file.** A sidecar rewrite is temp file + `fsync` + rename, so a crash leaves the old or the new record, never half of one. An artifact blob without a sidecar is an interrupted intake and is treated as quarantined.
- **Queries across artifacts** (blast radius, history, SBOM enrichment, 002/Req 10) are answered from the in-memory index and the logs. If they outgrow that, the answer is a read-only index built from the files, not a second source of truth.
- **Startup time grows with the store.** Reading every sidecar is fine at the scale of one organization; a much larger store would need a persisted index, again derived from the sidecars.
- Configuration changes are reviewable in git and auditable in `decisions.jsonl`, which is the level-0 access of ADR-0008.

## Amendment: one record per artifact (2026-10-01, #117)

A record is per **artifact**, not per version. cargo and npm have one artifact per version, so for them the two are the same and their sidecars are unchanged. PyPI has several (an sdist and a wheel per platform), each with its own hash: their records carry the file name, as a `sluis:file` property and as the purl `file_name` qualifier (`pkg:pypi/numpy@2.1.0?file_name=numpy-2.1.0-cp312-cp312-macosx_14_0_arm64.whl`). The book's identity is `(registry, package, version, file)`, with no file for cargo and npm. The baseline still judges by version.

## Amendment: bucket layout on S3 (2026-11-27, #242)

Choice 1 stands (state is a sidecar field), but on S3 the blobs sit in two buckets, quarantine and released; "released" also means "in the released bucket". See ADR-0021.

## Amendment: a derived query index (2026-11-27, #213)

"No database" means no database as the *source of truth*. The server may keep a db-core row table as an index rebuilt from the sidecars and logs, which the gate never decides from. See ADR-0019.

## Amendment: the shipper exists (2026-11-27, #241)

The external shipper this ADR left for later is `sluis-shipper`, a separate package that writes the logs into db-core column tables. sluis still only appends JSON lines. See ADR-0023.
