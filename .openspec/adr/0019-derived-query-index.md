# 0019: A derived query index in a db-core row table on the server (amends ADR-0012)

**Status:** Accepted · **Date:** 2026-11-27 · **Amends:** [ADR-0012](0012-no-database.md)

## Context

ADR-0012 says "no database": the signed sidecar is the record, logs are JSON lines, queries are answered from an in-memory index built at startup. That holds for the record. The query side (E10: blast radius, history, SBOM enrichment, spec 002 Req 10) needs an index that survives restarts and answers without re-reading every sidecar and log. ADR-0012 already names the way out: "a read-only index built from the files, not a second source of truth". This ADR states that precisely, so the index cannot drift into being the truth.

## Decision

The server keeps a **derived index** in a [t-rust-db/db-core](https://github.com/t-rust-db/db-core) **row table**, built from the signed records, `decisions.jsonl`, `served.jsonl`, `upstream.jsonl` and the OSV data.

1. **Derived, never the truth.** It can be rebuilt at any time from those files. Losing or corrupting it loses nothing: the server deletes it and rebuilds.
2. **The gate never decides from it.** Release, hold, block and recall decisions stay on the signed records (ADR-0004, ADR-0012). The index serves queries and reports only.
3. **One writer, many readers.** One server process writes it; the query endpoints read it. With two instances (E8-S6) the second serves reads only, as for sidecars.
4. **Servers only.** Proxies keep no index: they get the snapshot (ADR-0013) and, offline, the signed fact snapshots (E10, story 2).
5. **Not in the backup set.** Spec 002 Req 19 copies the files; the index is rebuilt after a restore.

### db-core qualifies under ADR-0001

db-core is a row-table format and library, not an engine with a server, a query planner or a network stack. It is the same crate FRANK uses for `iocs.db` and `registry.db`. Admitting it is gated on a spike check: its transitive dependencies must pass `cargo-deny` and `cargo-vet` as ADR-0001 requires, and its write path must hold sluis's load. The dependency enters with the implementing story, not with this ADR; ADR-0001's table lists it as the one allowed storage dependency, for this index only.

### Rejected alternatives

- **SQLite (C library, via rusqlite).** A C build in the supply chain proxy's own tree, which ADR-0001 rejects for `aws-lc-rs` on the same grounds, plus a SQL engine's attack surface.
- **A Rust SQLite port (sqlite-rs and similar).** Avoids C but is an immature, large dependency tree for a feature that needs keyed rows and scans.
- **An in-memory index only.** Rebuilt at every start: startup grows with the store and the logs, and history queries must replay the JSON lines each time. ADR-0012 accepted this at first scale; the E10 query load does not fit it.
- **A database on every proxy.** A proxy's job is to serve what the server decided. A local index would be a second copy that can disagree with the signed snapshot.

## Consequences

- ADR-0012's "no database" stands for the record. Its "Not needed" note on the db-core table format is amended: db-core is allowed here, as an index, nowhere else.
- A rebuild path and a test that deletes the index and compares query answers before and after are part of the implementing story.
- The spike's numbers (dependency tree against ADR-0001, write path against sluis's load) are recorded by that spike in its own findings, and this ADR is revised if they fail.
