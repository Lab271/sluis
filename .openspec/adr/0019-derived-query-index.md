# 0019: A derived query index in a db-core row table on the server; amends 0012

**Status:** Proposed · **Date:** 2026-11-27

> Proposed until spike 007 (#212) has numbers. Every `TBD(007)` below is a figure or a go/no-go that spike's `FINDINGS.md` fills in, and the ADR moves to Accepted in the PR that does so.

## Context

ADR-0012 says "no database": the signed sidecar is the record, the logs are the history, and whatever needs fast lookup is an in-memory index rebuilt at startup. It also names the way out: if queries outgrow that, "the answer is a read-only index built from the files, not a second source of truth", and a persisted index "again derived from the sidecars".

E10 (#185) is where they outgrow it: an SBOM of 500 components assessed against state, advisories then and now, first seen and users (#215); "who uses X" and "known bad when cached" (#216); the read side of the admin view (#217). An in-memory index loses what the logs hold across restarts and cannot be queried by an endpoint without a rebuild. An index that persists and answers queries needs the principle of ADR-0012 stated precisely, or it drifts into being the truth.

## Decision

**The server keeps a db-core row table as a derived index** of the signed sidecars, the `decisions`, `downloads` and `upstream` log tables (ADR-0023) and the OSV data. Four rules keep it an index:

1. **Rebuildable at any time** from those files. Losing or corrupting the table loses nothing; the server rebuilds it, and a table that does not open is deleted and rebuilt.
2. **The gate never decides from it.** Release, hold and recall stay on the signed records and snapshots (ADR-0004, ADR-0012, ADR-0013). A wrong or stale row can mislead a report, never release a version.
3. **One writer.** The server process writes it (db-core tables have one writer); the query endpoints read it. A second instance (E8-S6) serves reads only.
4. **The server only.** Proxies keep no index. They get the snapshot and, offline, the signed fact snapshots of E10 story 2.

The index is a `t-rust-db/db-core` **row table**, the same engine FRANK uses for `iocs.db` and `registry.db`, in `$XDG_DATA_HOME/sluis/index/` (`/var/lib/sluis/index` as a service). It is updated as records and log lines are written, in the background, off the request path unless spike 007 says otherwise (`TBD(007)`: write rate at 200 developers with a 1,000-artifact burst; batching that made the difference). It sits next to the striped column tables of #241, which hold history over months; the index answers "what is true and who uses it now", the tables answer "what happened over time".

**Measured by spike 007** (#212), on a laptop and a small Linux VM:

| Load | Result |
|---|---|
| Writes at 200 developers, burst of 1,000 artifacts in a minute | `TBD(007)` |
| Rebuild from 100k sidecars and a year of logs | `TBD(007)` |
| Reads while writing: SBOM of 500, `who uses X`, held this week by rule, one package's history | `TBD(007)` |
| `kill -9` mid-write: opens, or is rebuilt | `TBD(007)` |

### Alternatives rejected

- **C SQLite (rusqlite, libsqlite3-sys).** A C build and a large, fast-moving codebase in a tool whose point is a small audited dependency tree (ADR-0001); it is the first candidate ADR-0012 turned down.
- **sqlite-rs.** Pure Rust, but a SQL engine's surface for a handful of fixed queries, and a second table format next to the one FRANK and #241 already use. The issues of E10 were first written against it; the spike measures db-core instead.
- **An in-memory index only (the status quo of ADR-0012).** Fine for the gate, which stays on it. It forgets the logs at every restart, so "known bad when cached" and "state over time" would mean replaying a year of logs per start; `TBD(007)` puts the number on that.
- **A database on every proxy.** A laptop cannot be assumed to run or secure one, and the proxy has no business answering for the organization. It would also be a second copy to keep in step with the server's.

## Consequences

- ADR-0012's "no database" is amended, not reversed: no database is the *source of truth*. Its "Not needed" list (a database engine, the db-core table format for sluis itself) is superseded for the derived index only; sidecars, snapshots, configuration and logs keep their place and the state table of ADR-0012 gains one row, the index, "rebuilt, never the record".
- ADR-0001's dependency list gains **db-core (row table)**, and spec 002 Req 6 names the index. db-core qualifies if spike 007 confirms its dependency tree and write path meet ADR-0001: no async runtime, no C build, no arrow/parquet/object_store/TLS stack for the row table (`TBD(007)`: the crate list). If it does not, the ADR stays Proposed.
- Backup (002/Req 19) does not include the index; restore rebuilds it.
- A bug in the index shows as a wrong report, so each query is tested against a rebuild from the files: index and rebuild must agree.
