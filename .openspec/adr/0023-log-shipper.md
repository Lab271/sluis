# 0023: A log shipper writes the three JSON-lines logs into db-core striped column tables

**Status:** Accepted · **Date:** 2026-11-27

## Context

sluis appends `upstream.jsonl`, `served.jsonl` and `decisions.jsonl` and rotates them after `log-retention-days` (ADR-0012). That is enough to operate, not to query what the server fetched, who got it and why it was recalled over months. ADR-0012 left the way out: "Batching, Parquet and object storage belong to an external shipper, later", none of it a sluis dependency.

ADR-0019 adds a derived row index for what is true now. History over months is a different shape of data (append-only, filtered by time, scanned in bulk), and db-core already has a table for it: striped column tables, as FRANK keeps its audit and sightings (FRANK ADR-019, ADR-024).

## Decision

**A separate program, `sluis-shipper` (`tools/sluis-shipper`), reads the three JSON-lines logs and writes three db-core tiered column tables:** `upstream`, `served`, `decisions`. Hour files go to `live/date=…/hour=…/`, closed days are merged into `archive/date=…/`, and whole days are dropped by each table's retention.

- **Only logs.** It reads the log directory and nothing else (not the store, sidecars, snapshots or OSV data, which ADR-0019's index covers) and never writes to it. sluis does not know it exists.
- **Not a sluis dependency.** It is its own package with its own workspace and lockfile, excluded from the sluis workspace, so db-core never enters sluis's dependency tree (ADR-0001). It builds against `sluis-core` by path, for the JSON parser, RFC 3339 and the torn-tail-safe line reader, as spike 006 does. db-core is a git dependency pinned by tag (not on crates.io), with `default-features = false, features = ["ingest", "engine-column"]`: no required dependencies, no S3, no TLS, no async runtime. `sluis-policy.toml` allows that one source, and `sluis audit` checks the shipper's lockfile in CI.
- **One writer.** A db-core table has one writer (a lock on the table directory); the shipper is it. The server never writes the tables.

### Schema

The same seven columns in each table, sorted by `at`:

| Column | Type | From |
|---|---|---|
| `at` | timestamp (ns), not null | `ts` |
| `src` | text, not null | the inode of the log file |
| `off` | int64, not null | byte offset of the line in that file |
| `request_id` | text | `request-id` (ADR-0018) |
| `purl` | text | `purl` |
| `event` | text | `event` |
| `fields` | text (JSON) | every other member, as one object; NULL if none |

`at` is the time in the line. db-core partitions by *arrival* time (when the shipper writes), so a backlog shipped after a restart lands in today's partition and retention counts from then. A downstream's uploaded `served` lines keep their `upload` member, which carries the identity they arrived under, inside `fields`.

### Offsets, crashes, rotation

- **Per file, by inode.** The shipper keeps an offset per file in `<out>/ship/<table>.state`, saved by temp file, `fsync` and rename. The inode survives sluis's daily rotation rename, so the tail of the old file is finished and the new file starts at 0. A file shorter than its offset was replaced and is read from its start. State for files that no longer exist is dropped.
- **No line lost, none twice.** Before a batch, the shipper writes `<table>.inflight` (inode and start offset). It appends the rows, makes them durable (`sync`), saves the offset, deletes the marker. A crash in between leaves the marker: on restart the shipper asks the table for the `off` values it already holds from that start and skips them. The `(src, off)` pair is the key.
- **A torn last line waits** for its newline (the reader returns only complete lines).
- **An invalid line** (not JSON, not an object, no `ts`) is skipped, named on stderr, and counted; it is not retried. The JSONL files stay the source of truth until retention removes them.

### Flush, compaction, retention

The shipper ships every 5 seconds, `flush`es closed hours to Parquet every minute and `compact`s (merges closed days, drops days past retention) every hour. **A row sits in the table's WAL until its hour closes**, so a file reader such as DuckDB sees an hour only after it ends; the table's own `query` sees WAL rows at once. Losing the shipper's volume loses at most the unflushed hour, which the JSONL files still hold: delete the state and tables and it re-ships.

Retention is per table and independent of `log-retention-days`: `upstream` 90 days, `served` 180, `decisions` 400 (who recalled what and why), set with `--retention`.

### Reading

The files are plain Parquet, readable by DuckDB or column-rs. `docs/logs.md` has the sample query: `served` joined to `upstream` on `request_id` and `purl`. db-core's own SQL joins on a single column only.

### Relation to ADR-0019 and ADR-0012

They coexist: the row index answers "what is true now and who uses it", the column tables answer "what happened over time". Both are derived from files sluis writes and neither is the record; the gate decides from signed records only. This ADR is the shipper ADR-0012 anticipated: sluis still only appends JSON lines.

### Rejected

- **Shipping in-process.** Brings db-core into the sluis binary, and a second writer into a process that already has the logs. ADR-0012 rejected the in-app route.
- **db-core's `Table::follow` as the whole shipper.** It keeps an offset but replays a batch after a crash, so rows would duplicate; the `(src, off)` marker closes that.
- **A lines table (no schema).** Infers columns per file; the join columns would not be stable.
- **Fluent Bit or an OpenTelemetry Collector.** Possible destinations, but the point is db-core's striped layout, shared with FRANK.

## Consequences

- One more thing to run on the server's VM, with its own state directory. Running it in the local stack and on STACKIT needs the local-stack work (#243) and is tracked there.
- A second table format next to ADR-0019's row table, both db-core.
- `make test-shipper` and a `shipper` CI job cover it; `make test` does not build it.
