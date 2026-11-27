# 0023: Logs are db-core tables, local or in S3

**Status:** Accepted · **Date:** 2026-11-27

## Context

sluis appended `upstream.jsonl`, `served.jsonl` and `decisions.jsonl` and rotated them after `log-retention-days` (ADR-0012). That is enough to operate, not to ask what the server fetched, who got it and why it was recalled, over months. A proxy also uploaded its `served.jsonl` to the server's control plane, so the server would know who used what.

ADR-0019 adds a derived row index for what is true now. History is a different shape of data (append-only, filtered by time, scanned in bulk), and db-core already has a table for it: tiered striped column tables, as FRANK keeps its audit log and sightings (FRANK ADR-019, ADR-024). FRANK writes them in-process and queries them with db-core's own engine.

## Decision

**Every log is a db-core tiered column table, written by the process that logs, as FRANK does. The tables are the only log: there are no JSON-lines files.**

| Table | Written by | What one row is | Synced |
|---|---|---|---|
| `upstream` | layer 1 (server, `sluis dev`) | one fetch from a registry | once a second |
| `decisions` | the book (server, `sluis dev`, `sluis server release`…) | one change of state, a reload, an incident | every event |
| `downloads` | the gate (server) | one artifact handed to a downstream, and to whom | every event |
| `served` | layer 3 (proxy, `sluis dev`) | one artifact handed to a package manager | once a second |

The tables live in `$XDG_STATE_HOME/sluis/log/<name>/`. With `log-store = "s3://bucket/prefix"` in `server.toml`, their manifest and Parquet files go to that bucket under `prefix/<name>/` (a bucket of its own, not an artifact bucket; ADR-0021) and only the write-ahead log and the lock stay local, under `log/store/<name>/`.

### Who downloads: the gate logs it

The server no longer takes a downstream's `served` lines. The gate writes `downloads` itself: each `200` for an artifact, with

- `who`: the common name of the client certificate over mTLS (ADR-0007), else the peer's IP address;
- `peer`: the peer's IP address;
- `purl` and `sluis-sha256`: what, by the hash of the bytes handed out.

A `HEAD`, an index or metadata answer and a refusal log nothing. The developer's own `served` table stays on their machine: what the local user installed is theirs. The uplink, the control plane's `/control/v1/audit-log` endpoint and `sluis proxy --control`/`--upload-interval-ms` are removed.

### Schema

The same five columns in each table:

| Column | Type | From |
|---|---|---|
| `at` | timestamp (ns), not null | the event's `ts`; the sort key |
| `event` | text | `event` |
| `request_id` | text | `request-id` (ADR-0018) |
| `purl` | text | `purl` |
| `fields` | text (JSON), not null | the whole event, `schema` and `ts` included |

`fields` gives back exactly what was logged, so a reader needs no other column; the other three are copies for filters, joins and sorting.

### Writing, durability

- **One writer per table.** db-core locks the table directory. A second process (an administrator's `sluis server release` next to a running server) finds it held and appends to `<name>.spool` (mode 0600) instead; the holder moves the spool into the table on its next maintenance tick, as FRANK's audit log does. A spool cut short by a crash is finished on the next tick, never applied twice.
- **Durability.** `decisions` and `downloads` are fsynced before the append returns: a change of state, and the server's account of who has what, must survive a crash. `served` and `upstream` are synced once a second, also when no further event comes; a crash loses at most that second.
- **Failure to log never fails a request.** Maintenance errors are reported as operational `error` lines (ADR-0018) and retried next tick.

### Layout, maintenance, retention

A row waits in the table's write-ahead log until the hour it arrived in closes. Every minute, maintenance drains the spool and writes each closed hour as a Zstd Parquet file under `live/`, sorted by `at`; every hour it merges closed days into `archive/` and drops days past `log-retention-days` (default 30). **Hours and days are those of arrival**, not of the event: an event imported today from an old file is kept as long as one logged today.

### Reading

- **In the process that holds the table:** db-core's query engine on the local table, WAL rows included. The statistics page (#240) counts the last 24 h of `decisions` and `downloads` (or `served` in `sluis dev`) this way.
- **From another process:** `logs::read` opens a snapshot without taking the lock and sees the WAL too, for a local table.
- **Outside sluis:** the Parquet files are plain Parquet; `docs/logs.md` has DuckDB queries, a closed hour being visible there once it is written.

### Migration

JSON-lines files left by sluis 0.28 and before (`<name>.jsonl`, rotated `<name>-YYYY-MM-DD[.n].jsonl`) are imported once, oldest first, when the table is first opened, then moved to `<name>.jsonl.imported/`. A torn last line or a line that is not a JSON object is skipped. An import cut short resumes where it stopped.

### S3

db-core signs and speaks S3 itself (SigV4, no SDK) over plain `http://`, which is enough for Garage on a private network. An `https://` endpoint, and AWS's own, goes through sluis's rustls client with the Mozilla roots (ADR-0001, ADR-0020), carrying db-core's HTTP/1.1 exchange: no HTTP library or async runtime is added. Credentials and endpoint come from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_ENDPOINT_URL`, `AWS_REGION`, or from the URI's query (`?endpoint=…&region=…`).

### Dependency

db-core is a git dependency pinned by tag, the commit recorded in `Cargo.lock` and `sluis-policy.toml` (not on crates.io), with `default-features = false` and `ingest`, `engine-column`, `storage-column-write`, `storage-s3`. With those it brings one crate, `memmap2`. `deny.toml` allows its git source, and cargo-vet exempts `memmap2` (ADR-0001).

### Relation to ADR-0019 and ADR-0012

They coexist: the row index answers "what is true now and who uses it", the column tables answer "what happened over time". Neither is the record; the gate decides from signed records only. ADR-0012's "no database" stands for the record: the logs are an account of it.

### Rejected

- **A separate shipper that reads the JSON-lines files.** Built first (an earlier version of this ADR): two copies of every event, offsets per inode, crash markers and a second program to run, all to keep db-core out of the binary. FRANK writes its tables in-process; so does sluis.
- **Keeping JSON lines next to the tables.** Two formats of the same events, one of them not queryable.
- **Uploading a downstream's `served` log to the server.** The gate already sees every download and who asked; a developer's local log is not the server's business.
- **Fluent Bit or an OpenTelemetry Collector.** Possible destinations, but the point is db-core's striped layout and engine, shared with FRANK.

## Consequences

- db-core is in sluis's dependency tree, pinned and audited like mvl-rust.
- `jq` on a log file is gone: `logs::read`, the statistics page or DuckDB instead (docs/logs.md).
- A file reader sees an hour only after it closes and maintenance writes it; the holding process sees every row at once.
- The server's `downloads` table is its account of who has which artifact, which an incident or a recall can query.
- Nothing extra runs next to the server: no shipper to deploy in the local stack or on the VM.
