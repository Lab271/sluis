# Logs

Every sluis log is a db-core column table (ADR-0023), written by the process that logs. There are no JSON-lines files any more.

| Table | Where | One row is | Durable |
|---|---|---|---|
| `upstream` | server, `sluis dev` | one fetch from a registry | synced once a second |
| `decisions` | server, `sluis dev`, `sluis server release`… | one change of state, a reload, an incident | fsynced per event |
| `downloads` | server (the gate) | one artifact handed to a downstream, and to whom | fsynced per event |
| `served` | proxy, `sluis dev` | one artifact handed to a package manager | synced once a second |

The tables live in `$XDG_STATE_HOME/sluis/log/<name>/` (on Linux `~/.local/state/sluis/log/`). The directory is user-only (0700).

## Who downloads

The gate writes one `downloads` row for each artifact it answers with `200`:

| Field | Value |
|---|---|
| `who` | the common name of the client certificate over mTLS (docs/mtls.md), else the peer's IP address |
| `peer` | the peer's IP address |
| `purl` | the artifact's package URL |
| `sluis-sha256` | the hash of the bytes handed out |

A `HEAD`, an index or metadata answer and a refusal log nothing. A proxy keeps its own `served` table on its machine; nothing is uploaded to the server. `sluis sbom check` and the statistics page count users from `downloads`.

## Columns

Each table has the same five columns:

| Column | Type | Meaning |
|---|---|---|
| `at` | timestamp (ns) | the event's `ts`; rows are sorted by it |
| `event` | text | e.g. `fetch`, `served`, `downloaded`, `released`, `recalled` |
| `request_id` | text | `request-id`, the join between layers (ADR-0018) |
| `purl` | text | the package URL, when there is one |
| `fields` | text (JSON) | the whole event as logged, `schema` and `ts` included |

Anything else is inside `fields`: `json_extract_string(fields, '$.who')` in DuckDB.

## Files on disk

```
log/<name>/
  wal/                          rows of the hours that have not closed yet
  live/date=YYYY-MM-DD/hour=HH/ one Parquet file per closed hour (Zstd)
  archive/date=YYYY-MM-DD/      one Parquet file per closed day
log/<name>.spool                events from a second process, waiting to be drained
log/<name>.jsonl.imported/      JSON-lines files of sluis 0.28 and before, after import
```

A row waits in the write-ahead log until the hour it arrived in closes. Every minute the holding process drains the spool and writes closed hours to `live/`; every hour it merges closed days into `archive/` and drops days older than `log-retention-days` (default 30, in `server.toml`). Hours and days are those of **arrival**, not of the event.

So a Parquet reader such as DuckDB sees an hour only after it has closed and the next maintenance tick has run (up to a minute later). The process that holds the table sees every row at once, write-ahead log included: that is what the statistics page queries.

## Querying with DuckDB

What the server handed out in the last week, and to whom:

```sql
SELECT at, purl, json_extract_string(fields, '$.who') AS who
FROM read_parquet('~/.local/state/sluis/log/downloads/**/*.parquet', hive_partitioning = false)
WHERE at > now() - INTERVAL 7 DAY
ORDER BY at DESC;
```

Every user of one version, for a recall:

```sql
SELECT json_extract_string(fields, '$.who') AS who, min(at) AS first, max(at) AS last, count(*) AS downloads
FROM read_parquet('~/.local/state/sluis/log/downloads/**/*.parquet', hive_partitioning = false)
WHERE purl LIKE 'pkg:npm/left-pad@1.3.0%'
GROUP BY who
ORDER BY last DESC;
```

What a proxy served, and what the server fetched for it (run on a machine with both tables, e.g. `sluis dev`):

```sql
SELECT s.at, s.purl, s.request_id, u.at AS fetched_at, u.fields AS fetch
FROM read_parquet('~/.local/state/sluis/log/served/**/*.parquet', hive_partitioning = false)   s
JOIN read_parquet('~/.local/state/sluis/log/upstream/**/*.parquet', hive_partitioning = false) u
  ON s.request_id = u.request_id AND s.purl = u.purl
ORDER BY s.at DESC
LIMIT 20;
```

The decisions about one package:

```sql
SELECT at, event, json_extract_string(fields, '$.reason') AS reason
FROM read_parquet('~/.local/state/sluis/log/decisions/**/*.parquet', hive_partitioning = false)
WHERE purl LIKE 'pkg:cargo/serde@%'
ORDER BY at;
```

## Keeping the tables in S3

In `$XDG_CONFIG_HOME/sluis/server.toml`:

```toml
log-store = "s3://sluis-logs/prod"
```

Each table then keeps its manifest and Parquet files under `s3://sluis-logs/prod/<name>/`. Only the write-ahead log and the lock stay local, under `log/store/<name>/`. Use a bucket of its own, not an artifact bucket (ADR-0021).

Credentials and endpoint come from the environment, as the AWS tools take them: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_ENDPOINT_URL` and `AWS_REGION`. They can also come from the URI's query:

```toml
log-store = "s3://sluis-logs/prod?endpoint=http://garage:3900&region=garage"
```

A plain `http://` endpoint (Garage on a private network) is spoken by db-core directly. `https://` goes through sluis's own TLS client with the Mozilla roots. A location sluis can't use is refused at startup.

DuckDB reads the same files with its `httpfs` extension: `read_parquet('s3://sluis-logs/prod/downloads/**/*.parquet')`.

## One writer, and a second process

The first process to open a table holds its lock. Another process, such as an administrator's `sluis server release` next to a running server, appends to `log/<name>.spool` instead. The holder moves the spool into the table on its next maintenance tick. A drain cut short by a crash is finished on the next tick and never applied twice.

A failure to log never fails a request. A maintenance error is reported as an operational `error` line on stderr (`log_maintenance_failed`, `log_sync_failed`; ADR-0018) and retried on the next tick.

## Upgrading from sluis 0.28

When a table is first opened, the JSON-lines files of 0.28 and before (`<name>.jsonl` and rotated `<name>-YYYY-MM-DD[.n].jsonl`) are imported once, oldest first. They are then moved to `<name>.jsonl.imported/`. A torn last line, or a line that is not a JSON object, is skipped. An import cut short resumes where it stopped. Once you have checked the tables, you can delete the `.imported` directories.

The old `sluis proxy --control` and `--upload-interval-ms` flags are gone, together with the control plane's `/control/v1/audit-log`. The server's `downloads` table replaces what proxies used to upload.
