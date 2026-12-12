# Logs

Every sluis log is a db-core column table (ADR-0023), written by the process that logs. There are no JSON-lines files any more. These tables are not shipped to Grafana or MDR: the operational and security lines are, see [logging.md](logging.md) (ADR-0035).

| Table | Where | One row is | Durable |
|---|---|---|---|
| `upstream` | server, `sluis dev` | one fetch from a registry | synced once a second |
| `decisions` | server, `sluis dev`, `sluis server release`… | one change of state, a reload, an incident, a git request | fsynced per event |
| `downloads` | server (the gate) | one artifact handed to a downstream, and to whom | fsynced per event |
| `served` | proxy, `sluis dev` | one artifact handed to a package manager | synced once a second |

On macOS, `sluis-bar` runs the proxy under launchd and its stdout and stderr go to `~/Library/Logs/sluis/proxy.log`; under `brew services` (Linux) they go to `$(brew --prefix)/var/log/sluis-proxy.log`. That text log is not one of these tables ([onboarding](onboarding.md#run-it-as-a-service-on-macos-with-a-menu-bar-icon)).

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

### Git fetches

A git fetch (ADR-0032) writes a `downloads` row for each commit it asks for, once the pack is served: `purl` is `pkg:github/OWNER/REPO@COMMIT` (another host: `pkg:generic/REPO@COMMIT?vcs_url=git%2Bhttps://HOST/OWNER/REPO@COMMIT`), so `sluis sbom check` counts its users like any package. The pack's hash stands in `sluis-sha256`. An advertisement (`GET info/refs`) and a refusal write no `downloads` row.

Every git request, refused ones included, writes a `decisions` row with `event=git`: `repo`, `call` (`advertise` or `fetch`), `verdict` (`served`, `refused` or `error`), `status`, `who` and the `commits` a fetch asked for.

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
```

A row waits in the write-ahead log until the hour it arrived in closes. Every minute the holding process drains the spool and writes closed hours to `live/`; every hour it merges closed days into `archive/` and drops days older than `log-retention-days` (default 30, in `server.toml`). Hours and days are those of **arrival**, not of the event.

So a Parquet reader such as DuckDB sees an hour only after it has closed and the next maintenance tick has run (up to a minute later). The process that holds the table sees every row at once, write-ahead log included: that is what the statistics page queries.

## Querying on the web

The [query screen](web.md#the-query-screen) runs one `SELECT` over a table the process holds: `upstream` and `decisions` in `sluis dev` and on a server, and `served` in `sluis dev` or `downloads` on a server. One query reads one table; to join tables, for example on `request_id`, use DuckDB below.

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
