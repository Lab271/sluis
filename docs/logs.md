# Querying the logs over months

sluis appends `upstream.jsonl`, `served.jsonl` and `decisions.jsonl` and rotates them (ADR-0012). To query them over months, run the shipper (ADR-0023). It reads those three files and nothing else.

```bash
cd tools/sluis-shipper
cargo build --release
./target/release/sluis-shipper \
  --log-dir "$XDG_STATE_HOME/sluis/log" \
  --out-dir /var/lib/sluis/log-tables \
  --retention upstream=90,served=180,decisions=400
```

`--once` ships what is there, flushes and exits. Without it the shipper runs until stopped: it ships every 5 seconds, writes closed hours to Parquet every minute, and merges closed days and applies retention every hour. It must be the only process using `--out-dir`.

## Tables

`upstream`, `served` and `decisions`, each under `--out-dir/<table>/` as plain Parquet: `live/date=…/hour=…/` for closed hours, `archive/date=…/` for closed days.

| Column | Meaning |
|---|---|
| `at` | the line's `ts` |
| `src`, `off` | the log file's inode and the line's byte offset; the shipper's key |
| `request_id` | `request-id`, the join between layers (ADR-0018) |
| `purl`, `event` | as in the log |
| `fields` | every other member as one JSON object |

A row is in a Parquet file only once its hour has closed; until then it sits in the table's write-ahead log. Query closed hours with DuckDB or column-rs.

## Sample: what was served, and what the server fetched for it

```sql
SELECT s.at, s.purl, s.request_id, u.at AS fetched_at, u.fields AS fetch
FROM read_parquet('/var/lib/sluis/log-tables/served/**/*.parquet')   s
JOIN read_parquet('/var/lib/sluis/log-tables/upstream/**/*.parquet') u
  ON s.request_id = u.request_id AND s.purl = u.purl
ORDER BY s.at DESC
LIMIT 20;
```

Fields inside `fields`: `json_extract_string(fields, '$.who')`.

## Restart, rotation, bad lines

The shipper keeps an offset per file (`<out-dir>/ship/`), so a restart continues where it stopped, a rotation finishes the old file and starts the new one, and a crash mid-batch neither loses a line nor writes one twice. A line that is not a JSON object with a `ts` is skipped and named on stderr. To start over, stop the shipper and delete `--out-dir`; the JSONL files are the source of truth.
