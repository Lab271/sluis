//! The logs (ADR-0012, ADR-0023, E3-S8): `upstream`, `decisions`, `served`
//! and `downloads`, each a db-core striped column table under
//! `$XDG_STATE_HOME/sluis/log/<name>/`, or with `log-store` set, kept in an
//! object store (`s3://bucket/prefix`, [`crate::objstore`]). The tables are
//! the only log: there are no JSON-lines files any more.
//!
//! A row is one event: `at` (the event's time, the sort key), the columns
//! `event`, `request_id` and `purl` (what a query filters and joins on), and
//! `fields`, the whole event as one JSON object, `schema` and `ts` included,
//! so [`Log::lines`] gives back exactly what was logged.
//!
//! Rules:
//! 1. **One writer per table:** the process that opens it first holds its
//!    lock. Another process (an administrator's `sluis release` next to a
//!    running server) finds it held and appends to `<name>.spool` instead;
//!    the holder moves the spool into the table on its next maintenance
//!    tick ([`Log::maintain`]), as FRANK's audit log does.
//! 2. **Durability:** every append to `decisions` and `downloads` is
//!    fsynced before it returns; `served` and `upstream` are synced once a
//!    second ([`SyncPolicy`], [`Log::spawn_maintenance`]).
//! 3. **Layout:** rows wait in the table's write-ahead log until the hour
//!    they arrived in closes; maintenance writes each closed hour as a
//!    Parquet file under `live/`, sorted by `at` (every minute), and merges
//!    closed days into `archive/`, dropping days past the retention (every
//!    hour). Hours and days are those of arrival: an imported old event is
//!    kept as long as one logged on the day of the import.
//! 4. **Reading:** [`Log::lines`] in the holding process; [`read`] from any
//!    other process, which takes no lock and sees the write-ahead log too
//!    (for a local table). DuckDB reads the Parquet files directly
//!    (docs/logs.md).
//! 5. **Content:** a `schema` version, a UTC `ts`, the `request-id` of the
//!    request at hand (ADR-0018), and never a token or a credential.
//! 6. **Migration:** JSON-lines files left by sluis 0.28 and before
//!    (`<name>.jsonl`, `<name>-YYYY-MM-DD.jsonl`) are imported once, when the
//!    table is first opened, then kept in `<name>.jsonl.imported/`.

use crate::clock::now_unix;
use crate::fsutil::create_private_dir;
use crate::json::{self, Value};
use crate::time::{format_rfc3339, parse_rfc3339};
use db_core::engine::Cell;
use db_core::storage::ingest::{
    Ack, IngestError, Layout, RecordValue, Snapshot, Table, TableOptions, TierOptions, WalError,
};
use db_core::storage::parquet::writer::{ColumnSpec, ColumnType, Compression, WriterOptions};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The schema version every event carries.
pub const SCHEMA: u32 = 1;

/// How often maintenance runs: drain the spool, sync, write closed hours.
pub const MAINTAIN_EVERY: Duration = Duration::from_secs(60);

/// Every this many maintenance ticks, closed days are merged and old ones
/// dropped: once an hour.
const COMPACT_EVERY_TICKS: u64 = 60;

/// Where the JSON-lines files of 0.28 and before are kept once imported.
const IMPORTED_SUFFIX: &str = ".jsonl.imported";

/// Under the log directory, where a table kept in a store has its
/// write-ahead log and lock.
const LOCAL_WITH_STORE: &str = "store";

/// When an append is synced to disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncPolicy {
    /// At every write (decisions, downloads: a state change, or the
    /// server's account of who has what, must survive a crash).
    Every,
    /// At most this often; the rest wait in memory (served, upstream).
    Interval(Duration),
}

impl SyncPolicy {
    /// The policy for `served` and `upstream`.
    pub const BATCHED: SyncPolicy = SyncPolicy::Interval(Duration::from_secs(1));
}

/// The table's columns. `fields` holds the whole event; the others are
/// copies of its members, for filters, joins and sorting.
#[mvl::total]
fn schema() -> Vec<ColumnSpec> {
    let text = |name| ColumnSpec::new(name, ColumnType::Utf8, true);
    vec![
        ColumnSpec::new("at", ColumnType::TimestampNanos, false),
        text("event"),
        text("request_id"),
        text("purl"),
        ColumnSpec::new("fields", ColumnType::Utf8, false),
    ]
}

#[mvl::total]
fn options(retention_days: Option<u32>, clock: fn() -> i64) -> TableOptions {
    TableOptions {
        clock,
        schema: Some(schema()),
        layout: Layout::Tiered(TierOptions {
            sort_key: vec!["at".to_string()],
            retention_days,
            // A window of days skips the files outside it without a read.
            stat_columns: vec!["at".to_string()],
            ..TierOptions::default()
        }),
        parquet: WriterOptions {
            compression: Compression::Zstd,
            ..WriterOptions::default()
        },
        ..TableOptions::default()
    }
}

#[derive(Debug)]
enum Backend {
    Table(Table),
    /// Another process holds the table: events go to this spool file.
    Spool(PathBuf),
}

/// One log: a table this process holds, or the spool of one another
/// process holds.
#[derive(Debug)]
pub struct Log {
    name: String,
    /// The log directory: the table (or its local part), the spool.
    dir: PathBuf,
    policy: SyncPolicy,
    backend: Backend,
    last_sync: Mutex<Instant>,
}

impl Log {
    /// Open (creating) the table `<dir>/<name>`, kept on local disk for ever.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn open(dir: &Path, name: &str, policy: SyncPolicy) -> io::Result<Log> {
        Log::open_in(dir, name, policy, None, None)
    }

    /// Open (creating) the table `name`: under `dir`, or with `store` (a
    /// directory or an `s3://bucket/prefix` URI) under `<store>/<name>`,
    /// its write-ahead log in `<dir>/store/<name>`. Days older than
    /// `retention_days` are dropped at compaction. A table another process
    /// holds gives a log that appends to the spool.
    #[mvl::partial]
    #[mvl::effect(Fs, Net)]
    pub fn open_in(
        dir: &Path,
        name: &str,
        policy: SyncPolicy,
        store: Option<&str>,
        retention_days: Option<u32>,
    ) -> io::Result<Log> {
        let clock = TableOptions::default().clock;
        Log::open_clocked(dir, name, policy, store, retention_days, clock)
    }

    /// [`Log::open_in`] with the clock that stamps each row's arrival, in
    /// nanoseconds: the hour and day a table is written and retained by
    /// (rule 3) are those of the arrival, not of the event's `at`. For
    /// tests, which can't wait for an hour to close.
    #[mvl::partial]
    #[mvl::effect(Fs, Net)]
    pub fn open_clocked(
        dir: &Path,
        name: &str,
        policy: SyncPolicy,
        store: Option<&str>,
        retention_days: Option<u32>,
        clock: fn() -> i64,
    ) -> io::Result<Log> {
        create_private_dir(dir)?;
        let opened = match store {
            None => Table::open(dir.join(name), options(retention_days, clock)),
            Some(location) => {
                let local = dir.join(LOCAL_WITH_STORE).join(name);
                create_private_dir(&local)?;
                let store = crate::objstore::open(&sub_location(location, name))?;
                Table::open_in(local, store, options(retention_days, clock))
            }
        };
        let backend = match opened {
            Ok(table) => Backend::Table(table),
            Err(IngestError::Wal(WalError::Locked)) => Backend::Spool(spool_path(dir, name)),
            Err(e) => return Err(table_error(name, &e)),
        };
        let log = Log {
            name: name.to_string(),
            dir: dir.to_path_buf(),
            policy,
            backend,
            last_sync: Mutex::new(Instant::now()),
        };
        log.import_jsonl()?;
        Ok(log)
    }

    /// The log's name, which is also its table's name in SQL.
    #[mvl::total]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether another process holds the table and events go to the spool.
    #[mvl::total]
    pub fn is_spool(&self) -> bool {
        matches!(self.backend, Backend::Spool(_))
    }

    /// Append one event stamped with the current time.
    #[mvl::partial]
    #[mvl::effect(Fs, Clock)]
    pub fn append(&self, fields: Vec<(String, Value)>) -> io::Result<()> {
        self.append_at(now_unix(), fields)
    }

    /// Append one event stamped `now` (seconds since the epoch): `schema`
    /// and `ts` first, the request id if there is one, then `fields`.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn append_at(&self, now: i64, fields: Vec<(String, Value)>) -> io::Result<()> {
        let mut event = vec![
            ("schema".to_string(), Value::Number(f64::from(SCHEMA))),
            ("ts".to_string(), Value::String(format_rfc3339(now))),
        ];
        if let Some(id) = crate::oplog::current() {
            event.push(("request-id".to_string(), Value::String(id)));
        }
        event.extend(fields);
        let event = Value::Object(event);
        match &self.backend {
            Backend::Table(table) => {
                let ack = match self.policy {
                    SyncPolicy::Every => Ack::Durable,
                    SyncPolicy::Interval(_) => Ack::Memory,
                };
                table
                    .append_row(row(&event), ack)
                    .map_err(|e| table_error(&self.name, &e))?;
                self.sync_if_due(table)
            }
            Backend::Spool(path) => spool(path, &event),
        }
    }

    /// For [`SyncPolicy::Interval`], sync when the interval has passed.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn sync_if_due(&self, table: &Table) -> io::Result<()> {
        let SyncPolicy::Interval(every) = self.policy else {
            return Ok(());
        };
        let mut last = self
            .last_sync
            .lock()
            .map_err(|_| io::Error::other("the log's lock is poisoned"))?;
        if last.elapsed() >= every {
            table.sync().map_err(|e| table_error(&self.name, &e))?;
            *last = Instant::now();
        }
        Ok(())
    }

    /// The events whose `at` is `from` (seconds since the epoch) or later,
    /// oldest first, as they were logged; also those still in the spool.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn lines(&self, from: i64) -> io::Result<Vec<Value>> {
        let mut lines = match &self.backend {
            Backend::Table(table) => {
                let result = table
                    .query(&select(&self.name, from))
                    .map_err(|e| io::Error::other(format!("{}: {e}", self.name)))?;
                events(&result.rows)
            }
            Backend::Spool(_) => read_table(&self.dir.join(&self.name), &self.name, from)?,
        };
        lines.extend(spooled(&self.dir, &self.name, from)?);
        Ok(lines)
    }

    /// Run one SQL `SELECT` over the table, which is named after the log.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn query(&self, sql: &str) -> io::Result<db_core::engine::QueryResult> {
        let Backend::Table(table) = &self.backend else {
            return Err(io::Error::other(format!(
                "{}: the table is held by another process",
                self.name
            )));
        };
        table
            .query(sql)
            .map_err(|e| io::Error::other(format!("{}: {e}", self.name)))
    }

    /// One maintenance pass: move the spool into the table, sync, write the
    /// closed hours to Parquet, and with `compact`, merge closed days and
    /// drop those past the retention. Nothing to do for a spool log.
    #[mvl::partial]
    #[mvl::effect(Fs, Net)]
    pub fn maintain(&self, compact: bool) -> io::Result<()> {
        let Backend::Table(table) = &self.backend else {
            return Ok(());
        };
        self.drain_spool(table)?;
        let fail = |e: IngestError| table_error(&self.name, &e);
        table.sync().map_err(fail)?;
        table.flush().map_err(fail)?;
        if compact {
            table.compact().map_err(fail)?;
        }
        Ok(())
    }

    /// Run [`Log::maintain`] every [`MAINTAIN_EVERY`] in a thread of its own,
    /// compacting once an hour (and on the first tick, for what a downtime
    /// left). A log with [`SyncPolicy::Interval`] is also synced at that
    /// interval in between, so a quiet log's last events reach the disk
    /// without waiting for another append. A failure is reported as an
    /// operational error line and tried again next tick.
    #[mvl::partial]
    #[mvl::effect(Console, Fs, Net, Clock)]
    pub fn spawn_maintenance(log: Arc<Log>) {
        if log.is_spool() {
            return;
        }
        let nap = match log.policy {
            SyncPolicy::Every => MAINTAIN_EVERY,
            SyncPolicy::Interval(every) => every.min(MAINTAIN_EVERY),
        };
        std::thread::spawn(move || {
            let mut tick: u64 = 0;
            loop {
                let compact = tick.checked_rem(COMPACT_EVERY_TICKS) == Some(0);
                if let Err(e) = log.maintain(compact) {
                    log.report("log_maintenance_failed", &e);
                }
                tick = tick.wrapping_add(1);
                let next = Instant::now().checked_add(MAINTAIN_EVERY);
                while next.is_some_and(|at| Instant::now() < at) {
                    std::thread::sleep(nap);
                    if let Err(e) = log.sync() {
                        log.report("log_sync_failed", &e);
                    }
                }
            }
        });
    }

    /// Report a failed background step on stderr, as an operational line.
    #[mvl::partial]
    #[mvl::effect(Console, Clock)]
    fn report(&self, event: &str, error: &io::Error) {
        crate::oplog::emit(
            crate::oplog::Level::Error,
            crate::oplog::Layer::Server,
            event,
            &[("log", self.name.clone()), ("error", error.to_string())],
        );
    }

    /// Make every event appended so far durable.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn sync(&self) -> io::Result<()> {
        let Backend::Table(table) = &self.backend else {
            return Ok(());
        };
        table
            .sync()
            .map(|_| ())
            .map_err(|e| table_error(&self.name, &e))
    }

    /// Sync and write the closed hours, then release the table: for a
    /// short-lived process (an administrator's command), so the rows it
    /// wrote don't wait for the next holder.
    #[mvl::partial]
    #[mvl::effect(Fs, Net)]
    pub fn close(&self) -> io::Result<()> {
        let Backend::Table(table) = &self.backend else {
            return Ok(());
        };
        table.close().map_err(|e| table_error(&self.name, &e))
    }

    /// Move the spool into the table. A drain renames the spool before it
    /// reads it and waits for its lock, so an event a writer appended to the
    /// renamed file is still read (see [`spool`]).
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn drain_spool(&self, table: &Table) -> io::Result<usize> {
        let draining = draining_path(&self.dir, &self.name);
        // A drain cut short left its file: finish it first.
        if !draining.exists() {
            match fs::rename(spool_path(&self.dir, &self.name), &draining) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
                Err(e) => return Err(e),
            }
        }
        let file = File::open(&draining)?;
        file.lock()?;
        let text = fs::read_to_string(&draining)?;
        let n = append_all(table, &self.name, &text)?;
        fs::remove_file(&draining)?;
        Ok(n)
    }

    /// Import the JSON-lines files of sluis 0.28 and before, once: they are
    /// moved aside to `<name>.jsonl.imported/` first, so a crash midway
    /// imports again only what an earlier attempt had not written (rows are
    /// counted, files read oldest first).
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn import_jsonl(&self) -> io::Result<()> {
        let Backend::Table(table) = &self.backend else {
            return Ok(());
        };
        let aside = self.dir.join(format!("{}{IMPORTED_SUFFIX}", self.name));
        let done = aside.join("DONE");
        if done.exists() {
            return Ok(());
        }
        let mut files = jsonl_files(&self.dir, &self.name)?;
        if files.is_empty() && !aside.is_dir() {
            return Ok(());
        }
        create_private_dir(&aside)?;
        for file in &files {
            if let Some(file_name) = file.file_name() {
                fs::rename(file, aside.join(file_name))?;
            }
        }
        files = jsonl_files(&aside, &self.name)?;
        let mut text = String::new();
        for file in &files {
            text.push_str(&fs::read_to_string(file)?);
        }
        let already = count(table, &self.name)?;
        let rest: String = text.lines().skip(already).flat_map(|l| [l, "\n"]).collect();
        append_all(table, &self.name, &rest)?;
        File::create(&done)?.sync_all()?;
        Ok(())
    }
}

/// The events of the table `<dir>/<name>` whose `at` is `from` (seconds) or
/// later, oldest first, plus those still in its spool: for a process that
/// does not hold the table (a test, `sluis snapshot`). Takes no lock; sees
/// the rows still in the write-ahead log. An absent table has no events.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn read(dir: &Path, name: &str, from: i64) -> io::Result<Vec<Value>> {
    let mut lines = read_table(&dir.join(name), name, from)?;
    lines.extend(spooled(dir, name, from)?);
    Ok(lines)
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn read_table(table: &Path, name: &str, from: i64) -> io::Result<Vec<Value>> {
    if !table.join(db_core::storage::ingest::MANIFEST_FILE).exists() {
        return Ok(Vec::new());
    }
    let snapshot = Snapshot::open(table).map_err(|e| table_error(name, &e))?;
    let result =
        db_core::engine::column::table::query_snapshot(&snapshot, name, &select(name, from))
            .map_err(|e| io::Error::other(format!("{name}: {e}")))?;
    Ok(events(&result.rows))
}

/// The query behind [`Log::lines`] and [`read`].
#[mvl::total]
fn select(name: &str, from: i64) -> String {
    let from_ns = from.saturating_mul(1_000_000_000);
    format!("SELECT \"fields\" FROM {name} WHERE \"at\" >= {from_ns} ORDER BY \"at\"")
}

/// The events of `rows` whose only cell is `fields`.
#[mvl::total]
fn events(rows: &[Vec<Cell>]) -> Vec<Value> {
    rows.iter()
        .filter_map(|cells| match cells.first() {
            Some(Cell::Text(text)) => json::parse(text.as_bytes()).ok(),
            _ => None,
        })
        .collect()
}

/// The events in the spool (and a spool being drained) at `from` or later.
#[mvl::partial]
#[mvl::effect(Fs)]
fn spooled(dir: &Path, name: &str, from: i64) -> io::Result<Vec<Value>> {
    let mut out = Vec::new();
    for path in [draining_path(dir, name), spool_path(dir, name)] {
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        out.extend(
            text.lines()
                .filter_map(|l| json::parse(l.as_bytes()).ok())
                .filter(|v| ts(v).is_some_and(|t| t >= from)),
        );
    }
    Ok(out)
}

/// The event's `ts` in seconds since the epoch.
#[mvl::total]
fn ts(event: &Value) -> Option<i64> {
    event
        .get("ts")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339)
}

/// The table row of an event.
#[mvl::total]
fn row(event: &Value) -> Vec<RecordValue> {
    let text = |key: &str| {
        event
            .get(key)
            .and_then(Value::as_str)
            .map_or(RecordValue::Null, |s| RecordValue::Str(s.to_string()))
    };
    let at = ts(event).map_or(0, |t| t.saturating_mul(1_000_000_000));
    vec![
        RecordValue::Int(at),
        text("event"),
        text("request-id"),
        text("purl"),
        RecordValue::Str(event.to_json()),
    ]
}

/// Append the events of JSON-lines `text` (a line that is not a JSON object
/// with a `ts` is skipped), the last one durably. How many were appended.
#[mvl::partial]
#[mvl::effect(Fs)]
fn append_all(table: &Table, name: &str, text: &str) -> io::Result<usize> {
    let rows: Vec<_> = text
        .lines()
        .filter_map(|l| json::parse(l.as_bytes()).ok())
        .filter(|v| ts(v).is_some())
        .map(|v| row(&v))
        .collect();
    let n = rows.len();
    for (i, r) in rows.into_iter().enumerate() {
        let ack = if i.saturating_add(1) == n {
            Ack::Durable
        } else {
            Ack::Memory
        };
        table
            .append_row(r, ack)
            .map_err(|e| table_error(name, &e))?;
    }
    Ok(n)
}

/// The rows in the table.
#[mvl::partial]
#[mvl::effect(Fs)]
fn count(table: &Table, name: &str) -> io::Result<usize> {
    let result = table
        .query(&format!("SELECT count(*) FROM {name}"))
        .map_err(|e| io::Error::other(format!("{name}: {e}")))?;
    Ok(match result.rows.first().and_then(|r| r.first()) {
        Some(Cell::Int(n)) => usize::try_from(*n).unwrap_or(0),
        _ => 0,
    })
}

/// The JSON-lines files of log `name` in `dir`, oldest first: the rotated
/// ones by date (`<name>-YYYY-MM-DD[.n].jsonl`), then the live one.
#[mvl::partial]
#[mvl::effect(Fs)]
fn jsonl_files(dir: &Path, name: &str) -> io::Result<Vec<PathBuf>> {
    let prefix = format!("{name}-");
    let live = format!("{name}.jsonl");
    let mut rotated = Vec::new();
    let mut current = None;
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if file_name == live {
            current = Some(entry.path());
        } else if file_name.starts_with(&prefix) && file_name.ends_with(".jsonl") {
            rotated.push((rotation_key(&file_name), entry.path()));
        }
    }
    rotated.sort();
    let mut files: Vec<PathBuf> = rotated.into_iter().map(|(_, p)| p).collect();
    files.extend(current);
    Ok(files)
}

/// How a rotated file sorts: by date, then by the attempt number a second
/// rotation on the same day added (`served-2026-09-30.2.jsonl`).
#[mvl::total]
fn rotation_key(file_name: &str) -> (String, u32) {
    let stem = file_name.strip_suffix(".jsonl").unwrap_or(file_name);
    let date = stem
        .split_once('-')
        .map_or("", |(_, rest)| rest)
        .get(..10)
        .unwrap_or("")
        .to_string();
    let attempt = stem
        .rsplit_once('.')
        .and_then(|(_, n)| n.parse().ok())
        .unwrap_or(0);
    (date, attempt)
}

#[mvl::total]
fn spool_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.spool"))
}

#[mvl::total]
fn draining_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.spool.draining"))
}

/// Append `event` to the spool, synced. A drain renames the spool and then
/// takes its lock, so an event written to the renamed file is still read;
/// one that lost the race to a drain (the file it opened was drained and
/// removed) is written again to a new spool.
#[mvl::partial]
#[mvl::effect(Fs)]
fn spool(path: &Path, event: &Value) -> io::Result<()> {
    let mut bytes = event.to_json().into_bytes();
    bytes.push(b'\n');
    let draining = path.with_extension("spool.draining");
    let inode = |p: &Path| fs::metadata(p).map(|m| m.ino()).ok();
    loop {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        file.lock()?;
        let mine = Some(file.metadata()?.ino());
        // Still the spool, or the draining file the holder reads only once
        // this lock is released: either way it is read.
        if [inode(path), inode(&draining)].contains(&mine) {
            file.write_all(&bytes)?;
            return file.sync_data();
        }
    }
}

/// `location` with `name` appended to its path: `s3://b/p?x` gives
/// `s3://b/p/name?x`, a directory its subdirectory.
#[mvl::total]
pub fn sub_location(location: &str, name: &str) -> String {
    match location.split_once('?') {
        Some((path, query)) => format!("{}/{name}?{query}", path.trim_end_matches('/')),
        None => format!("{}/{name}", location.trim_end_matches('/')),
    }
}

#[mvl::total]
fn table_error(name: &str, e: &IngestError) -> io::Error {
    io::Error::other(format!("the {name} table: {e}"))
}
