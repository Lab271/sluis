//! Ships sluis's JSON-lines logs into db-core striped column tables (#241,
//! ADR-0023): `upstream`, `served` and `decisions`, hour files in `live/`,
//! closed days merged into `archive/`, whole days dropped by retention.
//!
//! The JSONL files stay the source of truth. The shipper keeps, per table, an
//! offset for every file it has read (by inode, so a rotation rename keeps it)
//! and writes each line as one row keyed by `(src, off)`: the file's inode and
//! the byte offset of the line. A crash between making the rows durable and
//! saving the offset is repaired on restart: the batch in flight is recorded
//! first, and its rows already in the table are skipped, so no line is lost
//! and none is written twice.

use db_core::engine::Cell;
use db_core::storage::ingest::{
    Ack, IngestError, Layout, RecordValue, Table, TableOptions, TierOptions,
};
use db_core::storage::parquet::writer::{ColumnSpec, ColumnType, Compression, WriterOptions};
use sluis_core::json::{self, Value};
use sluis_core::logs::read_complete_lines;
use sluis_core::time::parse_rfc3339;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The three logs, which are also the table names.
pub const TABLES: [&str; 3] = ["upstream", "served", "decisions"];

/// Members with a column of their own; the rest go in `fields` as JSON.
const PROMOTED: [&str; 5] = ["ts", "schema", "request-id", "purl", "event"];

/// Everything that can stop a run.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Table(IngestError),
    Query(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io: {e}"),
            Error::Table(e) => write!(f, "table: {e:?}"),
            Error::Query(e) => write!(f, "query: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Io(e)
    }
}

impl From<IngestError> for Error {
    fn from(e: IngestError) -> Error {
        Error::Table(e)
    }
}

/// What one pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stats {
    /// Rows written.
    pub shipped: u64,
    /// Lines that are not a JSON object with a `ts`; skipped, and named on stderr.
    pub invalid: u64,
    /// Rows of an interrupted batch that were already in the table.
    pub already_there: u64,
}

/// Days each table keeps, `None` for ever.
#[derive(Debug, Clone)]
pub struct Retention(pub BTreeMap<String, Option<u32>>);

impl Default for Retention {
    /// `decisions` (who recalled what, and why) keeps the longest.
    fn default() -> Retention {
        Retention(BTreeMap::from([
            ("upstream".to_string(), Some(90)),
            ("served".to_string(), Some(180)),
            ("decisions".to_string(), Some(400)),
        ]))
    }
}

fn schema() -> Vec<ColumnSpec> {
    let text = |name| ColumnSpec::new(name, ColumnType::Utf8, true);
    vec![
        ColumnSpec::new("at", ColumnType::TimestampNanos, false),
        ColumnSpec::new("src", ColumnType::Utf8, false),
        ColumnSpec::new("off", ColumnType::Int64, false),
        text("request_id"),
        text("purl"),
        text("event"),
        // The other members as one JSON object; NULL when there are none.
        text("fields"),
    ]
}

fn options(retention_days: Option<u32>, clock: fn() -> i64) -> TableOptions {
    TableOptions {
        schema: Some(schema()),
        layout: Layout::Tiered(TierOptions {
            sort_key: vec!["at".to_string()],
            retention_days,
            stat_columns: vec!["at".to_string()],
            ..TierOptions::default()
        }),
        parquet: WriterOptions {
            compression: Compression::Zstd,
            ..WriterOptions::default()
        },
        clock,
        ..TableOptions::default()
    }
}

/// The shipper: the log directory it reads and the tables it alone writes.
pub struct Shipper {
    log_dir: PathBuf,
    state_dir: PathBuf,
    tables: Vec<(&'static str, Table)>,
}

impl Shipper {
    /// Open the three tables under `out_dir` (taking each table's writer
    /// lock) and the state under `out_dir/ship`.
    pub fn open(
        log_dir: &Path,
        out_dir: &Path,
        retention: &Retention,
        clock: fn() -> i64,
    ) -> Result<Shipper, Error> {
        let state_dir = out_dir.join("ship");
        fs::create_dir_all(&state_dir)?;
        let mut tables = Vec::new();
        for name in TABLES {
            let days = retention.0.get(name).copied().flatten();
            tables.push((name, Table::open(out_dir.join(name), options(days, clock))?));
        }
        Ok(Shipper {
            log_dir: log_dir.to_path_buf(),
            state_dir,
            tables,
        })
    }

    /// Ship every complete line not yet shipped, from every file of every log.
    pub fn ship_once(&self) -> Result<Stats, Error> {
        let mut total = Stats::default();
        for (name, table) in &self.tables {
            let s = self.ship_table(name, table)?;
            total.shipped += s.shipped;
            total.invalid += s.invalid;
            total.already_there += s.already_there;
        }
        Ok(total)
    }

    /// Write closed hours to Parquet (call about once a minute).
    pub fn flush(&self) -> Result<(), Error> {
        for (_, table) in &self.tables {
            table.flush()?;
        }
        Ok(())
    }

    /// Merge closed days and drop days past retention (about once an hour).
    pub fn compact(&self) -> Result<(), Error> {
        for (_, table) in &self.tables {
            table.compact()?;
        }
        Ok(())
    }

    /// The table named `name`, for queries.
    pub fn table(&self, name: &str) -> Option<&Table> {
        self.tables.iter().find(|(n, _)| *n == name).map(|(_, t)| t)
    }

    /// Release the writer locks.
    pub fn close(self) -> Result<(), Error> {
        for (_, table) in &self.tables {
            table.close()?;
        }
        Ok(())
    }

    /// `name.jsonl` and its rotated days `name-DATE[.n].jsonl`, rotated first.
    fn files(&self, name: &str) -> io::Result<Vec<PathBuf>> {
        let mut rotated = Vec::new();
        let mut current = None;
        for entry in fs::read_dir(&self.log_dir)? {
            let path = entry?.path();
            let Some(file) = path.file_name().and_then(|f| f.to_str()) else {
                continue;
            };
            if file == format!("{name}.jsonl") {
                current = Some(path.clone());
            } else if file.starts_with(&format!("{name}-")) && file.ends_with(".jsonl") {
                rotated.push(path.clone());
            }
        }
        rotated.sort();
        rotated.extend(current);
        Ok(rotated)
    }

    fn ship_table(&self, name: &str, table: &Table) -> Result<Stats, Error> {
        let mut stats = Stats::default();
        let state_path = self.state_dir.join(format!("{name}.state"));
        let marker_path = self.state_dir.join(format!("{name}.inflight"));
        let mut offsets = load_offsets(&state_path)?;
        let marker = load_marker(&marker_path)?;
        let files = match self.files(name) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        let mut live = HashSet::new();
        for path in &files {
            let inode = match fs::metadata(path) {
                Ok(m) => m.ino(),
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            live.insert(inode);
            let mut from = offsets.get(&inode).copied().unwrap_or(0);
            // A file shorter than its offset was replaced: read from its start.
            if fs::metadata(path).is_ok_and(|m| m.len() < from) {
                from = 0;
            }
            let (lines, next) = match read_complete_lines(path, from) {
                Ok(read) => read,
                // Rotated away between the listing and the read: next pass.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if lines.is_empty() {
                offsets.insert(inode, next);
                continue;
            }
            // The batch an earlier run began and did not finish: skip its rows
            // that reached the table.
            let there = match marker {
                Some((i, m)) if i == inode && m == from => existing(table, name, inode, from)?,
                _ => HashSet::new(),
            };
            fs::write(&marker_path, format!("{inode} {from}\n"))?;
            let mut off = from;
            for line in &lines {
                let line_off = off;
                off += u64::try_from(line.len()).unwrap_or(0) + 1;
                if there.contains(&line_off) {
                    stats.already_there += 1;
                    continue;
                }
                match row(line, inode, line_off) {
                    Some(r) => {
                        table.append_row(r, Ack::Memory)?;
                        stats.shipped += 1;
                    }
                    None => {
                        eprintln!(
                            "sluis-shipper: {name}: skipped invalid line at {inode}:{line_off}"
                        );
                        stats.invalid += 1;
                    }
                }
            }
            // Durable before the offset says the batch is done.
            table.sync()?;
            offsets.insert(inode, next);
            save_offsets(&state_path, &offsets)?;
            fs::remove_file(&marker_path)?;
        }
        // Forget files that are gone (rotated out by retention).
        offsets.retain(|inode, _| live.contains(inode));
        save_offsets(&state_path, &offsets)?;
        Ok(stats)
    }
}

/// One log line as a row, or `None` if it is not a JSON object with a `ts`.
fn row(line: &str, inode: u64, off: u64) -> Option<Vec<RecordValue>> {
    let value = json::parse(line.as_bytes()).ok()?;
    let Value::Object(members) = &value else {
        return None;
    };
    let at = parse_rfc3339(value.get("ts")?.as_str()?)?;
    let text = |key: &str| match value.get(key).and_then(Value::as_str) {
        Some(s) => RecordValue::Str(s.to_string()),
        None => RecordValue::Null,
    };
    let rest: Vec<(String, Value)> = members
        .iter()
        .filter(|(k, _)| !PROMOTED.contains(&k.as_str()))
        .cloned()
        .collect();
    let fields = if rest.is_empty() {
        RecordValue::Null
    } else {
        RecordValue::Str(Value::Object(rest).to_json())
    };
    Some(vec![
        RecordValue::Int(at.checked_mul(1_000_000_000)?),
        RecordValue::Str(inode.to_string()),
        RecordValue::Int(i64::try_from(off).ok()?),
        text("request-id"),
        text("purl"),
        text("event"),
        fields,
    ])
}

/// Offsets of the rows of `inode` at or after `from` already in the table.
fn existing(table: &Table, name: &str, inode: u64, from: u64) -> Result<HashSet<u64>, Error> {
    let sql = format!("SELECT \"off\" FROM {name} WHERE src = '{inode}' AND \"off\" >= {from}");
    let result = table
        .query(&sql)
        .map_err(|e| Error::Query(format!("{e:?}")))?;
    Ok(result
        .rows
        .iter()
        .filter_map(|r| match r.first() {
            Some(Cell::Int(n)) => u64::try_from(*n).ok(),
            _ => None,
        })
        .collect())
}

fn load_offsets(path: &Path) -> io::Result<BTreeMap<u64, u64>> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e),
    };
    Ok(text
        .lines()
        .filter_map(|l| {
            let (a, b) = l.split_once(' ')?;
            Some((a.parse().ok()?, b.parse().ok()?))
        })
        .collect())
}

fn save_offsets(path: &Path, offsets: &BTreeMap<u64, u64>) -> io::Result<()> {
    let text: String = offsets.iter().map(|(a, b)| format!("{a} {b}\n")).collect();
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text)?;
    fs::File::open(&tmp)?.sync_all()?;
    fs::rename(&tmp, path)
}

fn load_marker(path: &Path) -> io::Result<Option<(u64, u64)>> {
    match fs::read_to_string(path) {
        Ok(t) => Ok(t
            .split_once(' ')
            .and_then(|(a, b)| Some((a.trim().parse().ok()?, b.trim().parse().ok()?)))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
