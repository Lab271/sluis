//! The append-only JSON-lines logs (ADR-0012, E3-S8): `upstream.jsonl`,
//! `served.jsonl` and `decisions.jsonl` under `$XDG_STATE_HOME/sluis/log`.
//! sluis only appends; shipping, batching and Parquet are an external
//! shipper's job.
//!
//! File rules:
//! 1. **One writer per file:** a mutex around the append, so request threads
//!    never interleave. (`O_APPEND` alone doesn't stop that between threads.)
//! 2. **One JSON object per line, in one `write` call.** A reader skips a
//!    final line with no trailing newline (a crash mid-write), see
//!    [`read_complete_lines`]; a writer that reopens a file cuts such a
//!    fragment off before appending.
//! 3. **fsync:** at every write for `decisions.jsonl`; at most once a second
//!    for the others ([`SyncPolicy`]).
//! 4. **Rotation:** daily, by rename and reopen; the file's content is named
//!    for its day (`served-2026-09-30.jsonl`). A tailer that follows the
//!    inode finishes the old file, then continues in the new one.
//! 5. **Content:** a `schema` version, a UTC `ts`, and never a token or a
//!    credential (callers pass only what belongs in a log).

use crate::clock::now_unix;
use crate::fsutil::create_private_dir;
use crate::json::Value;
use crate::time::format_rfc3339;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The schema version every log line carries.
pub const SCHEMA: u32 = 1;

const SECONDS_PER_DAY: i64 = 86_400;

/// When an append is synced to disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncPolicy {
    /// At every write (decisions: a state change must survive a crash).
    Every,
    /// At most this often; the rest wait in the OS cache (served, upstream).
    Interval(Duration),
}

impl SyncPolicy {
    /// The policy for `served.jsonl` and `upstream.jsonl`.
    pub const BATCHED: SyncPolicy = SyncPolicy::Interval(Duration::from_secs(1));
}

/// One append-only log file.
#[derive(Debug)]
pub struct JsonlLog {
    dir: PathBuf,
    name: String,
    policy: SyncPolicy,
    /// Rotated files older than this many days are deleted, if set.
    retention_days: Option<i64>,
    inner: Mutex<Open>,
}

#[derive(Debug)]
struct Open {
    file: File,
    /// The day (days since the epoch) of this file's content; `None` while
    /// the file is empty, until the first entry dates it.
    day: Option<i64>,
    last_sync: Instant,
    unsynced: bool,
}

impl JsonlLog {
    /// Open (creating) `<dir>/<name>.jsonl` for appending. An unfinished last
    /// line, left by a crash, is cut off.
    #[mvl::partial]
    #[mvl::effect(Fs, Clock)]
    pub fn open(dir: &Path, name: &str, policy: SyncPolicy) -> io::Result<JsonlLog> {
        JsonlLog::open_at(dir, name, policy, now_unix())
    }

    /// [`JsonlLog::open`], with `now` for the clock: it dates existing content
    /// whose modification time cannot be read. An empty file takes the day of
    /// its first entry either way.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn open_at(dir: &Path, name: &str, policy: SyncPolicy, now: i64) -> io::Result<JsonlLog> {
        let open = open_file(&path_of(dir, name), now)?;
        Ok(JsonlLog {
            dir: dir.to_path_buf(),
            name: name.to_string(),
            policy,
            retention_days: None,
            inner: Mutex::new(open),
        })
    }

    /// The same log, deleting rotated files older than `days` (now, and after
    /// every rotation).
    #[mvl::partial]
    #[mvl::effect(Fs, Clock)]
    pub fn with_retention(mut self, days: u32) -> JsonlLog {
        self.retention_days = Some(i64::from(days));
        match self.prune(i64::from(days), now_unix()) {
            Ok(_) | Err(_) => {}
        }
        self
    }

    /// The live file.
    #[mvl::total]
    pub fn path(&self) -> PathBuf {
        path_of(&self.dir, &self.name)
    }

    /// Append one entry stamped with the current time.
    #[mvl::partial]
    #[mvl::effect(Fs, Clock)]
    pub fn append(&self, fields: Vec<(String, Value)>) -> io::Result<()> {
        self.append_at(now_unix(), fields)
    }

    /// Append one entry stamped `now`: `schema` and `ts` first, then
    /// `fields`. Rotates first if `now` is a later day than the file's.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn append_at(&self, now: i64, fields: Vec<(String, Value)>) -> io::Result<()> {
        let mut line = vec![
            ("schema".to_string(), Value::Number(f64::from(SCHEMA))),
            ("ts".to_string(), Value::String(format_rfc3339(now))),
        ];
        if let Some(id) = crate::oplog::current() {
            line.push(("request-id".to_string(), Value::String(id)));
        }
        line.extend(fields);
        let mut text = Value::Object(line).to_json();
        text.push('\n');
        let mut open = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("the log's lock is poisoned"))?;
        let today = now.div_euclid(SECONDS_PER_DAY);
        match open.day {
            Some(day) if today > day => self.rotate(&mut open, day, today)?,
            Some(_) => {}
            None => open.day = Some(today),
        }
        open.file.write_all(text.as_bytes())?;
        open.unsynced = true;
        let due = match self.policy {
            SyncPolicy::Every => true,
            SyncPolicy::Interval(every) => open.last_sync.elapsed() >= every,
        };
        if due {
            open.file.sync_all()?;
            open.last_sync = Instant::now();
            open.unsynced = false;
        }
        Ok(())
    }

    /// Sync anything still waiting in the OS cache.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn flush(&self) -> io::Result<()> {
        let mut open = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("the log's lock is poisoned"))?;
        if open.unsynced {
            open.file.sync_all()?;
            open.last_sync = Instant::now();
            open.unsynced = false;
        }
        Ok(())
    }

    /// Rename the live file for its day and start a new one.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn rotate(&self, open: &mut Open, day: i64, today: i64) -> io::Result<()> {
        open.file.sync_all()?;
        let date = format_rfc3339(day.saturating_mul(SECONDS_PER_DAY));
        let date = date.get(..10).unwrap_or("unknown");
        let mut target = self.dir.join(format!("{}-{date}.jsonl", self.name));
        // A restart on the same day can rotate twice; never overwrite.
        for attempt in 1..1000 {
            if !target.exists() {
                break;
            }
            target = self
                .dir
                .join(format!("{}-{date}.{attempt}.jsonl", self.name));
        }
        fs::rename(self.path(), &target)?;
        File::open(&self.dir)?.sync_all()?;
        *open = open_file(&self.path(), today.saturating_mul(SECONDS_PER_DAY))?;
        open.day = Some(today);
        if let Some(days) = self.retention_days {
            // A failure to prune leaves old files, nothing worse.
            match self.prune(days, today.saturating_mul(SECONDS_PER_DAY)) {
                Ok(_) | Err(_) => {}
            }
        }
        Ok(())
    }

    /// Delete rotated files whose day is more than `days` before `now`.
    /// Returns how many were deleted.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn prune(&self, days: i64, now: i64) -> io::Result<usize> {
        let prefix = format!("{}-", self.name);
        let cutoff = now.saturating_sub(days.saturating_mul(SECONDS_PER_DAY));
        let mut deleted = 0usize;
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let file_name = entry.file_name();
            let file_name = file_name.to_string_lossy();
            let Some(rest) = file_name.strip_prefix(&prefix) else {
                continue;
            };
            let Some(date) = rest.get(..10) else { continue };
            let Some(day) = crate::time::parse_rfc3339(&format!("{date}T00:00:00Z")) else {
                continue;
            };
            if day < cutoff {
                fs::remove_file(entry.path())?;
                deleted = deleted.saturating_add(1);
            }
        }
        Ok(deleted)
    }
}

impl Drop for JsonlLog {
    #[mvl::partial]
    fn drop(&mut self) {
        match self.flush() {
            Ok(()) | Err(_) => {}
        }
    }
}

#[mvl::total]
fn path_of(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.jsonl"))
}

/// Open `path` for appending, cutting off a last line that has no newline,
/// and note which day the file's content belongs to: its last modification,
/// or none yet for an empty file.
#[mvl::partial]
#[mvl::effect(Fs)]
fn open_file(path: &Path, now: i64) -> io::Result<Open> {
    if let Some(parent) = path.parent() {
        create_private_dir(parent)?;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)?;
    let modified = file
        .metadata()?
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(now);
    let len = file.metadata()?.len();
    cut_torn_tail(&mut file, len)?;
    // Whatever is in the file belongs to the day it was last written; an
    // empty file belongs to the day of its first entry, not the clock's.
    let day = if file.metadata()?.len() == 0 {
        None
    } else {
        Some(modified.div_euclid(SECONDS_PER_DAY))
    };
    Ok(Open {
        file,
        day,
        last_sync: Instant::now(),
        unsynced: false,
    })
}

/// Truncate the file after its last newline, if bytes follow it.
#[mvl::partial]
#[mvl::effect(Fs)]
fn cut_torn_tail(file: &mut File, len: u64) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    // The last line is short in every real log; scan back in chunks.
    let mut end = len;
    let mut keep = 0u64;
    while end > 0 {
        let start = end.saturating_sub(4096);
        let mut chunk = vec![0u8; usize::try_from(end.saturating_sub(start)).unwrap_or(0)];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut chunk)?;
        if let Some(index) = chunk.iter().rposition(|b| *b == b'\n') {
            keep = start
                .saturating_add(u64::try_from(index).unwrap_or(0))
                .saturating_add(1);
            break;
        }
        end = start;
    }
    if keep < len {
        file.set_len(keep)?;
        file.sync_all()?;
    }
    Ok(())
}

/// The whole lines of `path` from byte `offset` on: each ends in a newline,
/// so a torn last line is never returned. Also returns the offset after the
/// last line returned, where the next read should start. A file shorter than
/// `offset` (replaced by a rotation) reads from its start.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn read_complete_lines(path: &Path, offset: u64) -> io::Result<(Vec<String>, u64)> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let start = if offset > len { 0 } else { offset };
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let complete = match bytes.iter().rposition(|b| *b == b'\n') {
        Some(index) => index.saturating_add(1),
        None => 0,
    };
    let text = String::from_utf8_lossy(bytes.get(..complete).unwrap_or(&[])).into_owned();
    let lines = text.lines().map(str::to_string).collect();
    let next = start.saturating_add(u64::try_from(complete).unwrap_or(0));
    Ok((lines, next))
}
