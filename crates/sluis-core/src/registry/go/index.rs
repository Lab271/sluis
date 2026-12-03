//! When each Go module version was first served, from index.golang.org
//! (ADR-0016). The delay rule needs a publish time an author can't set, and
//! `.info`'s `Time` is the commit time. The index lists every version in the
//! order proxy.golang.org first served it, with that moment as `Timestamp`,
//! and has no query per module: so layer 1 follows the feed and keeps the
//! last `delay_days + 1` days of it, 16 bytes a version, on disk.
//!
//! The table answers three ways: a version it holds has its time; one it
//! doesn't is older than the table once the table is known to be complete;
//! and until then nothing is known.

use crate::hash::Sha256;
use crate::json;
use crate::time::parse_rfc3339;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

/// A table entry's key, in the file and in memory: the start of SHA-256 over
/// the module, a space and the version.
type Key = u64;

/// The marker records in the file: the cursor and the start of coverage.
const CURSOR: Key = 1;
const COVERED: Key = 2;

/// What the index says of a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Published {
    /// First served at this unix time.
    At(i64),
    /// Not in a complete table: first served before this unix time.
    Before(i64),
    /// The table is not complete: nothing is known.
    Unknown,
}

/// One line of the feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub module: String,
    pub version: String,
    /// Unix seconds.
    pub at: i64,
}

/// The entries a page of the feed holds, or none if it doesn't read: a page
/// is newline-separated JSON objects with `Path`, `Version` and `Timestamp`.
#[mvl::partial]
pub fn parse_page(body: &[u8]) -> Option<Vec<Entry>> {
    let text = std::str::from_utf8(body).ok()?;
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let value = json::parse(line.as_bytes()).ok()?;
        out.push(Entry {
            module: value.get("Path")?.as_str()?.to_string(),
            version: value.get("Version")?.as_str()?.to_string(),
            at: parse_rfc3339(value.get("Timestamp")?.as_str()?)?,
        });
    }
    Some(out)
}

#[mvl::total]
fn key(module: &str, version: &str) -> Key {
    let digest = Sha256::of(format!("{module} {version}").as_bytes());
    let bytes = crate::hash::from_hex_bytes(digest.hex()).unwrap_or_default();
    let mut out = [0u8; 8];
    for (slot, byte) in out.iter_mut().zip(&bytes) {
        *slot = *byte;
    }
    // Never one of the markers.
    Key::from_be_bytes(out).max(16)
}

/// What the table holds.
#[derive(Debug, Default)]
struct State {
    times: HashMap<Key, i64>,
    /// The last `Timestamp` read: where the next page starts.
    cursor: i64,
    /// The table holds everything first served since this unix time, once
    /// the backfill has caught up.
    covered_since: Option<i64>,
}

/// How far behind the feed the thread that follows it is, for the readiness
/// answer (#358): when it started and when it last read the feed up to the
/// present. Zero is "never". Shared by the layer and whoever asks.
#[derive(Debug, Default)]
pub struct Follow {
    started: AtomicI64,
    caught_up: AtomicI64,
}

impl Follow {
    /// The follower thread started at `now`.
    #[mvl::total]
    pub fn started_at(&self, now: i64) {
        self.started.store(now, Ordering::SeqCst);
    }

    /// The follower read the feed up to the present at `now`.
    #[mvl::total]
    pub fn caught_up_at(&self, now: i64) {
        self.caught_up.store(now, Ordering::SeqCst);
    }

    /// Seconds since the index was last known current, or since the follower
    /// started if it never was, never below zero; `None` while nobody has used
    /// Go, so a machine that doesn't isn't judged by it.
    #[mvl::total]
    pub fn lag(&self, now: i64) -> Option<i64> {
        let started = self.started.load(Ordering::SeqCst);
        let caught_up = self.caught_up.load(Ordering::SeqCst);
        (started > 0).then(|| now.saturating_sub(caught_up.max(started)).max(0))
    }
}

/// The table, shared by layer 1's request threads and the thread that
/// follows the feed.
#[derive(Debug, Clone)]
pub struct Index {
    state: Arc<Mutex<State>>,
    file: Option<PathBuf>,
}

impl Index {
    /// An empty table, kept at `file` if there is one: what the file holds
    /// is read back, and what is added to the table is appended to it.
    #[mvl::partial]
    pub fn open(file: Option<&Path>) -> Index {
        let mut state = State::default();
        if let Some(bytes) = file.and_then(read_all) {
            for record in bytes.as_chunks::<16>().0 {
                let (key, at) = record.split_at(8);
                let key = Key::from_be_bytes(key.try_into().unwrap_or([0; 8]));
                let at = i64::from_be_bytes(at.try_into().unwrap_or([0; 8]));
                match key {
                    CURSOR => state.cursor = at,
                    COVERED => state.covered_since = (at != i64::MAX).then_some(at),
                    key => {
                        state.times.insert(key, at);
                    }
                }
            }
        }
        Index {
            state: Arc::new(Mutex::new(state)),
            file: file.map(Path::to_path_buf),
        }
    }

    /// What the index says of `module` at `version`.
    #[mvl::total]
    pub fn published(&self, module: &str, version: &str) -> Published {
        let Ok(state) = self.state.lock() else {
            return Published::Unknown;
        };
        match (state.times.get(&key(module, version)), state.covered_since) {
            (Some(at), _) => Published::At(*at),
            (None, Some(since)) => Published::Before(since),
            (None, None) => Published::Unknown,
        }
    }

    /// Where the next page starts: the last timestamp read, but not before
    /// `start`. A table that is complete only from after `start` forgets
    /// that first, and is read again from `start`.
    #[mvl::partial]
    pub fn next_since(&self, start: i64) -> i64 {
        if self.covered_since().is_some_and(|since| since > start) {
            self.forget_coverage();
        }
        let Ok(state) = self.state.lock() else {
            return start;
        };
        state.cursor.max(start)
    }

    /// The start of what the table covers, if it is complete from there.
    #[mvl::total]
    pub fn covered_since(&self) -> Option<i64> {
        self.state.lock().ok().and_then(|s| s.covered_since)
    }

    /// Take in a page of the feed.
    #[mvl::partial]
    pub fn absorb(&self, entries: &[Entry]) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let mut records = Vec::new();
        for entry in entries {
            let k = key(&entry.module, &entry.version);
            if state.times.insert(k, entry.at).is_none() {
                records.push((k, entry.at));
            }
            state.cursor = state.cursor.max(entry.at);
        }
        records.push((CURSOR, state.cursor));
        self.append(&records);
    }

    /// Drop what is older than `window_start`, and rewrite the file without
    /// it.
    #[mvl::partial]
    pub fn prune(&self, window_start: i64) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let before = state.times.len();
        state.times.retain(|_, at| *at >= window_start);
        let Some(file) = self.file.as_ref().filter(|_| state.times.len() < before) else {
            return;
        };
        let mut bytes = Vec::new();
        let markers = [
            (CURSOR, state.cursor),
            (COVERED, state.covered_since.unwrap_or(i64::MAX)),
        ];
        let entries = state.times.iter().map(|(k, a)| (*k, *a));
        for (key, at) in markers.into_iter().chain(entries) {
            bytes.extend_from_slice(&key.to_be_bytes());
            bytes.extend_from_slice(&at.to_be_bytes());
        }
        match crate::fsutil::write_atomic(file, &bytes) {
            Ok(()) | Err(_) => {}
        }
    }

    /// The table is complete from `since` on: a backfill reached the present.
    #[mvl::partial]
    pub fn mark_covered(&self, since: i64) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if state.covered_since.is_none_or(|c| c > since) {
            state.covered_since = Some(since);
            self.append(&[(COVERED, since)]);
        }
    }

    /// The table is no longer known to be complete from where it was: the
    /// window grew past it.
    #[mvl::partial]
    pub fn forget_coverage(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.covered_since = None;
            state.cursor = 0;
            // The marker that undoes COVERED in the file.
            self.append(&[(COVERED, i64::MAX), (CURSOR, 0)]);
        }
    }

    #[mvl::partial]
    fn append(&self, records: &[(Key, i64)]) {
        let Some(file) = &self.file else {
            return;
        };
        let mut bytes = Vec::with_capacity(records.len().saturating_mul(16));
        for (key, at) in records {
            bytes.extend_from_slice(&key.to_be_bytes());
            bytes.extend_from_slice(&at.to_be_bytes());
        }
        if let Some(parent) = file.parent() {
            if std::fs::create_dir_all(parent).is_err() {
                return;
            }
        }
        // A failed write only costs a longer backfill after a restart.
        let opened = OpenOptions::new().create(true).append(true).open(file);
        if let Ok(mut opened) = opened {
            if opened.write_all(&bytes).is_err() {}
        }
    }
}

#[mvl::partial]
fn read_all(path: &Path) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .read_to_end(&mut bytes)
        .ok()?;
    Some(bytes)
}
