//! The logs as db-core tables (E3-S8, ADR-0023): every event read back as it
//! was logged, a window by time, a second writer spooling while the first
//! holds the table, the JSON-lines files of 0.28 imported once, Parquet
//! written and old days dropped, and a table kept in a store of its own.

use crate::tmp::TempDir;
use sluis_core::json::Value;
use sluis_core::logs::{self, Log, SyncPolicy, sub_location};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn entry(n: usize) -> Vec<(String, Value)> {
    vec![
        ("event".to_string(), Value::String("served".to_string())),
        ("n".to_string(), Value::Number(n as f64)),
        ("pad".to_string(), Value::String("x".repeat(n % 300))),
    ]
}

/// The `n` of each event, in order.
fn numbers(events: &[Value]) -> Vec<usize> {
    events
        .iter()
        .filter_map(|v| match v.get("n") {
            Some(Value::Number(n)) => Some(*n as usize),
            _ => None,
        })
        .collect()
}

const DAY: i64 = 86_400;
/// 2026-09-30T00:00:00Z.
const START: i64 = 1_790_726_400;

/// The files under `dir` whose name ends in `suffix`, at any depth.
fn files_ending(dir: &Path, suffix: &str) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let path = e.path();
            if path.is_dir() {
                todo.push(path);
            } else if path.to_string_lossy().ends_with(suffix) {
                found.push(path);
            }
        }
    }
    found
}

#[test]
fn concurrent_writers_lose_and_garble_nothing() {
    let dir = TempDir::new("logs-stress");
    let log = Arc::new(ok(Log::open(dir.path(), "served", SyncPolicy::BATCHED)));
    let threads: Vec<_> = (0..8usize)
        .map(|t| {
            let log = Arc::clone(&log);
            std::thread::spawn(move || {
                for i in 0..100usize {
                    ok(log.append_at(START, entry(t * 1000 + i)));
                }
            })
        })
        .collect();
    for thread in threads {
        ok(thread.join().map_err(|_| "writer panicked"));
    }
    let events = ok(log.lines(0));
    for value in &events {
        assert_eq!(value.get("schema"), Some(&Value::Number(1.0)));
        assert_eq!(
            value.get("ts").and_then(Value::as_str),
            Some("2026-09-30T00:00:00Z")
        );
    }
    let seen: BTreeSet<usize> = numbers(&events).into_iter().collect();
    let expected: BTreeSet<usize> = (0..8usize)
        .flat_map(|t| (0..100usize).map(move |i| t * 1000 + i))
        .collect();
    assert_eq!(seen, expected);
    assert_eq!(events.len(), 800);
    ok(log.close());
}

#[test]
fn lines_are_a_window_by_time_oldest_first() {
    let dir = TempDir::new("logs-window");
    let log = ok(Log::open(dir.path(), "decisions", SyncPolicy::Every));
    // Appended out of order: a window comes back by time.
    ok(log.append_at(START + 2 * DAY, entry(3)));
    ok(log.append_at(START, entry(1)));
    ok(log.append_at(START + DAY, entry(2)));
    assert_eq!(numbers(&ok(log.lines(0))), vec![1, 2, 3]);
    assert_eq!(numbers(&ok(log.lines(START + DAY))), vec![2, 3]);
    assert_eq!(numbers(&ok(log.lines(START + DAY + 1))), vec![3]);
    assert!(ok(log.lines(START + 3 * DAY)).is_empty());
}

#[test]
fn an_event_comes_back_exactly_as_logged_and_its_columns_are_queryable() {
    let dir = TempDir::new("logs-columns");
    let log = ok(Log::open(dir.path(), "downloads", SyncPolicy::Every));
    let fields = vec![
        ("event".to_string(), Value::String("downloaded".to_string())),
        ("who".to_string(), Value::String("ci-runner".to_string())),
        (
            "purl".to_string(),
            Value::String("pkg:npm/ms@2.1.3".to_string()),
        ),
        ("nested".to_string(), Value::Array(vec![Value::Bool(true)])),
    ];
    ok(log.append_at(START, fields));
    ok(log.append_at(START + 1, entry(7)));
    let events = ok(log.lines(0));
    let Some(first) = events.first() else {
        unreachable!("no events");
    };
    assert_eq!(
        first.to_json(),
        "{\"schema\":1,\"ts\":\"2026-09-30T00:00:00Z\",\"event\":\"downloaded\",\"who\":\"ci-runner\",\"purl\":\"pkg:npm/ms@2.1.3\",\"nested\":[true]}"
    );
    let by_event = ok(log
        .query("SELECT \"event\", count(*) FROM downloads GROUP BY \"event\" ORDER BY \"event\""));
    assert_eq!(by_event.rows.len(), 2, "{:?}", by_event.rows);
    let by_purl = ok(log.query("SELECT \"fields\" FROM downloads WHERE purl = 'pkg:npm/ms@2.1.3'"));
    assert_eq!(by_purl.rows.len(), 1);
    assert!(log.query("SELECT nonsense FROM nowhere").is_err());
}

#[test]
fn a_reopened_table_keeps_what_was_logged_and_another_process_reads_it() {
    let dir = TempDir::new("logs-reopen");
    {
        let log = ok(Log::open(dir.path(), "decisions", SyncPolicy::Every));
        ok(log.append_at(START, entry(1)));
        ok(log.append_at(START + 1, entry(2)));
        // No close: an fsynced append survives the process going away.
    }
    assert_eq!(
        numbers(&ok(logs::read(dir.path(), "decisions", 0))),
        vec![1, 2]
    );
    let log = ok(Log::open(dir.path(), "decisions", SyncPolicy::Every));
    assert!(!log.is_spool());
    ok(log.append_at(START + 2, entry(3)));
    assert_eq!(numbers(&ok(log.lines(0))), vec![1, 2, 3]);
    // A reader takes no lock and sees the write-ahead log too.
    assert_eq!(
        numbers(&ok(logs::read(dir.path(), "decisions", START + 1))),
        vec![2, 3]
    );
}

#[test]
fn an_absent_table_has_no_events() {
    let dir = TempDir::new("logs-absent");
    assert!(ok(logs::read(dir.path(), "served", 0)).is_empty());
    assert!(ok(logs::read(&dir.path().join("missing"), "served", 0)).is_empty());
}

#[test]
fn a_second_writer_spools_and_the_holder_drains_it_once() {
    let dir = TempDir::new("logs-spool");
    let holder = ok(Log::open(dir.path(), "decisions", SyncPolicy::Every));
    ok(holder.append_at(START, entry(1)));
    // An administrator's command next to the running server.
    let admin = ok(Log::open(dir.path(), "decisions", SyncPolicy::Every));
    assert!(admin.is_spool());
    assert!(!holder.is_spool());
    ok(admin.append_at(START + 1, entry(2)));
    ok(admin.append_at(START + 2, entry(3)));
    assert!(dir.path().join("decisions.spool").exists());
    // Before the drain, both see everything: the table and the spool.
    assert_eq!(numbers(&ok(holder.lines(0))), vec![1, 2, 3]);
    assert_eq!(numbers(&ok(admin.lines(0))), vec![1, 2, 3]);
    assert_eq!(
        numbers(&ok(logs::read(dir.path(), "decisions", 0))),
        vec![1, 2, 3]
    );
    // A spool log has no table to query or maintain.
    assert!(admin.query("SELECT count(*) FROM decisions").is_err());
    ok(admin.maintain(true));
    ok(admin.close());
    ok(holder.maintain(false));
    assert!(!dir.path().join("decisions.spool").exists());
    assert!(!dir.path().join("decisions.spool.draining").exists());
    assert_eq!(numbers(&ok(holder.lines(0))), vec![1, 2, 3]);
    // A second drain finds nothing and duplicates nothing.
    ok(holder.maintain(false));
    assert_eq!(numbers(&ok(holder.lines(0))), vec![1, 2, 3]);
    let spool_mode = |p: &Path| {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(p).map(|m| m.permissions().mode() & 0o777)
    };
    ok(admin.append_at(START + 3, entry(4)));
    assert_eq!(ok(spool_mode(&dir.path().join("decisions.spool"))), 0o600);
}

#[test]
fn a_drain_cut_short_is_finished_by_the_next_one() {
    let dir = TempDir::new("logs-drain-crash");
    let holder = ok(Log::open(dir.path(), "decisions", SyncPolicy::Every));
    let admin = ok(Log::open(dir.path(), "decisions", SyncPolicy::Every));
    ok(admin.append_at(START, entry(1)));
    // A drain that renamed the spool and then died; a new event since.
    ok(fs::rename(
        dir.path().join("decisions.spool"),
        dir.path().join("decisions.spool.draining"),
    ));
    ok(admin.append_at(START + 1, entry(2)));
    assert_eq!(numbers(&ok(holder.lines(0))), vec![1, 2]);
    ok(holder.maintain(false));
    assert!(!dir.path().join("decisions.spool.draining").exists());
    assert!(dir.path().join("decisions.spool").exists());
    ok(holder.maintain(false));
    assert!(!dir.path().join("decisions.spool").exists());
    assert_eq!(numbers(&ok(holder.lines(0))), vec![1, 2]);
}

#[test]
fn many_spooling_writers_lose_nothing_to_a_concurrent_drain() {
    let dir = TempDir::new("logs-spool-race");
    let holder = Arc::new(ok(Log::open(dir.path(), "decisions", SyncPolicy::Every)));
    let writers: Vec<_> = (0..4usize)
        .map(|t| {
            let path = dir.path().to_path_buf();
            std::thread::spawn(move || {
                let admin = ok(Log::open(&path, "decisions", SyncPolicy::Every));
                assert!(admin.is_spool());
                for i in 0..50usize {
                    ok(admin.append_at(START, entry(t * 1000 + i)));
                }
            })
        })
        .collect();
    let drainer = {
        let holder = Arc::clone(&holder);
        std::thread::spawn(move || {
            for _ in 0..20 {
                ok(holder.maintain(false));
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        })
    };
    for writer in writers {
        ok(writer.join().map_err(|_| "writer panicked"));
    }
    ok(drainer.join().map_err(|_| "drainer panicked"));
    ok(holder.maintain(false));
    let mut seen = numbers(&ok(holder.lines(0)));
    seen.sort_unstable();
    let expected: Vec<usize> = (0..4usize)
        .flat_map(|t| (0..50usize).map(move |i| t * 1000 + i))
        .collect();
    assert_eq!(seen, expected);
}

#[test]
fn json_lines_of_0_28_are_imported_once_oldest_first() {
    let dir = TempDir::new("logs-import");
    let line = |n: usize, ts: &str| {
        format!("{{\"schema\":1,\"ts\":\"{ts}\",\"event\":\"served\",\"n\":{n}}}\n")
    };
    ok(fs::write(
        dir.path().join("served.jsonl"),
        format!(
            "{}{}{{\"torn\":",
            line(4, "2026-10-02T00:00:00Z"),
            line(5, "2026-10-02T00:00:01Z")
        ),
    ));
    ok(fs::write(
        dir.path().join("served-2026-10-01.jsonl"),
        format!("{}not json\n", line(3, "2026-10-01T00:00:00Z")),
    ));
    ok(fs::write(
        dir.path().join("served-2026-09-30.2.jsonl"),
        line(2, "2026-09-30T12:00:00Z"),
    ));
    ok(fs::write(
        dir.path().join("served-2026-09-30.jsonl"),
        line(1, "2026-09-30T00:00:00Z"),
    ));
    // Another log's file is left alone.
    ok(fs::write(
        dir.path().join("decisions.jsonl"),
        line(9, "2026-09-30T00:00:00Z"),
    ));
    {
        let log = ok(Log::open(dir.path(), "served", SyncPolicy::BATCHED));
        assert_eq!(numbers(&ok(log.lines(0))), vec![1, 2, 3, 4, 5]);
        ok(log.close());
    }
    let aside = dir.path().join("served.jsonl.imported");
    assert!(aside.join("DONE").exists());
    assert!(aside.join("served.jsonl").exists());
    assert!(!dir.path().join("served.jsonl").exists());
    assert!(dir.path().join("decisions.jsonl").exists());
    // Opened again: nothing imported twice.
    let log = ok(Log::open(dir.path(), "served", SyncPolicy::BATCHED));
    assert_eq!(numbers(&ok(log.lines(0))), vec![1, 2, 3, 4, 5]);
}

#[test]
fn an_import_cut_short_resumes_where_it_stopped() {
    let dir = TempDir::new("logs-import-crash");
    let line = |n: usize| {
        format!(
            "{{\"schema\":1,\"ts\":\"2026-09-30T00:00:0{n}Z\",\"event\":\"served\",\"n\":{n}}}\n"
        )
    };
    // The first attempt moved the file aside and wrote one row, then died.
    {
        let log = ok(Log::open(dir.path(), "served", SyncPolicy::Every));
        ok(log.append_at(START + 1, entry(1)));
        ok(log.close());
    }
    let aside = dir.path().join("served.jsonl.imported");
    ok(fs::create_dir_all(&aside));
    ok(fs::write(
        aside.join("served.jsonl"),
        format!("{}{}{}", line(1), line(2), line(3)),
    ));
    let log = ok(Log::open(dir.path(), "served", SyncPolicy::Every));
    assert_eq!(numbers(&ok(log.lines(0))), vec![1, 2, 3]);
    assert!(aside.join("DONE").exists());
}

// Arrival clocks, one per test (tests run in parallel), in nanoseconds:
// a table writes and retains by the hour and day a row arrived.
static RETENTION_CLOCK: AtomicI64 = AtomicI64::new(0);
static STORE_CLOCK: AtomicI64 = AtomicI64::new(0);

fn retention_clock() -> i64 {
    RETENTION_CLOCK.load(Ordering::SeqCst)
}

fn store_clock() -> i64 {
    STORE_CLOCK.load(Ordering::SeqCst)
}

const NS: i64 = 1_000_000_000;

#[test]
fn maintenance_writes_parquet_and_drops_days_past_retention() {
    let dir = TempDir::new("logs-retention");
    let set = |secs: i64| RETENTION_CLOCK.store(secs * NS, Ordering::SeqCst);
    let open = || {
        ok(Log::open_clocked(
            dir.path(),
            "served",
            SyncPolicy::BATCHED,
            None,
            Some(1),
            retention_clock,
        ))
    };
    {
        let log = open();
        set(START);
        ok(log.append_at(START, entry(1)));
        set(START + DAY);
        ok(log.append_at(START + DAY, entry(2)));
        // Nothing closed yet but the first day's hour.
        set(START + 2 * DAY + 3600);
        ok(log.append_at(START + 2 * DAY + 3600, entry(3)));
        ok(log.maintain(false));
        assert!(!files_ending(&dir.path().join("served"), ".parquet").is_empty());
        // Written to Parquet or not, the events read the same.
        assert_eq!(numbers(&ok(log.lines(0))), vec![1, 2, 3]);
        assert_eq!(numbers(&ok(log.lines(START + DAY))), vec![2, 3]);
        // A day kept: yesterday stays, the day before goes.
        ok(log.maintain(true));
        assert_eq!(numbers(&ok(log.lines(0))), vec![2, 3]);
        ok(log.close());
    }
    assert_eq!(
        numbers(&ok(logs::read(dir.path(), "served", 0))),
        vec![2, 3]
    );
    // Reopened, the table is as it was left.
    assert_eq!(numbers(&ok(open().lines(0))), vec![2, 3]);
}

#[test]
fn a_table_in_a_store_keeps_its_files_there_and_its_wal_here() {
    let dir = TempDir::new("logs-store-local");
    let store = TempDir::new("logs-store");
    let location = store.path().to_string_lossy().into_owned();
    let open = || {
        ok(Log::open_clocked(
            dir.path(),
            "downloads",
            SyncPolicy::Every,
            Some(&location),
            None,
            store_clock,
        ))
    };
    {
        let log = open();
        STORE_CLOCK.store(START * NS, Ordering::SeqCst);
        ok(log.append_at(START, entry(1)));
        STORE_CLOCK.store((START + DAY) * NS, Ordering::SeqCst);
        ok(log.append_at(START + DAY, entry(2)));
        ok(log.maintain(true));
        ok(log.close());
    }
    assert!(!files_ending(&store.path().join("downloads"), ".parquet").is_empty());
    assert!(dir.path().join("store").join("downloads").is_dir());
    assert!(!dir.path().join("downloads").exists());
    // The second row's hour is still open: it waits in the local WAL, and a
    // reopened table reads both.
    assert_eq!(numbers(&ok(open().lines(0))), vec![1, 2]);
}

#[test]
fn a_bad_store_location_is_an_error() {
    let dir = TempDir::new("logs-store-bad");
    let opened = Log::open_in(
        dir.path(),
        "served",
        SyncPolicy::Every,
        Some("s3:///logs"),
        None,
    );
    assert!(opened.is_err());
}

#[test]
fn a_store_location_takes_the_table_name_before_its_query() {
    assert_eq!(sub_location("s3://b/logs", "served"), "s3://b/logs/served");
    assert_eq!(sub_location("s3://b/logs/", "served"), "s3://b/logs/served");
    assert_eq!(
        sub_location("s3://b/logs?endpoint=http://g:3900&region=garage", "served"),
        "s3://b/logs/served?endpoint=http://g:3900&region=garage"
    );
    assert_eq!(
        sub_location("/var/sluis/", "decisions"),
        "/var/sluis/decisions"
    );
}

#[test]
fn the_log_directory_is_user_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("logs-mode");
    let logdir = dir.path().join("log");
    let log = ok(Log::open(&logdir, "served", SyncPolicy::Every));
    ok(log.append_at(START, entry(1)));
    let mode = ok(fs::metadata(&logdir)).permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
}
