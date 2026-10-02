//! The append-only JSON-lines logs (E3-S8): whole lines from many threads, a
//! torn last line skipped by the reader and cut off by the writer, daily
//! rotation and retention.

use crate::tmp::TempDir;
use sluis_core::json::{self, Value};
use sluis_core::logs::{JsonlLog, SyncPolicy, read_complete_lines};
use std::fs;
use std::io::Write;
use std::sync::Arc;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn entry(n: usize) -> Vec<(String, Value)> {
    vec![
        ("n".to_string(), Value::Number(n as f64)),
        ("pad".to_string(), Value::String("x".repeat(n % 300))),
    ]
}

const DAY: i64 = 86_400;
/// 2026-09-30T00:00:00Z.
const START: i64 = 1_790_726_400;

#[test]
fn concurrent_writers_produce_only_whole_parseable_lines() {
    let dir = TempDir::new("logs-stress");
    let log = Arc::new(ok(JsonlLog::open(
        dir.path(),
        "served",
        SyncPolicy::BATCHED,
    )));
    let threads: Vec<_> = (0..16usize)
        .map(|t| {
            let log = Arc::clone(&log);
            std::thread::spawn(move || {
                for i in 0..250usize {
                    ok(log.append_at(START, entry(t * 1000 + i)));
                }
            })
        })
        .collect();
    for thread in threads {
        ok(thread.join().map_err(|_| "writer panicked"));
    }
    let text = ok(fs::read_to_string(log.path()));
    let mut seen = Vec::new();
    for line in text.lines() {
        let value = ok(json::parse(line.as_bytes()));
        assert_eq!(value.get("schema"), Some(&Value::Number(1.0)));
        assert_eq!(
            value.get("ts").and_then(Value::as_str),
            Some("2026-09-30T00:00:00Z")
        );
        match value.get("n") {
            Some(Value::Number(n)) => seen.push(*n as usize),
            other => unreachable!("no n: {other:?}"),
        }
    }
    seen.sort_unstable();
    let expected: Vec<usize> = (0..16usize)
        .flat_map(|t| (0..250usize).map(move |i| t * 1000 + i))
        .collect();
    assert_eq!(seen, expected, "every entry exactly once");
}

#[test]
fn a_torn_last_line_is_skipped_by_the_reader_and_cut_off_by_the_writer() {
    let dir = TempDir::new("logs-torn");
    {
        let log = ok(JsonlLog::open(dir.path(), "decisions", SyncPolicy::Every));
        ok(log.append_at(START, entry(1)));
        ok(log.append_at(START, entry(2)));
    }
    let path = dir.path().join("decisions.jsonl");
    // A crash in the middle of the third write.
    let mut file = ok(fs::OpenOptions::new().append(true).open(&path));
    ok(file.write_all(b"{\"schema\":1,\"ts\":\"2026-09-30T00:00:0"));
    drop(file);

    let (lines, next) = ok(read_complete_lines(&path, 0));
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines.iter().all(|l| json::parse(l.as_bytes()).is_ok()));
    assert!(
        next < ok(fs::metadata(&path)).len(),
        "the offset stops before the fragment"
    );

    let log = ok(JsonlLog::open(dir.path(), "decisions", SyncPolicy::Every));
    ok(log.append_at(START, entry(3)));
    let (lines, _) = ok(read_complete_lines(&path, 0));
    assert_eq!(
        lines.len(),
        3,
        "the fragment is gone, the new entry is whole: {lines:?}"
    );
    assert!(lines.iter().all(|l| json::parse(l.as_bytes()).is_ok()));
}

#[test]
fn reading_resumes_at_the_offset_and_survives_a_shorter_file() {
    let dir = TempDir::new("logs-offset");
    let log = ok(JsonlLog::open(dir.path(), "served", SyncPolicy::Every));
    for n in 0..5 {
        ok(log.append_at(START, entry(n)));
    }
    let (first, offset) = ok(read_complete_lines(&log.path(), 0));
    assert_eq!(first.len(), 5);
    for n in 5..7 {
        ok(log.append_at(START, entry(n)));
    }
    let (more, next) = ok(read_complete_lines(&log.path(), offset));
    assert_eq!(more.len(), 2);
    let (none, same) = ok(read_complete_lines(&log.path(), next));
    assert!(none.is_empty());
    assert_eq!(same, next);
    // An offset past the end (a new file replaced the old one) starts over.
    let (all, _) = ok(read_complete_lines(&log.path(), next + 10_000));
    assert_eq!(all.len(), 7);
}

#[test]
fn a_new_day_rotates_the_file_by_rename() {
    let dir = TempDir::new("logs-rotate");
    let log = ok(JsonlLog::open_at(
        dir.path(),
        "served",
        SyncPolicy::Every,
        START,
    ));
    ok(log.append_at(START + 100, entry(1)));
    ok(log.append_at(START + 200, entry(2)));
    let before = ok(fs::read_to_string(log.path()));
    ok(log.append_at(START + DAY + 5, entry(3)));

    let rotated = dir.path().join("served-2026-09-30.jsonl");
    assert_eq!(
        ok(fs::read_to_string(&rotated)),
        before,
        "the old day's file, whole"
    );
    let live = ok(fs::read_to_string(log.path()));
    assert_eq!(live.lines().count(), 1);
    assert!(live.contains("2026-10-01T00:00:05Z"), "{live}");
    // Same-day appends after a rotation stay in the new file.
    ok(log.append_at(START + DAY + 9, entry(4)));
    assert_eq!(ok(fs::read_to_string(log.path())).lines().count(), 2);
}

#[test]
fn a_new_file_belongs_to_the_day_of_its_first_entry_not_the_clock() {
    let dir = TempDir::new("logs-first-entry");
    let log = ok(JsonlLog::open(dir.path(), "served", SyncPolicy::Every));
    // 2100-01-01: a later day than the clock's when the log was opened, and
    // still nothing to rotate, because the file was empty.
    let later = 4_102_444_800;
    ok(log.append_at(later + 5, entry(1)));
    ok(log.append_at(later + DAY + 5, entry(2)));
    let names: Vec<String> = ok(fs::read_dir(dir.path()))
        .map(|e| ok(e).file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("served-"))
        .collect();
    assert_eq!(names, vec!["served-2100-01-01.jsonl".to_string()]);
    assert_eq!(ok(fs::read_to_string(log.path())).lines().count(), 1);
}

#[test]
fn rotating_twice_for_one_day_never_overwrites() {
    let dir = TempDir::new("logs-rotate-twice");
    let day = |n: i64| START + n * DAY + 10;
    // An existing file is dated by its modification time: make it the day
    // each run wrote it, not the day this test runs.
    let written_on = |n: i64| {
        let file = ok(fs::OpenOptions::new()
            .write(true)
            .open(dir.path().join("served.jsonl")));
        let at = std::time::UNIX_EPOCH
            + std::time::Duration::from_secs(u64::try_from(day(n)).unwrap_or(0));
        ok(file.set_modified(at));
    };
    {
        let log = ok(JsonlLog::open(dir.path(), "served", SyncPolicy::Every));
        ok(log.append_at(day(0), entry(1)));
    }
    written_on(0);
    // A restart on the next day, then another restart the same day.
    for n in 1..=2 {
        let log = ok(JsonlLog::open(dir.path(), "served", SyncPolicy::Every));
        ok(log.append_at(day(n), entry(10 + n as usize)));
        drop(log);
        written_on(n);
    }
    let names: Vec<String> = ok(fs::read_dir(dir.path()))
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("served-"))
        .collect();
    let mut total = 0;
    for name in &names {
        total += ok(fs::read_to_string(dir.path().join(name)))
            .lines()
            .count();
    }
    assert!(total >= 2, "{names:?}");
}

#[test]
fn rotated_files_past_retention_are_deleted() {
    let dir = TempDir::new("logs-retention");
    for date in ["2026-01-01", "2026-09-01", "2026-09-29"] {
        ok(fs::write(
            dir.path().join(format!("served-{date}.jsonl")),
            "{}\n",
        ));
    }
    ok(fs::write(
        dir.path().join("decisions-2026-01-01.jsonl"),
        "{}\n",
    ));
    let log = ok(JsonlLog::open(dir.path(), "served", SyncPolicy::Every));
    let deleted = ok(log.prune(30, START + 12 * 3600));
    assert_eq!(deleted, 1);
    assert!(!dir.path().join("served-2026-01-01.jsonl").exists());
    assert!(dir.path().join("served-2026-09-01.jsonl").exists());
    assert!(dir.path().join("served-2026-09-29.jsonl").exists());
    assert!(
        dir.path().join("decisions-2026-01-01.jsonl").exists(),
        "another log's files are not touched"
    );
}

#[test]
fn the_log_file_is_user_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("logs-mode");
    let log = ok(JsonlLog::open(
        &dir.path().join("log"),
        "served",
        SyncPolicy::Every,
    ));
    ok(log.append_at(START, entry(1)));
    let mode = ok(fs::metadata(log.path())).permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let dir_mode = ok(fs::metadata(dir.path().join("log")))
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
}
