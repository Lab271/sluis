mod common;
use common::*;
use sluis_shipper::{Retention, Shipper};
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;

fn now() -> i64 {
    1_790_000_000_000_000_000
}

fn open(logs: &std::path::Path, out: &std::path::Path) -> Shipper {
    Shipper::open(logs, out, &Retention::default(), now).unwrap()
}

#[test]
fn ships_every_line_once_and_picks_up_appends() {
    let d = dir("basic");
    let (logs, out) = (d.join("log"), d.join("out"));
    fs::create_dir_all(&logs).unwrap();
    fs::write(
        logs.join("served.jsonl"),
        line("2026-11-27T10:00:00Z", 1) + &line("2026-11-27T10:00:01Z", 2),
    )
    .unwrap();
    let s = open(&logs, &out);
    assert_eq!(s.ship_once().unwrap().shipped, 2);
    assert_eq!(
        s.ship_once().unwrap().shipped,
        0,
        "nothing new, nothing written"
    );
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(logs.join("served.jsonl"))
        .unwrap();
    f.write_all(line("2026-11-27T10:00:02Z", 3).as_bytes())
        .unwrap();
    assert_eq!(s.ship_once().unwrap().shipped, 1);
    assert_eq!(count(&s, "served"), 3);
    // A restart continues where it stopped.
    s.close().unwrap();
    let s = open(&logs, &out);
    assert_eq!(s.ship_once().unwrap().shipped, 0);
    assert_eq!(count(&s, "served"), 3);
}

#[test]
fn a_crash_before_the_offset_is_saved_loses_and_duplicates_nothing() {
    let d = dir("crash");
    let (logs, out) = (d.join("log"), d.join("out"));
    fs::create_dir_all(&logs).unwrap();
    let log = logs.join("decisions.jsonl");
    fs::write(
        &log,
        line("2026-11-27T10:00:00Z", 1) + &line("2026-11-27T10:00:01Z", 2),
    )
    .unwrap();
    let s = open(&logs, &out);
    s.ship_once().unwrap();
    s.close().unwrap();
    // The rows are durable, but the process died before it saved the offset:
    // no offset, and the batch recorded as in flight.
    let inode = fs::metadata(&log).unwrap().ino();
    fs::remove_file(out.join("ship/decisions.state")).unwrap();
    fs::write(out.join("ship/decisions.inflight"), format!("{inode} 0\n")).unwrap();
    // A line arrived meanwhile.
    let mut f = fs::OpenOptions::new().append(true).open(&log).unwrap();
    f.write_all(line("2026-11-27T10:00:02Z", 3).as_bytes())
        .unwrap();
    let s = open(&logs, &out);
    let stats = s.ship_once().unwrap();
    assert_eq!((stats.already_there, stats.shipped), (2, 1));
    assert_eq!(count(&s, "decisions"), 3);
}

#[test]
fn a_rotated_file_is_finished_and_the_new_one_followed() {
    let d = dir("rotate");
    let (logs, out) = (d.join("log"), d.join("out"));
    fs::create_dir_all(&logs).unwrap();
    fs::write(logs.join("served.jsonl"), line("2026-11-27T10:00:00Z", 1)).unwrap();
    let s = open(&logs, &out);
    s.ship_once().unwrap();
    // Rotation: the file is renamed, more was appended to it, a new one starts.
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(logs.join("served.jsonl"))
        .unwrap();
    f.write_all(line("2026-11-27T10:00:01Z", 2).as_bytes())
        .unwrap();
    fs::rename(
        logs.join("served.jsonl"),
        logs.join("served-2026-11-27.jsonl"),
    )
    .unwrap();
    fs::write(logs.join("served.jsonl"), line("2026-11-28T00:00:00Z", 3)).unwrap();
    let stats = s.ship_once().unwrap();
    assert_eq!(
        stats.shipped, 2,
        "the tail of the old file and the new file, nothing twice"
    );
    assert_eq!(count(&s, "served"), 3);
}

#[test]
fn an_invalid_line_is_skipped_and_the_rest_ship() {
    let d = dir("invalid");
    let (logs, out) = (d.join("log"), d.join("out"));
    fs::create_dir_all(&logs).unwrap();
    let text = line("2026-11-27T10:00:00Z", 1)
        + "this is not json\n"
        + "{\"no\":\"ts\"}\n"
        + &line("2026-11-27T10:00:01Z", 2);
    fs::write(logs.join("upstream.jsonl"), text).unwrap();
    let s = open(&logs, &out);
    let stats = s.ship_once().unwrap();
    assert_eq!((stats.shipped, stats.invalid), (2, 2));
    assert_eq!(count(&s, "upstream"), 2);
    assert_eq!(
        s.ship_once().unwrap().invalid,
        0,
        "an invalid line is not retried"
    );
}

#[test]
fn an_unterminated_last_line_waits_for_its_newline() {
    let d = dir("torn");
    let (logs, out) = (d.join("log"), d.join("out"));
    fs::create_dir_all(&logs).unwrap();
    let partial = line("2026-11-27T10:00:01Z", 2);
    let partial = &partial[..partial.len() - 1];
    fs::write(
        logs.join("served.jsonl"),
        line("2026-11-27T10:00:00Z", 1) + partial,
    )
    .unwrap();
    let s = open(&logs, &out);
    assert_eq!(s.ship_once().unwrap().shipped, 1);
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(logs.join("served.jsonl"))
        .unwrap();
    f.write_all(b"\n").unwrap();
    assert_eq!(s.ship_once().unwrap().shipped, 1);
    assert_eq!(count(&s, "served"), 2);
}

#[test]
fn the_join_columns_are_promoted_in_both_tables() {
    let d = dir("join");
    let (logs, out) = (d.join("log"), d.join("out"));
    fs::create_dir_all(&logs).unwrap();
    fs::write(logs.join("upstream.jsonl"), line("2026-11-27T10:00:00Z", 1)).unwrap();
    fs::write(logs.join("served.jsonl"), line("2026-11-27T10:00:01Z", 1)).unwrap();
    let s = open(&logs, &out);
    s.ship_once().unwrap();
    let key = |t: &str| {
        s.table(t)
            .unwrap()
            .query(&format!("SELECT request_id, purl FROM {t}"))
            .unwrap()
            .rows
    };
    assert_eq!(key("upstream"), key("served"));
    assert_eq!(key("served").len(), 1);
}
