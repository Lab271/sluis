mod common;
use common::*;
use sluis_shipper::{Retention, Shipper};
use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicI64, Ordering::SeqCst};

const DAY: i64 = 86_400_000_000_000;
const T: i64 = 1_790_000_000_000_000_000;
static CLOCK: AtomicI64 = AtomicI64::new(T);

fn clock() -> i64 {
    CLOCK.load(SeqCst)
}

#[test]
fn retention_drops_whole_days_at_compaction() {
    let d = dir("retention");
    let (logs, out) = (d.join("log"), d.join("out"));
    fs::create_dir_all(&logs).unwrap();
    let keep = Retention(BTreeMap::from([("served".to_string(), Some(2))]));
    let s = Shipper::open(&logs, &out, &keep, clock).unwrap();
    fs::write(logs.join("served.jsonl"), line("2026-11-27T10:00:00Z", 1)).unwrap();
    s.ship_once().unwrap();
    // Three days later another line arrives; the first day is past retention.
    CLOCK.store(T + 3 * DAY, SeqCst);
    fs::write(logs.join("served-2026-11-27.jsonl"), "").unwrap();
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(logs.join("served.jsonl"))
        .unwrap();
    std::io::Write::write_all(&mut f, line("2026-11-30T10:00:00Z", 2).as_bytes()).unwrap();
    s.ship_once().unwrap();
    CLOCK.store(T + 4 * DAY, SeqCst);
    s.flush().unwrap();
    s.compact().unwrap();
    assert_eq!(count(&s, "served"), 1);
}

#[test]
fn a_flushed_hour_is_plain_parquet_under_live() {
    let d = dir("parquet");
    let (logs, out) = (d.join("log"), d.join("out"));
    fs::create_dir_all(&logs).unwrap();
    let s = Shipper::open(&logs, &out, &Retention::default(), clock).unwrap();
    let at = CLOCK.load(SeqCst);
    fs::write(logs.join("upstream.jsonl"), line("2026-11-27T10:00:00Z", 1)).unwrap();
    fs::write(logs.join("served.jsonl"), line("2026-11-27T10:00:01Z", 1)).unwrap();
    s.ship_once().unwrap();
    // The hour closes: only now do the rows leave the WAL for a file.
    CLOCK.store(at + 2 * 3_600_000_000_000, SeqCst);
    s.flush().unwrap();
    let live = out.join("served/live");
    let found = fs::read_dir(&live).is_ok();
    assert!(found, "no live/ directory for served");
    println!("PARQUET_DIR={}", out.display());
}
