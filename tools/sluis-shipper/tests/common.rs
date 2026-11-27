#![allow(dead_code)]
use db_core::engine::Cell;
use sluis_shipper::Shipper;
use std::path::PathBuf;

pub fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sluis-shipper-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

pub fn line(ts: &str, n: u32) -> String {
    format!(
        "{{\"schema\":1,\"ts\":\"{ts}\",\"event\":\"served\",\"purl\":\"pkg:cargo/a@{n}\",\"request-id\":\"r{n}\",\"who\":\"x\"}}\n"
    )
}

pub fn count(s: &Shipper, table: &str) -> i64 {
    let r = s
        .table(table)
        .unwrap()
        .query(&format!("SELECT count(*) FROM {table}"))
        .unwrap();
    match r.rows[0][0] {
        Cell::Int(n) => n,
        ref other => panic!("count was {other:?}"),
    }
}
