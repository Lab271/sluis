//! `sluis-shipper --log-dir D --out-dir O [--retention upstream=90,served=180,decisions=400] [--once]`
//!
//! Ships the JSON-lines logs in D into db-core tables under O. Without
//! `--once` it runs until killed: ships every 5 seconds, flushes closed hours
//! every minute, compacts and applies retention every hour.

use sluis_shipper::{Retention, Shipper, TABLES};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}

fn main() {
    if let Err(e) = run() {
        eprintln!("sluis-shipper: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let (mut log_dir, mut out_dir, mut once) = (None, None, false);
    let mut retention = Retention::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--log-dir" => log_dir = args.next().map(PathBuf::from),
            "--out-dir" => out_dir = args.next().map(PathBuf::from),
            "--once" => once = true,
            "--retention" => {
                let spec = args.next().ok_or("--retention needs a value")?;
                for part in spec.split(',') {
                    let (table, days) = part.split_once('=').ok_or("--retention: table=days")?;
                    if !TABLES.contains(&table) {
                        return Err(format!("--retention: unknown table {table}"));
                    }
                    let days = days
                        .parse::<u32>()
                        .map_err(|e| format!("--retention: {e}"))?;
                    retention.0.insert(table.to_string(), Some(days));
                }
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let log_dir = log_dir.ok_or("--log-dir is required")?;
    let out_dir = out_dir.ok_or("--out-dir is required")?;
    let shipper =
        Shipper::open(&log_dir, &out_dir, &retention, now_nanos).map_err(|e| e.to_string())?;
    let (mut last_flush, mut last_compact) = (Instant::now(), Instant::now());
    loop {
        let stats = shipper.ship_once().map_err(|e| e.to_string())?;
        if stats.shipped + stats.invalid > 0 {
            eprintln!("sluis-shipper: {stats:?}");
        }
        if once {
            shipper.flush().map_err(|e| e.to_string())?;
            return shipper.close().map_err(|e| e.to_string());
        }
        if last_flush.elapsed() >= Duration::from_secs(60) {
            shipper.flush().map_err(|e| e.to_string())?;
            last_flush = Instant::now();
        }
        if last_compact.elapsed() >= Duration::from_secs(3600) {
            shipper.compact().map_err(|e| e.to_string())?;
            last_compact = Instant::now();
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}
