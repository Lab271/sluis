//! The wall clock, in one place. Everything that decides something from "now"
//! (the delay rule, log rotation, record timestamps) takes it as a value
//! (ADR-0004); only the edges of the program read it, here.

use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds since the Unix epoch.
#[mvl::partial]
#[mvl::effect(Clock)]
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
