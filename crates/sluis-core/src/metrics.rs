//! `GET /metrics` in the Prometheus text format (#203), on its own loopback
//! listener for a scraper beside the process (Grafana Alloy or Prometheus).
//!
//! Written in-tree (ADR-0001; ADR-0012 rejects the OpenTelemetry SDK for its
//! dependencies). It carries only what the logs cannot give cheaply: gauges
//! (ages, sizes) read at scrape time, and counters with latency. Verdicts,
//! served blobs and recalls stay in the logs (`decisions`, `served`,
//! `upstream`). Counters live for the process and start again at zero on a
//! restart, as Prometheus expects.

use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::http::server::text;
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Upper bounds, in seconds, of the upstream latency buckets.
const BUCKETS: [f64; 9] = [0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0];

#[derive(Default)]
struct Histogram {
    /// Observations at or under each bound in [`BUCKETS`] (cumulative at render).
    counts: [u64; BUCKETS.len()],
    count: u64,
    sum: f64,
}

#[derive(Default)]
struct State {
    /// `name{labels}` -> value.
    counters: BTreeMap<String, u64>,
    /// Upstream request seconds, by registry.
    upstream: BTreeMap<String, Histogram>,
}

static STATE: Mutex<State> = Mutex::new(State {
    counters: BTreeMap::new(),
    upstream: BTreeMap::new(),
});

/// One value read at scrape time.
pub struct Gauge {
    pub name: &'static str,
    pub help: &'static str,
    /// Label pairs, e.g. `[("registry", "npm")]`.
    pub labels: Vec<(&'static str, String)>,
    pub value: f64,
}

#[mvl::total]
fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[mvl::total]
fn series(name: &str, labels: &[(&str, &str)]) -> String {
    if labels.is_empty() {
        return name.to_string();
    }
    let pairs: Vec<String> = labels
        .iter()
        .map(|(k, v)| format!("{k}=\"{}\"", escape(v)))
        .collect();
    format!("{name}{{{}}}", pairs.join(","))
}

/// Count one event of `name` with `labels`.
#[mvl::partial]
pub fn inc(name: &str, labels: &[(&str, &str)]) {
    if let Ok(mut state) = STATE.lock() {
        let n = state.counters.entry(series(name, labels)).or_default();
        *n = n.saturating_add(1);
    }
}

/// Record one upstream request to `registry` that took `seconds`; `ok` is
/// false when it failed (transport error or a 5xx).
#[mvl::partial]
pub fn observe_upstream(registry: &str, seconds: f64, ok: bool) {
    if !ok {
        inc("sluis_upstream_errors_total", &[("registry", registry)]);
    }
    if let Ok(mut state) = STATE.lock() {
        let h = state.upstream.entry(registry.to_string()).or_default();
        h.count = h.count.saturating_add(1);
        h.sum += seconds;
        let slot = BUCKETS
            .iter()
            .position(|bound| seconds <= *bound)
            .and_then(|i| h.counts.get_mut(i));
        if let Some(n) = slot {
            *n = n.saturating_add(1);
        }
    }
}

/// The text exposition, with `gauges` read by the caller at scrape time.
#[mvl::partial]
pub fn render(gauges: &[Gauge]) -> String {
    let mut out = String::new();
    let (counters, upstream) = match STATE.lock() {
        Ok(state) => (
            state.counters.clone(),
            state
                .upstream
                .iter()
                .map(|(k, h)| (k.clone(), (h.counts, h.count, h.sum)))
                .collect::<Vec<_>>(),
        ),
        Err(_) => (BTreeMap::new(), Vec::new()),
    };
    let mut last = "";
    for (series, value) in &counters {
        let name = series.split('{').next().unwrap_or(series);
        if name != last {
            out.push_str(&format!("# TYPE {name} counter\n"));
            last = name;
        }
        out.push_str(&format!("{series} {value}\n"));
    }
    if !upstream.is_empty() {
        out.push_str("# TYPE sluis_upstream_request_seconds histogram\n");
    }
    for (registry, (counts, count, sum)) in &upstream {
        let registry = escape(registry);
        let mut running = 0u64;
        for (bound, n) in BUCKETS.iter().zip(counts) {
            running = running.saturating_add(*n);
            out.push_str(&format!(
                "sluis_upstream_request_seconds_bucket{{registry=\"{registry}\",le=\"{bound}\"}} {running}\n"
            ));
        }
        out.push_str(&format!(
            "sluis_upstream_request_seconds_bucket{{registry=\"{registry}\",le=\"+Inf\"}} {count}\n\
             sluis_upstream_request_seconds_sum{{registry=\"{registry}\"}} {sum}\n\
             sluis_upstream_request_seconds_count{{registry=\"{registry}\"}} {count}\n"
        ));
    }
    let mut described = "";
    for g in gauges {
        if g.name != described {
            out.push_str(&format!(
                "# HELP {} {}\n# TYPE {} gauge\n",
                g.name, g.help, g.name
            ));
            described = g.name;
        }
        let labels: Vec<(&str, &str)> = g.labels.iter().map(|(k, v)| (*k, v.as_str())).collect();
        out.push_str(&format!("{} {}\n", series(g.name, &labels), g.value));
    }
    out
}

/// Answer `GET /metrics` (and `HEAD`); anything else is refused.
#[mvl::partial]
pub fn handle(head: &RequestHead, gauges: impl Fn() -> Vec<Gauge>) -> Response {
    let method_ok = matches!(head.method.as_str(), "GET" | "HEAD");
    let path = head.path.split('?').next().unwrap_or("");
    let mut r = match (path, method_ok) {
        ("/metrics", true) => text(200, "OK", &render(&gauges())),
        ("/metrics", false) => {
            let mut r = text(405, "Method Not Allowed", "sluis: metrics are read-only\n");
            r.headers
                .push(("Allow".to_string(), "GET, HEAD".to_string()));
            return r;
        }
        _ => return text(404, "Not Found", "sluis: only /metrics is served here\n"),
    };
    r.headers = vec![(
        "Content-Type".to_string(),
        "text/plain; version=0.0.4; charset=utf-8".to_string(),
    )];
    if head.method == "HEAD" {
        r.body.clear();
    }
    r
}

/// Bytes under `root`, walked at most every `max_age` seconds per root so a
/// scrape never walks a large store.
#[mvl::partial]
#[mvl::effect(Fs, Clock)]
pub fn dir_bytes_cached(root: &std::path::Path, max_age: i64) -> f64 {
    static CACHE: Mutex<BTreeMap<std::path::PathBuf, (i64, u64)>> = Mutex::new(BTreeMap::new());
    let now = crate::clock::now_unix();
    if let Ok(cache) = CACHE.lock() {
        if let Some((at, bytes)) = cache.get(root) {
            if now.saturating_sub(*at) < max_age {
                return *bytes as f64;
            }
        }
    }
    let bytes = dir_bytes(root);
    if let Ok(mut cache) = CACHE.lock() {
        cache.insert(root.to_path_buf(), (now, bytes));
    }
    bytes as f64
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn dir_bytes(root: &std::path::Path) -> u64 {
    let mut total = 0u64;
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            match entry.metadata() {
                Ok(m) if m.is_dir() => pending.push(entry.path()),
                Ok(m) => total = total.saturating_add(m.len()),
                Err(_) => {}
            }
        }
    }
    total
}
