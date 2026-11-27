//! The statistics page (#240): a read-only page of aggregate numbers, on its
//! own listener, in `sluis server` and `sluis dev`. `GET /` is HTML,
//! `GET /stats.json` the same numbers as JSON; nothing else, no cookies, no
//! state change. No package names, users or IPs.
//!
//! A figure a mode cannot know is `None` and left out of that mode's page,
//! never shown as zero. The numbers are cached for [`CACHE_SECONDS`], so
//! reading the logs does not slow a large store.
//!
//! The page has no login: on the public server it sits behind Caddy and the
//! security group's IP restriction (ADR-0022). `sluis dev` passes a
//! [`Guard`], and then only a request carrying the per-user token is
//! answered (as `Authorization`, or as the first path segment).

use crate::book::Book;
use crate::clock::now_unix;
use crate::guard::{Guard, constant_time_eq};
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::http::server::text;
use crate::json::Value;
use crate::osv::db::Advisories;
use crate::policy::CutOff;
use crate::policy::watch::Watched;
use crate::record::State;
use crate::registry::Registry;
use crate::snapshot::policy_digest;
use crate::time::{format_rfc3339, parse_rfc3339};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// How long the numbers are kept before the logs are read again.
pub const CACHE_SECONDS: i64 = 30;

/// The window of the served and refused counts.
const WINDOW_SECONDS: i64 = 24 * 60 * 60;

/// One reading of the numbers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Stats {
    /// Unix seconds when this was read.
    pub taken: i64,
    /// Artifacts by state name.
    pub by_state: BTreeMap<String, u64>,
    /// Artifacts by registry name.
    pub by_ecosystem: BTreeMap<String, u64>,
    /// Artifacts served in the last 24 h; `None` where no log says.
    pub served_24h: Option<u64>,
    /// Artifacts refused (blocked or recalled) in the last 24 h.
    pub refused_24h: Option<u64>,
    /// Advisories in the local OSV data, by registry.
    pub advisories: BTreeMap<String, u64>,
    /// Unix seconds of the newest snapshot, if one was issued.
    pub snapshot_at: Option<i64>,
    /// A short digest of the policy in force.
    pub policy: String,
    /// What the kill switch cuts: `what`, `reason`.
    pub cuts: Vec<(String, String)>,
    /// Registries whose public upstream is cut off.
    pub registries_cut: Vec<String>,
}

/// Where the numbers come from.
#[derive(Clone)]
pub struct Sources {
    pub book: Arc<Book>,
    pub policy: Arc<Watched>,
    pub advisories: Arc<Advisories>,
    /// The log directory (`decisions.jsonl`).
    pub log_dir: PathBuf,
    /// The `served.jsonl` to count, if the mode has one.
    pub served: Option<PathBuf>,
}

/// The files of one log that can hold lines of the last 24 h: the file
/// itself and the rotated file of yesterday and today.
#[mvl::partial]
#[mvl::effect(Fs)]
fn window_files(path: &Path, now: i64) -> Vec<PathBuf> {
    let mut files = vec![path.to_path_buf()];
    let (Some(dir), Some(stem)) = (path.parent(), path.file_stem().and_then(|s| s.to_str())) else {
        return files;
    };
    let wanted: Vec<String> = [now.saturating_sub(86_400), now]
        .iter()
        .map(|t| format_rfc3339(*t).get(..10).unwrap_or("").to_string())
        .collect();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return files;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let rotated = name
            .strip_prefix(&format!("{stem}-"))
            .is_some_and(|rest| wanted.iter().any(|d| rest.starts_with(d.as_str())));
        if rotated {
            files.push(entry.path());
        }
    }
    files
}

/// The lines of `files` whose `ts` falls in the window ending `now`, parsed.
#[mvl::partial]
#[mvl::effect(Fs)]
fn lines_in_window(files: &[PathBuf], now: i64) -> Vec<Value> {
    let mut out = Vec::new();
    for file in files {
        let Ok(content) = std::fs::read(file) else {
            continue;
        };
        let content = String::from_utf8_lossy(&content);
        for line in content.lines() {
            let Ok(value) = crate::json::parse(line.as_bytes()) else {
                continue;
            };
            let at = value
                .get("ts")
                .and_then(Value::as_str)
                .and_then(parse_rfc3339);
            if at.is_some_and(|t| t > now.saturating_sub(WINDOW_SECONDS) && t <= now) {
                out.push(value);
            }
        }
    }
    out
}

/// Count `served` events and refusals (a state change `to` blocked or
/// recalled) in already-windowed lines.
#[mvl::total]
pub fn count_events(served: &[Value], decisions: &[Value]) -> (u64, u64) {
    let is = |v: &Value, key: &str, want: &[&str]| {
        v.get(key)
            .and_then(Value::as_str)
            .is_some_and(|s| want.contains(&s))
    };
    let served = served
        .iter()
        .filter(|v| is(v, "event", &["served"]))
        .count();
    let refused = decisions
        .iter()
        .filter(|v| is(v, "event", &["state"]) && is(v, "to", &["blocked", "recalled"]))
        .count();
    (served as u64, refused as u64)
}

/// Read the numbers as of `now`.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn collect(sources: &Sources, now: i64) -> Stats {
    let mut stats = Stats {
        taken: now,
        ..Stats::default()
    };
    for state in [
        State::Quarantined,
        State::Released,
        State::Recalled,
        State::Blocked,
    ] {
        stats.by_state.insert(state.name().to_string(), 0);
    }
    for record in sources.book.records() {
        let n = stats
            .by_state
            .entry(record.state.name().to_string())
            .or_default();
        *n = n.saturating_add(1);
        let n = stats
            .by_ecosystem
            .entry(record.registry.name().to_string())
            .or_default();
        *n = n.saturating_add(1);
    }
    let decisions = lines_in_window(
        &window_files(&sources.log_dir.join("decisions.jsonl"), now),
        now,
    );
    let served = sources
        .served
        .as_ref()
        .map(|path| lines_in_window(&window_files(path, now), now));
    let (served_n, refused) = count_events(served.as_deref().unwrap_or(&[]), &decisions);
    stats.served_24h = served.map(|_| served_n);
    stats.refused_24h = Some(refused);
    for registry in Registry::ALL {
        if let Ok(count) = sources.advisories.count(registry) {
            stats.advisories.insert(registry.name().to_string(), count);
        }
    }
    stats.snapshot_at = std::fs::metadata(sources.book.root().join("snapshots").join("sequence"))
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_secs()).ok());
    let policy = sources.policy.in_force();
    stats.policy = policy_digest(&policy)
        .strip_prefix("sha256:")
        .unwrap_or("")
        .chars()
        .take(12)
        .collect();
    for cut in &policy.cuts {
        let what = match &cut.what {
            CutOff::Registry(r) => {
                stats.registries_cut.push(r.name().to_string());
                format!("registry {}", r.name())
            }
            CutOff::Host(h) => format!("host {h}"),
            CutOff::Jurisdiction(j) => format!("jurisdiction {j}"),
        };
        stats.cuts.push((what, cut.reason.clone()));
    }
    stats
}

fn map_json(map: &BTreeMap<String, u64>) -> Value {
    Value::Object(
        map.iter()
            .map(|(k, v)| (k.clone(), Value::Number(*v as f64)))
            .collect(),
    )
}

/// The numbers as JSON.
#[mvl::total]
pub fn to_json(stats: &Stats) -> String {
    let mut fields = vec![
        (
            "taken".to_string(),
            Value::String(format_rfc3339(stats.taken)),
        ),
        ("artifacts_by_state".to_string(), map_json(&stats.by_state)),
        (
            "artifacts_by_ecosystem".to_string(),
            map_json(&stats.by_ecosystem),
        ),
    ];
    if let Some(n) = stats.served_24h {
        fields.push(("served_24h".to_string(), Value::Number(n as f64)));
    }
    if let Some(n) = stats.refused_24h {
        fields.push(("refused_24h".to_string(), Value::Number(n as f64)));
    }
    fields.push(("advisories".to_string(), map_json(&stats.advisories)));
    if let Some(at) = stats.snapshot_at {
        fields.push(("snapshot_at".to_string(), Value::String(format_rfc3339(at))));
    }
    fields.push(("policy".to_string(), Value::String(stats.policy.clone())));
    fields.push((
        "kill_switch".to_string(),
        Value::Array(
            stats
                .cuts
                .iter()
                .map(|(what, reason)| {
                    Value::Object(vec![
                        ("what".to_string(), Value::String(what.clone())),
                        ("reason".to_string(), Value::String(reason.clone())),
                    ])
                })
                .collect(),
        ),
    ));
    Value::Object(fields).to_json()
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn rows(map: &BTreeMap<String, u64>) -> String {
    map.iter()
        .map(|(k, v)| format!("<tr><td>{}</td><td>{v}</td></tr>", escape(k)))
        .collect()
}

/// The numbers as an HTML page.
#[mvl::total]
pub fn to_html(stats: &Stats) -> String {
    let mut body = String::new();
    body.push_str("<h2>Artifacts by state</h2><table>");
    body.push_str(&rows(&stats.by_state));
    body.push_str("</table><h2>Artifacts by ecosystem</h2><table>");
    body.push_str(&rows(&stats.by_ecosystem));
    body.push_str("</table><h2>Last 24 hours</h2><table>");
    if let Some(n) = stats.served_24h {
        body.push_str(&format!("<tr><td>served</td><td>{n}</td></tr>"));
    }
    if let Some(n) = stats.refused_24h {
        body.push_str(&format!("<tr><td>refused</td><td>{n}</td></tr>"));
    }
    body.push_str("</table><h2>Advisories</h2><table>");
    body.push_str(&rows(&stats.advisories));
    body.push_str("</table><h2>Policy and snapshot</h2><table>");
    body.push_str(&format!(
        "<tr><td>policy</td><td>{}</td></tr>",
        escape(&stats.policy)
    ));
    if let Some(at) = stats.snapshot_at {
        body.push_str(&format!(
            "<tr><td>last snapshot</td><td>{}</td></tr>",
            format_rfc3339(at)
        ));
    }
    body.push_str("</table><h2>Kill switch</h2>");
    if stats.cuts.is_empty() {
        body.push_str("<p>nothing is cut off</p>");
    } else {
        body.push_str("<table>");
        for (what, reason) in &stats.cuts {
            body.push_str(&format!(
                "<tr><td>{}</td><td>{}</td></tr>",
                escape(what),
                escape(reason)
            ));
        }
        body.push_str("</table>");
    }
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>sluis</title></head><body>\
<p><strong>Placeholder:</strong> a read-only statistics page until Okta sign-in (E9) exists.</p>\
<h1>sluis</h1><p>as of {}</p>{body}</body></html>",
        format_rfc3339(stats.taken)
    )
}

/// The numbers, read again at most every [`CACHE_SECONDS`].
pub struct Cache<F> {
    read: F,
    held: Mutex<Option<Stats>>,
}

impl<F: Fn(i64) -> Stats> Cache<F> {
    /// A cache over `read`, which takes the time.
    #[mvl::total]
    pub fn over(read: F) -> Cache<F> {
        Cache {
            read,
            held: Mutex::new(None),
        }
    }

    /// The numbers as of `now`: the held reading if it is young enough.
    #[mvl::partial]
    pub fn get(&self, now: i64) -> Stats {
        let Ok(mut held) = self.held.lock() else {
            return (self.read)(now);
        };
        match held.as_ref() {
            Some(s) if now >= s.taken && now.saturating_sub(s.taken) < CACHE_SECONDS => s.clone(),
            _ => {
                let fresh = (self.read)(now);
                *held = Some(fresh.clone());
                fresh
            }
        }
    }
}

/// Security headers on every response.
#[mvl::total]
fn with_headers(mut response: Response) -> Response {
    for (k, v) in [
        (
            "Content-Security-Policy",
            "default-src 'none'; style-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Cache-Control", "no-store"),
    ] {
        response.headers.push((k.to_string(), v.to_string()));
    }
    response
}

/// Answer one request. With a `guard`, the token is required: as
/// `Authorization`, or as the first path segment (`/<token>/stats.json`).
#[mvl::partial]
pub fn handle(
    request: RequestHead,
    cache: &Cache<impl Fn(i64) -> Stats>,
    guard: Option<&Guard>,
    now: i64,
) -> Response {
    let mut request = request;
    if let Some(guard) = guard {
        if let Some((segment, rest)) = request
            .path
            .strip_prefix('/')
            .and_then(|p| p.split_once('/'))
        {
            if constant_time_eq(segment.as_bytes(), guard.token().as_bytes()) {
                request
                    .headers
                    .push(("Authorization".to_string(), guard.token().to_string()));
                request.path = format!("/{rest}");
            }
        }
        if let Err(refusal) = guard.check(&request, None) {
            return with_headers(refusal);
        }
    }
    if !["GET", "HEAD"].contains(&request.method.as_str()) {
        let mut response = text(405, "Method Not Allowed", "sluis: this page is read-only\n");
        response
            .headers
            .push(("Allow".to_string(), "GET, HEAD".to_string()));
        return with_headers(response);
    }
    let path = request.path.split('?').next().unwrap_or("");
    let mut response = match path {
        "/" => {
            let mut r = text(200, "OK", &to_html(&cache.get(now)));
            r.headers = vec![(
                "Content-Type".to_string(),
                "text/html; charset=utf-8".to_string(),
            )];
            r
        }
        "/stats.json" => {
            let mut r = text(200, "OK", &to_json(&cache.get(now)));
            r.headers = vec![("Content-Type".to_string(), "application/json".to_string())];
            r
        }
        _ => text(404, "Not Found", "sluis: not found\n"),
    };
    if request.method == "HEAD" {
        response.body.clear();
    }
    with_headers(response)
}

/// The cache over `sources`, reading the clock.
#[mvl::partial]
#[mvl::effect(Fs, Clock)]
pub fn cache_over(sources: Sources) -> Cache<impl Fn(i64) -> Stats> {
    Cache::over(move |now| collect(&sources, now))
}

/// Now, for callers of [`handle`].
#[mvl::partial]
#[mvl::effect(Clock)]
pub fn now() -> i64 {
    now_unix()
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    fn line(json: &str) -> Value {
        crate::json::parse(json.as_bytes()).expect("json")
    }

    fn stats() -> Stats {
        let mut s = Stats {
            taken: 1_000,
            policy: "abc".to_string(),
            ..Stats::default()
        };
        s.by_state.insert("released".to_string(), 3);
        s.served_24h = Some(7);
        s.refused_24h = Some(2);
        s
    }

    fn cache_of(s: Stats) -> Cache<impl Fn(i64) -> Stats> {
        Cache::over(move |now| Stats {
            taken: now,
            ..s.clone()
        })
    }

    #[test]
    fn counts_served_and_refusals() {
        let served = [line(r#"{"event":"served"}"#), line(r#"{"event":"fetch"}"#)];
        let decisions = [
            line(r#"{"event":"state","to":"blocked"}"#),
            line(r#"{"event":"state","to":"recalled"}"#),
            line(r#"{"event":"state","to":"released"}"#),
            line(r#"{"event":"policy"}"#),
        ];
        assert_eq!(count_events(&served, &decisions), (1, 2));
    }

    #[test]
    fn window_keeps_only_the_last_day() {
        let dir = std::env::temp_dir().join(format!("sluis-web-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("served.jsonl");
        let now = 2_000_000_000;
        let at = |t: i64| {
            format!(
                "{{\"ts\":\"{}\",\"event\":\"served\"}}\n",
                format_rfc3339(t)
            )
        };
        std::fs::write(
            &path,
            [
                at(now - 100),
                at(now - WINDOW_SECONDS),
                at(now - WINDOW_SECONDS + 1),
            ]
            .concat(),
        )
        .expect("write");
        let lines = lines_in_window(&window_files(&path, now), now);
        assert_eq!(lines.len(), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn serves_html_and_json_with_headers() {
        let cache = cache_of(stats());
        let html = handle(RequestHead::get("/"), &cache, None, 1_000);
        assert_eq!(html.status, 200);
        assert!(String::from_utf8_lossy(&html.body).contains("Placeholder"));
        assert!(html.header("content-security-policy").is_some());
        assert_eq!(html.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(html.header("referrer-policy"), Some("no-referrer"));
        let json = handle(RequestHead::get("/stats.json"), &cache, None, 1_000);
        let value = crate::json::parse(&json.body).expect("json");
        assert_eq!(
            value.get("served_24h").map(Value::to_json),
            Some("7".to_string())
        );
    }

    #[test]
    fn a_figure_the_mode_lacks_is_left_out() {
        let mut s = stats();
        s.served_24h = None;
        let json = to_json(&s);
        assert!(!json.contains("served_24h"));
        assert!(!to_html(&s).contains("<td>served</td>"));
    }

    #[test]
    fn only_get_and_head_and_head_has_no_body() {
        let cache = cache_of(stats());
        let mut post = RequestHead::get("/");
        post.method = "POST".to_string();
        let refused = handle(post, &cache, None, 1_000);
        assert_eq!(refused.status, 405);
        assert!(refused.header("x-content-type-options").is_some());
        let mut head = RequestHead::get("/");
        head.method = "HEAD".to_string();
        let answered = handle(head, &cache, None, 1_000);
        assert_eq!(answered.status, 200);
        assert!(answered.body.is_empty());
        assert_eq!(
            handle(RequestHead::get("/x"), &cache, None, 1_000).status,
            404
        );
    }

    #[test]
    fn the_cache_reads_again_after_thirty_seconds() {
        let reads = Arc::new(Mutex::new(0u32));
        let counter = Arc::clone(&reads);
        let cache = Cache::over(move |now| {
            *counter.lock().expect("lock") += 1;
            Stats {
                taken: now,
                ..Stats::default()
            }
        });
        cache.get(100);
        cache.get(100 + CACHE_SECONDS - 1);
        assert_eq!(*reads.lock().expect("lock"), 1);
        cache.get(100 + CACHE_SECONDS);
        assert_eq!(*reads.lock().expect("lock"), 2);
        // A clock that went backwards is not a young reading.
        cache.get(10);
        assert_eq!(*reads.lock().expect("lock"), 3);
    }

    #[test]
    fn with_a_guard_the_token_is_required() {
        let cache = cache_of(stats());
        let guard = Guard::new("sekret".to_string());
        let host = |mut r: RequestHead| {
            r.headers
                .push(("Host".to_string(), "127.0.0.1:7275".to_string()));
            r
        };
        let none = handle(host(RequestHead::get("/")), &cache, Some(&guard), 1_000);
        assert_eq!(none.status, 401);
        assert!(none.header("x-content-type-options").is_some());
        let wrong = handle(
            host(RequestHead::get("/nope/")),
            &cache,
            Some(&guard),
            1_000,
        );
        assert_eq!(wrong.status, 401);
        let path = handle(
            host(RequestHead::get("/sekret/")),
            &cache,
            Some(&guard),
            1_000,
        );
        assert_eq!(path.status, 200);
        let json = handle(
            host(RequestHead::get("/sekret/stats.json")),
            &cache,
            Some(&guard),
            1_000,
        );
        assert_eq!(json.status, 200);
        let mut bearer = host(RequestHead::get("/"));
        bearer
            .headers
            .push(("Authorization".to_string(), "Bearer sekret".to_string()));
        assert_eq!(handle(bearer, &cache, Some(&guard), 1_000).status, 200);
    }
}
