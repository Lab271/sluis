//! The statistics page (#240): a read-only page of aggregate numbers, on its
//! own listener, in `sluis server` and `sluis dev`. `GET /` is HTML,
//! `GET /stats.json` the same numbers as JSON; nothing else, no cookies, no
//! state change. No package names, users or IPs.
//!
//! A figure a mode cannot know is `None` and left out of that mode's page,
//! never shown as zero. The 24 h counts are a query on the log tables
//! (ADR-0023): `decisions`, and `downloads` on the server or `served` in
//! `sluis dev`. The numbers are cached for [`CACHE_SECONDS`], so reading the
//! logs does not slow a large store.
//!
//! The page has no login: on the public server it sits behind a proxy and the
//! security group's IP restriction, and `sluis dev` listens on loopback on a
//! restrained developer machine (ADR-0022).

use crate::VERSION;
use crate::book::Book;
use crate::clock::now_unix;
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::http::server::text;
use crate::json::Value;
use crate::logs::Log;
use crate::osv::db::Advisories;
use crate::policy::CutOff;
use crate::policy::baseline;
use crate::policy::watch::Watched;
use crate::record::{BY_POLICY, Record, State};
use crate::registry::Registry;
use crate::snapshot::policy_digest;
use crate::time::format_rfc3339;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub mod admin;
mod admin_help;
mod admin_write;
pub mod detail;
mod enrolling;
mod help;
pub mod query;
pub mod registry_versions;
pub mod signin;
pub use admin::Admin;
pub use admin_write::{
    fetch_path as admin_fetch_path, file_hash as admin_file_hash, form_token as admin_form_token,
    write as admin_write,
};
pub use detail::Details;
pub use enrolling::{EnrollAdmin, default_control_url};
pub use query::Queries;

/// How long the numbers are kept before the logs are read again.
pub const CACHE_SECONDS: i64 = 30;

/// The window of the served and refused counts.
const WINDOW_SECONDS: i64 = 24 * 60 * 60;

/// One reading of the numbers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Stats {
    /// Unix seconds when this was read.
    pub taken: i64,
    /// Packages by their worst state name.
    pub by_state: BTreeMap<String, u64>,
    /// Packages by registry name.
    pub by_ecosystem: BTreeMap<String, u64>,
    /// Artifacts served in the last 24 h; `None` where no log says.
    pub served_24h: Option<u64>,
    /// Artifacts refused (blocked or recalled) in the last 24 h.
    pub refused_24h: Option<u64>,
    /// Artifacts the policy withholds now, by the rule that holds them
    /// ([`baseline::Held::rule`]); `other` for a policy hold that names no
    /// rule. Counted per artifact, where `by_state` counts per package.
    pub withheld_by_rule: BTreeMap<String, u64>,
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
    /// The page links to the served screen.
    pub packages: bool,
    /// What `/ready` judges (#358). The default is "not ready": a reading
    /// that wasn't taken fails closed.
    ///
    /// The oldest advisory data may be this many seconds old; `None` where
    /// the server doesn't refresh it, and then it isn't judged.
    pub advisories_max_age: Option<i64>,
    /// Unix seconds of the oldest advisory data over the registries; `None`
    /// when one of them has none.
    pub advisories_oldest: Option<i64>,
    /// The counter snapshots are numbered by reads, so one can be issued.
    pub snapshot_ok: bool,
    /// A file can be written to the store's directory and removed again.
    pub store_ok: bool,
    /// Seconds since the Go index was last current; `None` while Go is unused.
    pub go_lag: Option<i64>,
}

/// The gate, asked in process for one data-plane path as a package manager
/// would. The admin's fetch-and-vet action (#387) goes through it, so a fetch
/// takes the same verify, scan and record path as any other.
#[derive(Clone)]
pub struct Fetcher {
    gate: Arc<crate::gate::Gate>,
}

impl Fetcher {
    #[mvl::total]
    pub fn new(gate: Arc<crate::gate::Gate>) -> Fetcher {
        Fetcher { gate }
    }

    /// `GET path` as a layer speaking the gate's protocol; the status it
    /// answered.
    #[mvl::partial]
    pub fn get(&self, path: &str) -> u16 {
        let mut request = crate::http::request::RequestHead::get(path);
        request.headers.push((
            crate::protocol::PROTOCOL_HEADER.to_string(),
            crate::protocol::PROTOCOL_VERSION.to_string(),
        ));
        self.gate.handle(request).status
    }
}

/// Where the numbers come from.
#[derive(Clone)]
pub struct Sources {
    pub book: Arc<Book>,
    pub policy: Arc<Watched>,
    pub advisories: Arc<Advisories>,
    /// The `decisions` table: refusals.
    pub decisions: Arc<Log>,
    /// The table of artifacts handed out (the gate's `downloads`, or layer
    /// 3's `served`), if the mode has one.
    pub served: Option<Arc<Log>>,
    /// The `upstream` table: every fetch from a registry. Only the query
    /// screen reads it.
    pub upstream: Option<Arc<Log>>,
    /// Show package names on the served screen (`sluis dev`; the server
    /// waits for sign-in, ADR-0022).
    pub packages: bool,
    /// How old the advisory data may get before `/ready` says so: `None`
    /// where nothing refreshes it (`sluis dev`, or a refresh interval of 0).
    pub advisory_max_age: Option<i64>,
    /// How far behind the Go feed its index is, if this server follows it.
    pub go_follow: Option<Arc<crate::registry::go::index::Follow>>,
    /// The `clamd` address artifacts are scanned by, if any (#373); shown on
    /// the admin rules page.
    pub scanner: Option<String>,
    /// The gate, for the admin's fetch-and-vet action; `None` where there is
    /// no admin.
    pub fetcher: Option<Fetcher>,
    /// Layer 1, for the artifact page's registry version list (#422).
    pub lister: Option<registry_versions::Lister>,
}

/// How old the advisory data may get before `/ready` says so, given the
/// refresh interval: two intervals and an hour, so one failed refresh is no
/// alarm. `None` where nothing refreshes it (an interval of 0).
#[mvl::total]
pub fn advisory_max_age(refresh_secs: u64) -> Option<i64> {
    let max = refresh_secs.saturating_mul(2).saturating_add(3600);
    (refresh_secs > 0).then(|| i64::try_from(max).unwrap_or(i64::MAX))
}

/// How far behind the Go feed the index may be before `/ready` says so: the
/// follower reads it every 30 s, so this is a stalled thread or an
/// unreachable feed, not a slow page.
const GO_LAG_MAX_SECS: i64 = 15 * 60;

/// The checks that fail in `stats` as of `now`, by the coarse names `/ready`
/// gives out: the endpoint is public, so it says which check and nothing
/// of why (#358).
#[mvl::total]
pub fn failing(stats: &Stats, now: i64) -> Vec<&'static str> {
    let mut out = Vec::new();
    if let Some(max) = stats.advisories_max_age {
        let old = stats
            .advisories_oldest
            .is_none_or(|at| now.saturating_sub(at) > max);
        if old {
            out.push("advisories");
        }
    }
    if !stats.snapshot_ok {
        out.push("snapshot");
    }
    if !stats.store_ok {
        out.push("store");
    }
    if stats.go_lag.is_some_and(|lag| lag > GO_LAG_MAX_SECS) {
        out.push("go_index");
    }
    out
}

/// The first second of the window ending `now`.
#[mvl::total]
fn window_start(now: i64) -> i64 {
    now.saturating_sub(WINDOW_SECONDS).saturating_add(1)
}

/// Count artifacts handed out (`served` or `downloaded` events) and
/// refusals (a state change `to` blocked or recalled) in already-windowed
/// events.
#[mvl::total]
pub fn count_events(served: &[Value], decisions: &[Value]) -> (u64, u64) {
    let is = |v: &Value, key: &str, want: &[&str]| {
        v.get(key)
            .and_then(Value::as_str)
            .is_some_and(|s| want.contains(&s))
    };
    let served = served
        .iter()
        .filter(|v| is(v, "event", &["served", "downloaded"]))
        .count();
    let refused = decisions
        .iter()
        .filter(|v| is(v, "event", &["state"]) && is(v, "to", &["blocked", "recalled"]))
        .count();
    (served as u64, refused as u64)
}

/// Unix seconds of the oldest advisory data over the registries; `None` when
/// one of them has none.
#[mvl::partial]
fn oldest_advisories(advisories: &Advisories) -> Option<i64> {
    let at = |registry| {
        advisories
            .stamp(registry)
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|d| i64::try_from(d.as_secs()).ok())
    };
    let all: Option<Vec<i64>> = Registry::ALL.into_iter().map(at).collect();
    all.and_then(|v| v.into_iter().min())
}

/// Whether a file can be written beside the records and removed again: the
/// readiness check for the store (#358). The book reads only `*.cdx.json`
/// under `store/`, so the marker is never taken for a record.
#[mvl::partial]
#[mvl::effect(Fs)]
fn store_writable(root: &std::path::Path) -> bool {
    let marker = root.join(".ready-probe");
    crate::fsutil::write_atomic(&marker, b"ok\n")
        .and_then(|()| crate::fsutil::remove_if_present(&marker))
        .is_ok()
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
    // Counted per package, each under its worst state (#441).
    let records = sources.book.records();
    for row in detail::package_rows(&records) {
        let n = stats
            .by_state
            .entry(row.worst.name().to_string())
            .or_default();
        *n = n.saturating_add(1);
        let n = stats
            .by_ecosystem
            .entry(row.registry.to_string())
            .or_default();
        *n = n.saturating_add(1);
    }
    stats.withheld_by_rule = withheld_by_rule(&records);
    let from = window_start(now);
    let decisions = sources.decisions.lines(from).unwrap_or_default();
    let served = sources
        .served
        .as_ref()
        .map(|log| log.lines(from).unwrap_or_default());
    stats.packages = sources.packages && sources.served.is_some();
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
    stats.advisories_max_age = sources.advisory_max_age;
    stats.advisories_oldest = oldest_advisories(&sources.advisories);
    stats.snapshot_ok = crate::snapshot::issuable(&sources.book.root().join("snapshots"));
    stats.store_ok = store_writable(sources.book.root());
    stats.go_lag = sources.go_follow.as_ref().and_then(|f| f.lag(now));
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

/// The artifacts the policy withholds, by the rule that holds them: each
/// record the baseline kept from release, with its rule read back off its
/// reason; `other` where the reason names no rule. Takes the records as
/// [`detail::package_rows`] does.
#[mvl::total]
pub fn withheld_by_rule(records: &[Record]) -> BTreeMap<String, u64> {
    let mut out: BTreeMap<String, u64> = BTreeMap::new();
    for record in records {
        if !record.by_policy() {
            continue;
        }
        if record.state == State::Released {
            continue;
        }
        let why = record.reason.trim_start_matches(BY_POLICY);
        let rule = baseline::rule_of_reason(why).unwrap_or("other");
        let n = out.entry(rule.to_string()).or_default();
        *n = n.saturating_add(1);
    }
    out
}

#[mvl::total]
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
        ("version".to_string(), Value::String(VERSION.to_string())),
        (
            "taken".to_string(),
            Value::String(format_rfc3339(stats.taken)),
        ),
        ("packages_by_state".to_string(), map_json(&stats.by_state)),
        (
            "packages_by_ecosystem".to_string(),
            map_json(&stats.by_ecosystem),
        ),
        // The old names, kept for one release (#467).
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
    fields.push((
        "withheld_by_rule".to_string(),
        map_json(&stats.withheld_by_rule),
    ));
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

#[mvl::total]
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[mvl::total]
fn rows(map: &BTreeMap<String, u64>) -> String {
    linked_rows(map, None)
}

/// [`rows`], each name a link to the artifacts list filtered by `filter`
/// (`state` or `eco`) when there is one.
#[mvl::total]
fn linked_rows(map: &BTreeMap<String, u64>, filter: Option<&str>) -> String {
    map.iter()
        .map(|(k, v)| match filter {
            // An ecosystem count covers every state, so its link asks for all.
            Some(f) => {
                let all_states = if f == "eco" { "&amp;state=" } else { "" };
                format!(
                    "<tr><td><a href=\"/artifacts?{f}={}{all_states}\">{}</a></td><td>{v}</td></tr>",
                    detail::enc(k),
                    escape(k)
                )
            }
            None => format!("<tr><td>{}</td><td>{v}</td></tr>", escape(k)),
        })
        .collect()
}

/// The page's one stylesheet, in the Lab271 look: a refracted slash pair as the
/// single brand device, mono for small type, system fonts (TT Interphases is
/// licensed and not served). The CSP allows exactly this text by hash.
const STYLE: &str = "\
:root{--bg:#FAF9F5;--panel:#F7F5EF;--line:#ECE9DF;--text:#020C17;--muted:#6B7280;--tq:#128B8E;--link:#0B6E71;--slash-tq:#1EE8ED;--slash-or:#FF7000}\
@media (prefers-color-scheme:dark){:root{--bg:#020C17;--panel:#082646;--line:#12263F;--text:#FFFFFF;--muted:#8AA0B8;--tq:#1EE8ED;--link:#7FF3F6;--slash-or:#FF8D33}}\
*{box-sizing:border-box}\
body{margin:0;padding:48px 24px 64px;background:var(--bg);color:var(--text);font:16px/1.5 'Avenir Next','Poppins','Inter',system-ui,sans-serif;overflow-x:hidden}\
main{position:relative;max-width:1024px;margin:0 auto}\
.slash{position:fixed;top:-40px;right:48px;display:flex;gap:28px;pointer-events:none}\
.slash i{display:block;height:260px;transform:skewX(14deg)}\
.slash i:first-child{width:40px;border-radius:7px;background:var(--slash-tq)}\
.slash i:last-child{width:17px;border-radius:6px;background:var(--slash-or)}\
h1{margin:0 0 4px;font-size:clamp(40px,5vw,68px);line-height:1.09;font-weight:900;letter-spacing:-.04em}\
h2{margin:40px 0 8px;font:12px/1.4 'Courier New',ui-monospace,monospace;letter-spacing:.04em;text-transform:lowercase;color:var(--tq)}\
h2:before{content:'\\\\ '}\
p{margin:8px 0}\
p.note,p.asof{font:12px/1.4 'Courier New',ui-monospace,monospace;color:var(--muted)}\
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:12px 12px 12px 0}\
td{padding:8px 14px;border-top:1px solid var(--line);font:13px/1.4 'Courier New',ui-monospace,monospace;word-break:break-word}\
tr:first-child td{border-top:0}\
td:last-child{text-align:right}\
textarea,select,button,input{font:13px/1.4 'Courier New',ui-monospace,monospace;color:var(--text);background:var(--panel);border:1px solid var(--line);padding:8px 14px}\
input[type=checkbox]{width:auto;padding:0;margin-right:6px}\
.mint{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px 12px;align-items:end;margin:8px 0}\
.mint label{display:flex;flex-direction:column;gap:4px;font:12px/1.4 'Courier New',ui-monospace,monospace;color:var(--muted)}\
.mint label.wide{grid-column:1/-1}\
td.nw{white-space:nowrap;word-break:normal}\
td.act form{display:flex;gap:6px;justify-content:flex-end}\
td.act input{width:11em}\
tr.head td{color:var(--muted);font-size:12px}\
textarea{width:100%;min-height:96px}\
td.q{text-align:left}\
details.help{margin:4px 0 8px}\
details.help summary{cursor:pointer;width:max-content;font:12px/1.4 'Courier New',ui-monospace,monospace;color:var(--link)}\
details.help div{margin:6px 0;padding:8px 14px;background:var(--panel);border:1px solid var(--line);border-radius:12px 12px 12px 0;font-size:14px}\
a{color:var(--link);text-underline-offset:3px}\
a:visited{color:var(--link)}\
a:hover{color:var(--text)}\
.open{margin:0 0 24px;padding:10px 14px;border:1px solid var(--slash-or);border-left-width:6px;background:var(--panel);font:13px/1.4 'Courier New',ui-monospace,monospace}\
nav{display:flex;flex-wrap:wrap;gap:4px 20px;margin:0 0 32px;font:13px/1.4 'Courier New',ui-monospace,monospace}\
nav a,nav button{color:var(--tq);text-decoration:none;background:none;border:0;padding:0;font:inherit;cursor:pointer}\
nav a.here{color:var(--text);font-weight:700}\
nav form{margin:0 0 0 auto}\
";

/// What the strip says on a screen served with no sign-in.
const OPEN_NOTICE: &str = "<p class=\"open\" role=\"alert\"><strong>Sign-in is off.</strong> \
Anyone who can reach this port sees these screens, including the query screen.</p>";

/// `response` with the sign-in-is-off strip first in an HTML page's `<main>`;
/// anything else (JSON, errors) is returned as it came.
#[mvl::total]
pub fn with_open_notice(mut response: Response) -> Response {
    let html = response
        .header("Content-Type")
        .is_some_and(|t| t.starts_with("text/html"));
    if !html {
        return response;
    }
    let page = String::from_utf8_lossy(&response.body).replacen(
        "<main>",
        &format!("<main>{OPEN_NOTICE}"),
        1,
    );
    response.body = page.into_bytes();
    response
}

/// The numbers as an HTML page.
#[mvl::total]
pub fn to_html(stats: &Stats) -> String {
    let mut body = String::new();
    body.push_str("<h2>Packages by state</h2><table>");
    body.push_str(&linked_rows(
        &stats.by_state,
        stats.packages.then_some("state"),
    ));
    body.push_str("</table><p class=\"note\">A package with versions in several states counts once, under its worst state: blocked, then recalled, then quarantined, then released.</p><h2>Packages by ecosystem</h2><table>");
    body.push_str(&linked_rows(
        &stats.by_ecosystem,
        stats.packages.then_some("eco"),
    ));
    body.push_str("</table><h2>Last 24 hours</h2><table>");
    if let Some(n) = stats.served_24h {
        let label = if stats.packages {
            "<a href=\"/served\">served</a>"
        } else {
            "served"
        };
        body.push_str(&format!("<tr><td>{label}</td><td>{n}</td></tr>"));
    }
    if let Some(n) = stats.refused_24h {
        let label = if stats.packages {
            format!(
                "<a href=\"{}\">refused</a>",
                query::example_link(query::REFUSALS)
            )
        } else {
            "refused".to_string()
        };
        body.push_str(&format!("<tr><td>{label}</td><td>{n}</td></tr>"));
    }
    body.push_str("</table><h2>Withheld by rule</h2><table>");
    body.push_str(&rows(&stats.withheld_by_rule));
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
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>sluis</title><style>{STYLE}</style></head><body>\
<div class=\"slash\" aria-hidden=\"true\"><i></i><i></i></div><main>\
<h1>sluis</h1><p class=\"asof\">version {VERSION} · as of {}</p>{body}\
<p class=\"note\"><strong>Placeholder:</strong> a read-only statistics page until Okta sign-in (E9) exists.</p>\
</main></body></html>",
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

/// Rows on the served screen when `?limit=` says nothing, and at most.
const SERVED_DEFAULT: usize = 50;
const SERVED_MAX: usize = 200;

/// One artifact handed out, as the served screen shows it, with who asked:
/// the screen sits behind sign-in like the query screen, which shows the
/// same (ADR-0025). Never an address, not even from a row written before
/// #472 that still holds one (ADR-0036).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedRow {
    pub at: String,
    pub ecosystem: String,
    pub package: String,
    pub version: String,
    /// `hit`, `miss` or `offline`; the gate's `downloads` does not say.
    pub cache: Option<String>,
    pub state: Option<String>,
    /// The client certificate name, the Okta `sub` or the local user: for
    /// reading only.
    pub name: Option<String>,
    /// `machine`, `human`, `local` or `anonymous`; `None` for a row written
    /// before rows carried an identity (#472).
    pub identity_kind: Option<String>,
    /// The client certificate's fingerprint (a machine).
    pub fingerprint: Option<String>,
    /// The enrolment it was issued under (a machine).
    pub enrolment_id: Option<String>,
}

impl ServedRow {
    /// Whether the row predates identities: it names its caller only by
    /// the old `who`, which is not unique over time.
    #[mvl::total]
    pub fn legacy(&self) -> bool {
        self.identity_kind.is_none() && self.name.is_some()
    }

    /// The identity as the screen shows it: the kind, and for a machine the
    /// start of its fingerprint and enrolment.
    #[mvl::total]
    pub fn identity_label(&self) -> Option<String> {
        let short = |s: &Option<String>, n: usize| {
            s.as_deref()
                .map_or("-".to_string(), |s| s.chars().take(n).collect())
        };
        match self.identity_kind.as_deref() {
            Some("machine") => Some(format!(
                "machine {} (enrolment {})",
                short(&self.fingerprint, 16),
                short(&self.enrolment_id, 8)
            )),
            Some(kind) => Some(kind.to_string()),
            None if self.legacy() => Some("before #472: name only".to_string()),
            None => None,
        }
    }
}

/// The `limit` of a query string: [`SERVED_DEFAULT`], at most [`SERVED_MAX`].
#[mvl::total]
pub fn limit_of(query: &str) -> usize {
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix("limit="))
        .and_then(|n| n.parse::<usize>().ok())
        .map_or(SERVED_DEFAULT, |n| n.clamp(1, SERVED_MAX))
}

/// The row for one logged event: its time, its package URL taken apart, and
/// where the bytes came from. Nothing else of the event is read.
#[mvl::total]
pub fn served_row(event: &Value) -> Option<ServedRow> {
    let text = |key: &str| event.get(key).and_then(Value::as_str).map(str::to_string);
    let purl = text("purl")?;
    let (ecosystem, rest) = purl.strip_prefix("pkg:")?.split_once('/')?;
    let (package, version) = rest.split('?').next()?.rsplit_once('@')?;
    Some(ServedRow {
        at: text("ts").unwrap_or_default(),
        ecosystem: ecosystem.to_string(),
        package: package.to_string(),
        version: version.to_string(),
        cache: text("cache"),
        state: text("state"),
        name: text("name").or_else(|| text("who")),
        identity_kind: text("identity-kind"),
        fingerprint: text("cert-fingerprint"),
        enrolment_id: text("enrolment-id"),
    })
}

/// The newest `limit` artifacts handed out, newest first.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn served_rows(log: &Log, limit: usize) -> Vec<ServedRow> {
    log.recent(limit)
        .unwrap_or_default()
        .iter()
        .filter_map(served_row)
        .collect()
}

/// The served screen as JSON.
#[mvl::total]
pub fn served_json(rows: &[ServedRow]) -> String {
    let text = |s: &str| Value::String(s.to_string());
    let opt = |s: &Option<String>| s.as_deref().map_or(Value::Null, text);
    Value::Object(vec![(
        "served".to_string(),
        Value::Array(
            rows.iter()
                .map(|r| {
                    Value::Object(vec![
                        ("at".to_string(), text(&r.at)),
                        ("ecosystem".to_string(), text(&r.ecosystem)),
                        ("package".to_string(), text(&r.package)),
                        ("version".to_string(), text(&r.version)),
                        ("cache".to_string(), opt(&r.cache)),
                        ("state".to_string(), opt(&r.state)),
                        ("name".to_string(), opt(&r.name)),
                        ("identity-kind".to_string(), opt(&r.identity_kind)),
                        ("cert-fingerprint".to_string(), opt(&r.fingerprint)),
                        ("enrolment-id".to_string(), opt(&r.enrolment_id)),
                        ("legacy".to_string(), Value::Bool(r.legacy())),
                    ])
                })
                .collect(),
        ),
    )])
    .to_json()
}

/// The served screen as an HTML page.
#[mvl::total]
pub fn served_html(rows: &[ServedRow]) -> String {
    let cell = |s: &str| format!("<td>{}</td>", escape(s));
    // A column nobody filled (the gate knows no `cache` or `state`) is left out.
    const NAMES: [&str; 4] = ["cache", "state", "name", "identity"];
    #[mvl::total]
    fn field(r: &ServedRow, i: usize) -> Option<String> {
        match i {
            0 => r.cache.clone(),
            1 => r.state.clone(),
            2 => r.name.clone(),
            _ => r.identity_label(),
        }
    }
    let shown: Vec<usize> = (0..NAMES.len())
        .filter(|i| rows.iter().any(|r| field(r, *i).is_some()))
        .collect();
    let head: String = ["time", "ecosystem", "package", "version"]
        .into_iter()
        .chain(shown.iter().filter_map(|i| NAMES.get(*i).copied()))
        .map(|name| format!("<th>{name}</th>"))
        .collect();
    let legacy = if rows.iter().any(ServedRow::legacy) {
        LEGACY_NOTE
    } else {
        ""
    };
    let body: String = rows
        .iter()
        .map(|r| {
            let extra: String = shown
                .iter()
                .map(|i| cell(field(r, *i).as_deref().unwrap_or("-")))
                .collect();
            format!(
                "<tr>{}{}{}{}{extra}</tr>",
                cell(&r.at),
                cell(&r.ecosystem),
                cell(&r.package),
                cell(&r.version),
            )
        })
        .collect();
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>sluis: served</title><style>{STYLE}</style></head><body>\
<div class=\"slash\" aria-hidden=\"true\"><i></i><i></i></div><main>\
<h1>served</h1><p class=\"asof\"><a href=\"/\">statistics</a></p>\
<h2>Last {} artifacts handed out</h2><table><tr>{head}</tr>{body}</table>{legacy}\
</main></body></html>",
        rows.len()
    )
}

/// The served screen's note on rows written before #472, when it shows any:
/// they are left as they were, so they name their caller by name only.
const LEGACY_NOTE: &str = "<p class=\"asof\">Rows marked <em>before #472</em> were \
written before requests were identified by certificate fingerprint and \
enrolment (ADR-0036). They are left as they were: they name the caller only \
by its certificate name, which can be reused, and their client address is \
not shown.</p>";

/// A whole page around `body`.
#[mvl::total]
pub(crate) fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>{}</title><style>{STYLE}</style></head><body>\
<div class=\"slash\" aria-hidden=\"true\"><i></i><i></i></div><main>{body}</main></body></html>",
        escape(title)
    )
}

/// The page shown after signing out; the one page that needs no session.
#[mvl::total]
pub fn signed_out_html() -> String {
    page(
        "sluis: signed out",
        "<h1>signed out</h1><p><a href=\"/sso/login\">Sign in again</a></p>",
    )
}

/// The menu on top of every page. `path` marks the current page; Sign out is
/// shown only to a browser holding a session cookie, so `sluis dev` (no
/// sign-in) has none. It is a POST form: the logout route checks the Origin.
#[mvl::total]
fn nav(path: &str, served: bool, queries: bool, admin: bool, signed_in: bool) -> String {
    let item = |href: &str, label: &str, on: bool| {
        let here = if on { " class=\"here\"" } else { "" };
        format!("<a href=\"{href}\"{here}>{label}</a>")
    };
    let mut out = String::from("<nav>");
    out.push_str(&item("/", "Overview", path == "/"));
    if served {
        out.push_str(&item("/served", "Served", path == "/served"));
    }
    // Clients sits by Served: what was served, and to whom. Invitations are
    // part of it (the mint form and the open tokens), not a menu item.
    if admin {
        let on = matches!(path, "/admin/clients" | "/admin/invitations");
        out.push_str(&item("/admin/clients", "Clients", on));
    }
    if queries {
        out.push_str(&item("/query", "Query", path == "/query"));
    }
    if admin {
        out.push_str(&item("/admin", "Admin", path == "/admin"));
    }
    out.push_str(&item("/help", "Help", path == "/help"));
    if signed_in {
        out.push_str(
            "<form method=\"post\" action=\"/sso/logout\"><button>Sign out</button></form>",
        );
    }
    out.push_str("</nav>");
    out
}

/// Put the menu at the top of an HTML response's `<main>`.
#[mvl::total]
fn with_nav(mut response: Response, menu: &str) -> Response {
    let html = response
        .headers
        .iter()
        .any(|(k, v)| k == "Content-Type" && v.starts_with("text/html"));
    if html {
        let body =
            String::from_utf8_lossy(&response.body).replacen("<main>", &format!("<main>{menu}"), 1);
        response.body = body.into_bytes();
    }
    response
}

/// The CSP: nothing is allowed except the page's own stylesheet, by hash.
#[mvl::total]
fn content_security_policy() -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, STYLE.as_bytes());
    format!(
        "default-src 'none'; style-src 'sha256-{}'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        crate::hash::base64_standard(digest.as_ref())
    )
}

/// Security headers on every response.
#[mvl::total]
pub(crate) fn with_headers(mut response: Response) -> Response {
    let policy = content_security_policy();
    for (k, v) in [
        ("Content-Security-Policy", policy.as_str()),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Cache-Control", "no-store"),
    ] {
        response.headers.push((k.to_string(), v.to_string()));
    }
    response
}

/// The liveness answer for an external monitor (#315): `GET /health`, a
/// constant body, no DB or cache work, no version (the endpoint is public) and
/// no session (`signin::guard` lets it through, so a probe is never sent to
/// Okta and handed a login page with a 200). Other methods are refused.
#[mvl::total]
pub(crate) fn health(method: &str) -> Response {
    probe(method, 200, "OK", "{\"status\":\"ok\"}")
}

/// The readiness answer for an external monitor (#358): `GET /ready`, 200
/// when nothing in [`failing`] fails, else 503 naming what does. Public like
/// `/health`, so the names are coarse, and there is no version and no cookie.
/// Built from the cached reading, so a flood of probes costs one read per
/// [`CACHE_SECONDS`].
#[mvl::total]
pub(crate) fn ready(method: &str, stats: &Stats, now: i64) -> Response {
    let failed = failing(stats, now);
    if failed.is_empty() {
        return probe(method, 200, "OK", "{\"status\":\"ready\"}");
    }
    // The names are fixed ASCII words: nothing to escape.
    let names = failed
        .iter()
        .map(|n| format!("\"{n}\""))
        .collect::<Vec<_>>()
        .join(",");
    let body = format!("{{\"status\":\"not_ready\",\"failing\":[{names}]}}");
    probe(method, 503, "Service Unavailable", &body)
}

/// Whether `target` (a path, with its query if any) is `/ready`: the one
/// answer, besides `/health`, that needs no session.
#[mvl::total]
pub fn is_ready_path(target: &str) -> bool {
    target.split_once('?').map_or(target, |(path, _)| path) == "/ready"
}

/// A probe's JSON answer with `status`: GET and HEAD only, HEAD without the
/// body, the security headers, nothing else.
#[mvl::total]
fn probe(method: &str, status: u16, reason: &str, body: &str) -> Response {
    let mut r = match method {
        "GET" | "HEAD" => text(status, reason, body),
        _ => {
            let mut r = text(405, "Method Not Allowed", "sluis: this page is read-only\n");
            r.headers
                .push(("Allow".to_string(), "GET, HEAD".to_string()));
            return with_headers(r);
        }
    };
    r.headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    if method == "HEAD" {
        r.body.clear();
    }
    with_headers(r)
}

/// Answer one request: GET and HEAD only, for `/` and `/stats.json`.
#[mvl::partial]
#[mvl::effect(Fs, Net, Clock)]
pub fn handle(request: RequestHead, cache: &Cache<impl Fn(i64) -> Stats>, now: i64) -> Response {
    handle_with(request, cache, now, None, None)
}

/// [`handle`], and with a `served` table, the served screen: `/served` and
/// `/served.json`, the newest artifacts handed out; and with `queries`, the
/// query screen: `/query` and `/query.json`.
#[mvl::partial]
#[mvl::effect(Fs, Net, Clock)]
pub fn handle_with(
    request: RequestHead,
    cache: &Cache<impl Fn(i64) -> Stats>,
    now: i64,
    served: Option<&Log>,
    queries: Option<&Queries>,
) -> Response {
    handle_full(request, cache, now, served, queries, None, None)
}

/// [`handle_with`], and with `details`, the artifact list and detail screens
/// (`/artifacts`, `/artifact`); with `admin`, the admin screens (`/admin`,
/// `/admin/explain`). Every HTML page gets the menu.
#[mvl::partial]
#[mvl::effect(Fs, Net, Clock)]
pub fn handle_full(
    request: RequestHead,
    cache: &Cache<impl Fn(i64) -> Stats>,
    now: i64,
    served: Option<&Log>,
    queries: Option<&Queries>,
    details: Option<&Details>,
    admin: Option<&Admin>,
) -> Response {
    if !["GET", "HEAD"].contains(&request.method.as_str()) {
        let mut response = text(405, "Method Not Allowed", "sluis: this page is read-only\n");
        response
            .headers
            .push(("Allow".to_string(), "GET, HEAD".to_string()));
        return with_headers(response);
    }
    let (path, query) = request.path.split_once('?').unwrap_or((&request.path, ""));
    let mut response = match path {
        "/" => {
            let mut r = text(200, "OK", &to_html(&cache.get(now)));
            r.headers = vec![(
                "Content-Type".to_string(),
                "text/html; charset=utf-8".to_string(),
            )];
            r
        }
        "/health" => return health(&request.method),
        "/ready" => return ready(&request.method, &cache.get(now), now),
        "/help" => help::response(admin.map(|a| a.enrollment.is_some())),
        "/stats.json" => {
            let mut r = text(200, "OK", &to_json(&cache.get(now)));
            r.headers = vec![("Content-Type".to_string(), "application/json".to_string())];
            r
        }
        "/served" | "/served.json" if served.is_some() => {
            let rows = served.map_or_else(Vec::new, |log| served_rows(log, limit_of(query)));
            let (body, kind) = if path == "/served" {
                (served_html(&rows), "text/html; charset=utf-8")
            } else {
                (served_json(&rows), "application/json")
            };
            let mut r = text(200, "OK", &body);
            r.headers = vec![("Content-Type".to_string(), kind.to_string())];
            r
        }
        "/query" | "/query.json" if queries.is_some() => {
            let Some(queries) = queries else {
                return with_headers(text(404, "Not Found", "sluis: not found\n"));
            };
            query_response(queries, path == "/query", query)
        }
        _ => details
            .and_then(|d| {
                let session =
                    admin.and_then(|a| signin::cookie(&request, signin::session_name(a.secure)));
                detail::answer(d, path, query, session.as_deref())
            })
            .or_else(|| {
                admin.and_then(|a| {
                    admin::answer(
                        a,
                        path,
                        query,
                        now,
                        signin::cookie(&request, signin::session_name(a.secure)).as_deref(),
                    )
                })
            })
            .unwrap_or_else(|| text(404, "Not Found", "sluis: not found\n")),
    };
    let signed_in = signin::has_session(&request);
    response = with_nav(
        response,
        &nav(
            path,
            served.is_some(),
            queries.is_some(),
            admin.is_some(),
            signed_in,
        ),
    );
    if request.method == "HEAD" {
        response.body.clear();
    }
    with_headers(response)
}

/// The query screen's answer to `query`, the request's query string. With no
/// `sql` the form alone is shown.
#[mvl::partial]
#[mvl::effect(Fs)]
fn query_response(queries: &Queries, html: bool, query: &str) -> Response {
    let table = query::param(query, "table").unwrap_or_default();
    let sql = query::param(query, "sql").unwrap_or_default();
    let outcome = (!sql.trim().is_empty()).then(|| query::run(queries, &table, &sql));
    let (code, reason) = outcome.as_ref().map_or((200, "OK"), query::status);
    let (body, kind) = if html {
        (
            query_html(&queries.names(), &sql, outcome.as_ref()),
            "text/html; charset=utf-8",
        )
    } else {
        let json = outcome
            .as_ref()
            .map_or_else(|| "{\"error\":\"no sql\"}".to_string(), query::to_json);
        (json, "application/json")
    };
    let mut r = text(code, reason, &body);
    r.headers = vec![("Content-Type".to_string(), kind.to_string())];
    r
}

/// The tables section of the query screen: the columns every table has,
/// and for each table the members of its `fields` and a link to its newest
/// rows. Open when nothing was asked, so the first thing seen is what can be
/// queried.
#[mvl::total]
fn tables_html(names: &[&str], open: bool) -> String {
    let mut out = format!(
        "<details{}><summary>Tables</summary><p>Every table has the columns:</p><table>\
<tr><td>column</td><td>type</td><td>null</td></tr>",
        if open { " open" } else { "" }
    );
    for (name, kind, nullable) in crate::logs::columns() {
        out.push_str(&format!(
            "<tr><td class=\"q\">{}</td><td class=\"q\">{kind}</td><td class=\"q\">{}</td></tr>",
            escape(&name),
            if nullable { "yes" } else { "no" }
        ));
    }
    out.push_str(
        "</table><p>and in <code>fields</code>, as JSON, usually:</p><table>\
<tr><td>table</td><td>members of fields</td></tr>",
    );
    for t in names {
        out.push_str(&format!(
            "<tr><td class=\"q\"><a href=\"{}\">{}</a></td><td class=\"q\">{}</td></tr>",
            query::example_link(&query::latest(t)),
            escape(t),
            escape(&query::fields_of(t).join(", "))
        ));
    }
    out.push_str("</table></details>");
    out
}

/// The query screen as an HTML page: the form, the tables, the examples when
/// nothing was asked, and the outcome. `names` are the tables it can query.
#[mvl::total]
pub fn query_html(names: &[&str], sql: &str, outcome: Option<&query::Outcome>) -> String {
    let mut body = format!(
        "<form method=\"get\" action=\"/query\">\
<p><textarea name=\"sql\" maxlength=\"{}\">{}</textarea></p><p><button>run</button></p></form>{}",
        query::SQL_MAX,
        escape(sql),
        tables_html(names, outcome.is_none())
    );
    match outcome {
        None => {
            body.push_str("<h2>Examples</h2><table>");
            for (label, example) in query::examples(names) {
                body.push_str(&format!(
                    "<tr><td class=\"q\"><a href=\"{}\">{}</a></td><td class=\"q\">{}</td></tr>",
                    query::example_link(&example),
                    escape(&label),
                    escape(&example)
                ));
            }
            body.push_str("</table>");
        }
        Some(query::Outcome::Rows {
            columns,
            rows,
            truncated,
        }) => {
            body.push_str("<h2>Result</h2><table><tr>");
            for c in columns {
                body.push_str(&format!("<td>{}</td>", escape(c)));
            }
            body.push_str("</tr>");
            for row in rows {
                body.push_str("<tr>");
                for c in row {
                    body.push_str(&format!("<td class=\"q\">{}</td>", escape(c)));
                }
                body.push_str("</tr>");
            }
            body.push_str("</table>");
            if *truncated {
                body.push_str(&format!(
                    "<p class=\"note\">truncated: the first {} rows</p>",
                    query::ROWS_MAX
                ));
            }
        }
        Some(other) => {
            let why = match other {
                query::Outcome::Refused(why) => why.as_str(),
                query::Outcome::Busy => "another query is running",
                _ => "the query took too long",
            };
            body.push_str(&format!("<h2>Not run</h2><p>{}</p>", escape(why)));
        }
    }
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>sluis: query</title><style>{STYLE}</style></head><body>\
<div class=\"slash\" aria-hidden=\"true\"><i></i><i></i></div><main>\
<h1>query</h1><p class=\"asof\"><a href=\"/\">statistics</a></p>{body}\
</main></body></html>"
    )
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

    #[mvl::partial]
    fn line(json: &str) -> Value {
        crate::json::parse(json.as_bytes()).expect("json")
    }

    #[mvl::partial]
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

    #[mvl::partial]
    fn cache_of(s: Stats) -> Cache<impl Fn(i64) -> Stats> {
        Cache::over(move |now| Stats {
            taken: now,
            ..s.clone()
        })
    }

    #[test]
    #[mvl::partial]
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
    #[mvl::partial]
    fn window_keeps_only_the_last_day() {
        use crate::logs::{Log, SyncPolicy};
        let dir = std::env::temp_dir().join(format!("sluis-web-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let log = Log::open(&dir, "served", SyncPolicy::Every).expect("log");
        let now = 2_000_000_000;
        for t in [now - WINDOW_SECONDS, now - WINDOW_SECONDS + 1, now - 100] {
            let event = ("event".to_string(), Value::String("served".to_string()));
            log.append_at(t, vec![event]).expect("append");
        }
        let lines = log.lines(window_start(now)).expect("lines");
        assert_eq!(lines.len(), 2);
        log.close().expect("close");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    #[mvl::partial]
    fn serves_html_and_json_with_headers() {
        let cache = cache_of(stats());
        let html = handle(RequestHead::get("/"), &cache, 1_000);
        assert_eq!(html.status, 200);
        assert!(String::from_utf8_lossy(&html.body).contains("Placeholder"));
        assert!(String::from_utf8_lossy(&html.body).contains(&format!("version {VERSION}")));
        assert!(html.header("content-security-policy").is_some());
        assert_eq!(html.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(html.header("referrer-policy"), Some("no-referrer"));
        let json = handle(RequestHead::get("/stats.json"), &cache, 1_000);
        let value = crate::json::parse(&json.body).expect("json");
        assert_eq!(
            value.get("version").map(Value::to_json),
            Some(format!("\"{VERSION}\""))
        );
        assert_eq!(
            value.get("served_24h").map(Value::to_json),
            Some("7".to_string())
        );
        for key in ["packages_by_state", "packages_by_ecosystem"] {
            assert!(value.get(key).is_some(), "{key}");
        }
        let html = String::from_utf8_lossy(&html.body).into_owned();
        assert!(html.contains("<h2>Packages by state</h2>"));
        assert!(html.contains("<h2>Packages by ecosystem</h2>"));
        assert!(!html.contains("Artifacts by"));
    }

    #[test]
    #[mvl::partial]
    fn the_csp_allows_only_the_pages_own_stylesheet() {
        let html = handle(RequestHead::get("/"), &cache_of(stats()), 1_000);
        let policy = html.header("content-security-policy").expect("csp");
        let digest = ring::digest::digest(&ring::digest::SHA256, STYLE.as_bytes());
        let hash = crate::hash::base64_standard(digest.as_ref());
        assert!(policy.contains(&format!("style-src 'sha256-{hash}'")));
        assert!(policy.contains("default-src 'none'"));
        assert!(!policy.contains("unsafe-inline"));
        let page = String::from_utf8_lossy(&html.body).into_owned();
        assert!(page.contains(&format!("<style>{STYLE}</style>")));
        assert_eq!(page.matches("<style").count(), 1);
    }

    #[test]
    #[mvl::partial]
    fn a_figure_the_mode_lacks_is_left_out() {
        let mut s = stats();
        s.served_24h = None;
        let json = to_json(&s);
        assert!(!json.contains("served_24h"));
        assert!(!to_html(&s).contains("<td>served</td>"));
    }

    #[test]
    #[mvl::partial]
    fn only_get_and_head_and_head_has_no_body() {
        let cache = cache_of(stats());
        let mut post = RequestHead::get("/");
        post.method = "POST".to_string();
        let refused = handle(post, &cache, 1_000);
        assert_eq!(refused.status, 405);
        assert!(refused.header("x-content-type-options").is_some());
        let mut head = RequestHead::get("/");
        head.method = "HEAD".to_string();
        let answered = handle(head, &cache, 1_000);
        assert_eq!(answered.status, 200);
        assert!(answered.body.is_empty());
        assert_eq!(handle(RequestHead::get("/x"), &cache, 1_000).status, 404);
        // #451: the scraper's numbers live on the metrics listener only, never
        // behind the dashboard's address (the balancer reaches this one).
        assert_eq!(
            handle(RequestHead::get("/metrics"), &cache, 1_000).status,
            404
        );
    }

    #[test]
    #[mvl::partial]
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
}
