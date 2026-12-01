//! The detail screens (#302): `GET /artifacts` lists the artifacts in one
//! state or ecosystem, and `GET /artifact` shows one artifact's record and
//! its history in the `decisions` log. The dashboard's rows link here.
//!
//! Reads only, from the book and the log the dashboard already reads. Like
//! the served screen these show package names, so they are on only where
//! that screen is (`Sources::packages`).

use super::{escape, query::param};
use crate::book::Book;
use crate::http::response::Response;
use crate::http::server::text;
use crate::json::Value;
use crate::logs::Log;
use crate::record::Record;
use crate::registry::Registry;
use crate::time::format_rfc3339;
use std::sync::Arc;

/// The most rows a list shows.
pub const LIST_MAX: usize = 200;

/// How many of the newest `decisions` events an artifact page searches.
pub const HISTORY_EVENTS: usize = 1000;

/// What the detail screens read.
#[derive(Clone)]
pub struct Details {
    pub book: Arc<Book>,
    pub decisions: Arc<Log>,
}

/// `s` as a query-string value.
#[mvl::total]
pub fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The link to one artifact's page.
#[mvl::total]
pub fn artifact_link(r: &Record) -> String {
    format!(
        "/artifact?eco={}&amp;package={}&amp;version={}",
        enc(r.registry.name()),
        enc(&r.package),
        enc(&r.version)
    )
}

/// The records matching `state` and `eco` (an empty filter matches all),
/// newest state change first, at most [`LIST_MAX`].
#[mvl::total]
pub fn matching(mut records: Vec<Record>, state: &str, eco: &str) -> Vec<Record> {
    records.retain(|r| {
        (state.is_empty() || r.state.name() == state)
            && (eco.is_empty() || r.registry.name() == eco)
    });
    records.sort_by_key(|r| std::cmp::Reverse(r.state_at));
    records.truncate(LIST_MAX);
    records
}

/// The list screen's table.
#[mvl::total]
pub fn list_html(records: &[Record], state: &str, eco: &str) -> String {
    let what = match (state.is_empty(), eco.is_empty()) {
        (false, false) => format!("{state} · {eco}"),
        (false, true) => state.to_string(),
        (true, false) => eco.to_string(),
        (true, true) => "all".to_string(),
    };
    let rows: String = records
        .iter()
        .map(|r| {
            format!(
                "<tr><td class=\"q\"><a href=\"{}\">{}</a></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                artifact_link(r),
                escape(&r.package),
                escape(&r.version),
                escape(r.state.name()),
                format_rfc3339(r.state_at)
            )
        })
        .collect();
    format!(
        "<h1>artifacts</h1><p class=\"asof\">{}</p><h2>Newest {} changes first</h2><table>{rows}</table>",
        escape(&what),
        records.len()
    )
}

/// The history of `purl` in the decisions log, oldest first.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn history(log: &Log, purl: &str) -> Vec<Value> {
    log.recent(HISTORY_EVENTS)
        .unwrap_or_default()
        .into_iter()
        .rev()
        .filter(|v| v.get("purl").and_then(Value::as_str) == Some(purl))
        .collect()
}

/// One artifact's page: the record and its history.
#[mvl::total]
pub fn artifact_html(r: &Record, history: &[Value]) -> String {
    let row = |k: &str, v: String| format!("<tr><td>{k}</td><td>{}</td></tr>", escape(&v));
    let opt = |v: &Option<String>| v.clone().unwrap_or_else(|| "-".to_string());
    let mut facts = String::new();
    facts.push_str(&row("package", r.package.clone()));
    facts.push_str(&row("version", r.version.clone()));
    facts.push_str(&row("ecosystem", r.registry.name().to_string()));
    facts.push_str(&row("state", r.state.name().to_string()));
    facts.push_str(&row("reason", r.reason.clone()));
    facts.push_str(&row("state changed", format_rfc3339(r.state_at)));
    facts.push_str(&row("first seen", format_rfc3339(r.first_seen)));
    facts.push_str(&row(
        "published",
        r.published_at.map_or("-".to_string(), format_rfc3339),
    ));
    facts.push_str(&row("licence", opt(&r.licence)));
    facts.push_str(&row("yanked", opt(&r.yanked)));
    facts.push_str(&row("install code", opt(&r.install_code)));
    facts.push_str(&row(
        "advisories",
        if r.advisories.is_empty() {
            "-".to_string()
        } else {
            r.advisories.join(", ")
        },
    ));
    facts.push_str(&row("upstream", r.upstream_url.clone()));
    let events: String = history
        .iter()
        .map(|v| {
            let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("-").to_string();
            format!(
                "<tr><td>{}</td><td>{}</td><td class=\"q\">{}</td></tr>",
                escape(&s("ts")),
                escape(&s("to")),
                escape(&s("reason"))
            )
        })
        .collect();
    format!(
        "<h1>{}</h1><p class=\"asof\">{} {} · <a href=\"/artifacts?state={}\">more {}</a></p>\
<h2>Record</h2><table>{facts}</table><h2>History</h2><p class=\"note\">from the newest {HISTORY_EVENTS} logged events</p><table>{events}</table>",
        escape(&r.package),
        escape(r.registry.name()),
        escape(&r.version),
        enc(r.state.name()),
        escape(r.state.name())
    )
}

/// The detail screens' answer to `path`, or `None` for another path.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn answer(d: &Details, path: &str, query: &str) -> Option<Response> {
    let wrap = |body: String| {
        let mut r = text(200, "OK", &super::page("sluis: artifacts", &body));
        r.headers = vec![(
            "Content-Type".to_string(),
            "text/html; charset=utf-8".to_string(),
        )];
        r
    };
    let arg = |k: &str| param(query, k).unwrap_or_default();
    match path {
        "/artifacts" => {
            let (state, eco) = (arg("state"), arg("eco"));
            // "" is no filter; anything else must be a name we have.
            let states = ["", "quarantined", "released", "recalled", "blocked"];
            let known = |eco: &str| {
                Some(eco)
                    .filter(|e| !e.is_empty())
                    .is_none_or(|e| Registry::from_name(e).is_some())
            };
            match (states.contains(&state.as_str()), known(&eco)) {
                (true, true) => {}
                _ => {
                    return Some(text(
                        404,
                        "Not Found",
                        "sluis: unknown state or ecosystem\n",
                    ));
                }
            }
            let all = matching(d.book.records(), &state, &eco);
            Some(wrap(list_html(&all, &state, &eco)))
        }
        "/artifact" => {
            let (eco, package, version) = (arg("eco"), arg("package"), arg("version"));
            let found =
                d.book.records().into_iter().find(|r| {
                    r.registry.name() == eco && r.package == package && r.version == version
                });
            Some(match found {
                Some(r) => wrap(artifact_html(&r, &history(&d.decisions, &r.purl()))),
                None => text(404, "Not Found", "sluis: no such artifact\n"),
            })
        }
        _ => None,
    }
}
