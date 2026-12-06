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

/// `s` as a URL path segment run, keeping `/` and `@` (npm scopes, Go
/// module paths).
#[mvl::total]
fn path_enc(s: &str) -> String {
    s.split('/')
        .map(enc)
        .collect::<Vec<_>>()
        .join("/")
        .replace("%40", "@")
}

/// The package's own page on its registry, for the artifact's version.
#[mvl::total]
pub fn registry_url(r: &Record) -> String {
    let (name, version) = (path_enc(&r.package), enc(&r.version));
    match r.registry {
        Registry::Cargo => format!("https://crates.io/crates/{name}/{version}"),
        Registry::Npm => format!("https://www.npmjs.com/package/{name}/v/{version}"),
        Registry::Pypi => format!("https://pypi.org/project/{name}/{version}/"),
        Registry::Go => format!("https://pkg.go.dev/{name}@{version}"),
    }
}

/// The package's page listing all its versions on its registry.
#[mvl::total]
pub fn versions_url(r: &Record) -> String {
    let name = path_enc(&r.package);
    match r.registry {
        Registry::Cargo => format!("https://crates.io/crates/{name}/versions"),
        Registry::Npm => format!("https://www.npmjs.com/package/{name}?activeTab=versions"),
        Registry::Pypi => format!("https://pypi.org/project/{name}/#history"),
        Registry::Go => format!("https://pkg.go.dev/{name}?tab=versions"),
    }
}

/// OSV's list of the advisories that name this package.
#[mvl::total]
pub fn osv_list_url(r: &Record) -> String {
    let eco = match r.registry {
        Registry::Cargo => "crates.io",
        Registry::Npm => "npm",
        Registry::Pypi => "PyPI",
        Registry::Go => "Go",
    };
    format!("https://osv.dev/list?ecosystem={eco}&q={}", enc(&r.package))
}

/// deps.dev's page for this version: dependencies, dependents, advisories.
#[mvl::total]
pub fn deps_dev_url(r: &Record) -> String {
    let system = match r.registry {
        Registry::Cargo => "cargo",
        Registry::Npm => "npm",
        Registry::Pypi => "pypi",
        Registry::Go => "go",
    };
    format!(
        "https://deps.dev/{system}/{}/{}",
        enc(&r.package),
        enc(&r.version)
    )
}

/// An external link; `text` is escaped, `url` must be an `https://` URL
/// built here or checked by the caller.
#[mvl::total]
fn link(url: &str, text: &str) -> String {
    format!(
        "<a href=\"{}\" rel=\"noopener noreferrer\" target=\"_blank\">{}</a>",
        escape(url),
        escape(text)
    )
}

/// One artifact's page: the record and its history.
#[mvl::total]
pub fn artifact_html(r: &Record, history: &[Value]) -> String {
    let row = |k: &str, v: String| format!("<tr><td>{k}</td><td>{}</td></tr>", escape(&v));
    let html_row = |k: &str, v: String| format!("<tr><td>{k}</td><td>{v}</td></tr>");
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
    facts.push_str(&html_row(
        "advisories",
        if r.advisories.is_empty() {
            "-".to_string()
        } else {
            r.advisories
                .iter()
                .map(|id| link(&format!("https://osv.dev/vulnerability/{}", enc(id)), id))
                .collect::<Vec<_>>()
                .join(", ")
        },
    ));
    let registry_page = registry_url(r);
    facts.push_str(&html_row("registry", link(&registry_page, &registry_page)));
    for (k, url) in [
        ("all versions", versions_url(r)),
        ("osv for package", osv_list_url(r)),
        ("deps.dev", deps_dev_url(r)),
    ] {
        facts.push_str(&html_row(k, link(&url, &url)));
    }
    facts.push_str(&html_row(
        "upstream",
        if r.upstream_url.starts_with("https://") {
            link(&r.upstream_url, &r.upstream_url)
        } else {
            escape(&r.upstream_url)
        },
    ));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::model::NativeHash;
    use crate::record::State;

    #[mvl::partial]
    fn record(registry: Registry, package: &str, advisories: &[&str]) -> Record {
        Record {
            registry,
            package: package.to_string(),
            version: "1.0".to_string(),
            file: None,
            sluis_sha256: None,
            native: NativeHash::Pypi(Sha256::of(b"x")),
            upstream_url: "https://up.example/a".to_string(),
            first_seen: 0,
            published_at: None,
            licence: None,
            yanked: None,
            install_code: None,
            advisories: advisories.iter().map(|s| s.to_string()).collect(),
            state: State::Blocked,
            reason: "r".to_string(),
            state_at: 0,
            revision: 1,
        }
    }

    #[test]
    #[mvl::partial]
    fn registry_pages() {
        let url = |r, p| registry_url(&record(r, p, &[]));
        assert_eq!(
            url(Registry::Pypi, "idna"),
            "https://pypi.org/project/idna/1.0/"
        );
        assert_eq!(
            url(Registry::Cargo, "cfg-if"),
            "https://crates.io/crates/cfg-if/1.0"
        );
        assert_eq!(
            url(Registry::Npm, "@scope/name"),
            "https://www.npmjs.com/package/@scope/name/v/1.0"
        );
        assert_eq!(
            url(Registry::Go, "golang.org/x/text"),
            "https://pkg.go.dev/golang.org/x/text@1.0"
        );
    }

    #[test]
    #[mvl::partial]
    fn investigation_links() {
        let r = record(Registry::Pypi, "urllib3", &[]);
        assert_eq!(
            versions_url(&r),
            "https://pypi.org/project/urllib3/#history"
        );
        assert_eq!(
            osv_list_url(&r),
            "https://osv.dev/list?ecosystem=PyPI&q=urllib3"
        );
        assert_eq!(deps_dev_url(&r), "https://deps.dev/pypi/urllib3/1.0");
        let html = artifact_html(&r, &[]);
        assert!(html.contains("ecosystem=PyPI&amp;q=urllib3"));
    }

    #[test]
    #[mvl::partial]
    fn advisories_link_to_osv_and_are_escaped() {
        let r = record(Registry::Pypi, "idna", &["PYSEC-2026-215", "X\"><b>"]);
        let html = artifact_html(&r, &[]);
        assert!(html.contains("href=\"https://osv.dev/vulnerability/PYSEC-2026-215\""));
        assert!(html.contains("https://osv.dev/vulnerability/X%22%3E%3Cb%3E"));
        assert!(!html.contains("<b>"));
        assert!(html.contains("href=\"https://up.example/a\""));
    }

    #[test]
    #[mvl::partial]
    fn upstream_links_only_https_urls() {
        let mut r = record(Registry::Pypi, "idna", &[]);
        for (url, linked) in [
            ("https://up.example/a", true),
            ("http://up.example/a", false),
            ("file:///etc/passwd", false),
        ] {
            r.upstream_url = url.to_string();
            let html = artifact_html(&r, &[]);
            assert_eq!(html.contains(&format!("href=\"{url}\"")), linked, "{url}");
        }
    }
}
