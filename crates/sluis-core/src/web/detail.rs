//! The detail screens (#302): `GET /artifacts` lists the artifacts in one
//! state or ecosystem, and `GET /artifact` shows one artifact's record and
//! its history in the `decisions` log. The dashboard's rows link here.
//!
//! Reads only, from the book and the log the dashboard already reads. Like
//! the served screen these show package names, so they are on only where
//! that screen is (`Sources::packages`).

use super::registry_versions::{Listed, Lister};
use super::{escape, query::param};
use crate::book::Book;
use crate::http::response::Response;
use crate::http::server::text;
use crate::json::Value;
use crate::logs::Log;
use crate::record::{Record, State};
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
    /// Layer 1, for the registry's version list (#422); `None` where there
    /// is none to ask.
    pub lister: Option<Lister>,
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

/// The records matching `state`, `eco` and `package` (an empty filter
/// matches all), newest state change first, at most [`LIST_MAX`].
#[mvl::total]
pub fn matching(mut records: Vec<Record>, state: &str, eco: &str, package: &str) -> Vec<Record> {
    records.retain(|r| {
        (state.is_empty() || r.state.name() == state)
            && (eco.is_empty() || r.registry.name() == eco)
            && (package.is_empty() || r.package == package)
    });
    records.sort_by_key(|r| std::cmp::Reverse(r.state_at));
    records.truncate(LIST_MAX);
    records
}

/// The list screen's table.
#[mvl::total]
///
/// With a `session` and the quarantined filter, each row carries a Release
/// form (#427, ADR-0027).
pub fn list_html(
    records: &[Record],
    state: &str,
    eco: &str,
    package: &str,
    session: Option<&str>,
) -> String {
    let parts: Vec<&str> = [state, eco, package]
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect();
    let what = if parts.is_empty() {
        "all".to_string()
    } else {
        parts.join(" · ")
    };
    let release = session.filter(|_| state == "quarantined");
    let rows: String = records
        .iter()
        .map(|r| {
            format!(
                "<tr><td class=\"q\"><a href=\"{}\">{}</a></td><td>{}</td><td>{}</td><td>{}</td>{}</tr>",
                artifact_link(r),
                escape(&r.package),
                escape(&r.version),
                escape(r.state.name()),
                format_rfc3339(r.state_at),
                match release {
                    Some(s) => format!(
                        "<td>{}</td>",
                        super::admin_write::release_form(
                            s,
                            r.registry.name(),
                            &r.package,
                            &r.version
                        )
                    ),
                    _ => String::new(),
                }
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

/// The other versions of `current`'s package that sluis holds, one row per
/// version (PyPI keeps a record per file), newest state change first, at
/// most [`LIST_MAX`]; and the link to the package's full list.
#[mvl::total]
pub fn versions_html(all: &[Record], current: &Record) -> String {
    let mut same: Vec<&Record> = all
        .iter()
        .filter(|r| r.registry == current.registry && r.package == current.package)
        .collect();
    same.sort_by_key(|r| std::cmp::Reverse(r.state_at));
    let mut order: Vec<&str> = Vec::new();
    for r in &same {
        if !order.contains(&r.version.as_str()) {
            order.push(&r.version);
        }
    }
    order.truncate(LIST_MAX);
    let rows: String = order
        .iter()
        .filter_map(|v| {
            let group: Vec<&&Record> = same.iter().filter(|r| r.version == *v).collect();
            let first = group.first()?;
            let mut states: Vec<&str> = Vec::new();
            let mut ids: Vec<&str> = Vec::new();
            for r in &group {
                if !states.contains(&r.state.name()) {
                    states.push(r.state.name());
                }
                for a in &r.advisories {
                    if !ids.contains(&a.as_str()) {
                        ids.push(a);
                    }
                }
            }
            let advisories = if ids.is_empty() {
                "-".to_string()
            } else {
                ids.iter()
                    .map(|id| link(&format!("https://osv.dev/vulnerability/{}", enc(id)), id))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let here = if first.version == current.version {
                " (this)"
            } else {
                ""
            };
            Some(format!(
                "<tr><td class=\"q\"><a href=\"{}\">{}</a>{here}</td><td>{}</td><td>{advisories}</td></tr>",
                artifact_link(first),
                escape(&first.version),
                escape(&states.join(", "))
            ))
        })
        .collect();
    format!(
        "<h2>Versions in sluis</h2><p class=\"note\"><a href=\"/artifacts?eco={}&amp;package={}\">all records of {}</a></p><table>{rows}</table>",
        enc(current.registry.name()),
        enc(&current.package),
        escape(&current.package)
    )
}

/// The "Versions at the registry" section: the link to ask for it, or, once
/// asked, what the registry listed next to what sluis has fetched. A failed
/// ask is a notice, never an error page.
#[mvl::total]
pub fn registry_html(
    all: &[Record],
    current: &Record,
    asked: Option<&Result<Vec<Listed>, String>>,
) -> String {
    let heading = "<h2>Versions at the registry</h2>";
    let listed = match asked {
        None => {
            return format!(
                "{heading}<p class=\"note\"><a href=\"/artifact?eco={}&amp;package={}&amp;version={}&amp;registry=1\">check the registry</a> (asks the source registry now; the answer is kept for {} s)</p>",
                enc(current.registry.name()),
                enc(&current.package),
                enc(&current.version),
                super::registry_versions::CACHE_SECS
            );
        }
        Some(Err(why)) => {
            return format!(
                "{heading}<p class=\"note\">the registry could not be reached: {}</p>",
                escape(why)
            );
        }
        Some(Ok(listed)) => listed,
    };
    let rows: String = listed
        .iter()
        .rev()
        .take(LIST_MAX)
        .map(|l| {
            let mine = all.iter().find(|r| {
                r.registry == current.registry
                    && r.package == current.package
                    && r.version == l.version
            });
            let here = mine.map_or_else(
                || "not fetched".to_string(),
                |r| format!("<a href=\"{}\">in sluis</a>", artifact_link(r)),
            );
            let flag = match &l.flag {
                None => "-".to_string(),
                Some(reason) if reason.is_empty() => "yanked or deprecated".to_string(),
                Some(reason) => escape(reason),
            };
            format!(
                "<tr><td class=\"q\">{}</td><td>{here}</td><td>{flag}</td></tr>",
                escape(&l.version)
            )
        })
        .collect();
    format!(
        "{heading}<p class=\"note\">{} listed, newest first, at most {LIST_MAX} shown</p><table>{rows}</table>",
        listed.len()
    )
}

/// One artifact's page: the record, the package's other versions, the
/// registry's list if asked for (`registry`, from [`registry_html`]) and its
/// history.
#[mvl::total]
///
/// `action` is the administrator's form, or empty (#428).
pub fn artifact_html(
    r: &Record,
    siblings: &[Record],
    history: &[Value],
    registry: &str,
    action: &str,
) -> String {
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
                .map(|id| {
                    let linked = link(&format!("https://osv.dev/vulnerability/{}", enc(id)), id);
                    match r.informational.get(id) {
                        Some(kind) => format!("{linked} ({})", escape(kind)),
                        None => linked,
                    }
                })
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
    let versions = versions_html(siblings, r);
    format!(
        "<h1>{}</h1><p class=\"asof\">{} {} · <a href=\"/artifacts?state={}\">more {}</a></p>\
<h2>Record</h2><table>{facts}</table>{action}{versions}{registry}<h2>History</h2><p class=\"note\">from the newest {HISTORY_EVENTS} logged events</p><table>{events}</table>",
        escape(&r.package),
        escape(r.registry.name()),
        escape(&r.version),
        enc(r.state.name()),
        escape(r.state.name())
    )
}

/// The detail screens' answer to `path`, or `None` for another path.
#[mvl::partial]
#[mvl::effect(Fs, Net, Clock)]
pub fn answer(d: &Details, path: &str, query: &str, session: Option<&str>) -> Option<Response> {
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
            let (state, eco, package) = (arg("state"), arg("eco"), arg("package"));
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
            let all = matching(d.book.records(), &state, &eco, &package);
            Some(wrap(list_html(&all, &state, &eco, &package, session)))
        }
        "/artifact" => {
            let (eco, package, version) = (arg("eco"), arg("package"), arg("version"));
            let records = d.book.records();
            let found = records
                .iter()
                .find(|r| r.registry.name() == eco && r.package == package && r.version == version);
            Some(match found {
                Some(r) => {
                    let asked = d
                        .lister
                        .as_ref()
                        .filter(|_| !arg("registry").is_empty())
                        .map(|l| l.list(r.registry, &r.package, super::now()));
                    let registry = d
                        .lister
                        .as_ref()
                        .map_or_else(String::new, |_| registry_html(&records, r, asked.as_ref()));
                    // Only a quarantined version is released from here; a block
                    // or recall keeps its own path on the explain page.
                    let action = session
                        .filter(|_| r.state == State::Quarantined)
                        .map_or_else(String::new, |s| {
                            super::admin_write::release_form(
                                s,
                                r.registry.name(),
                                &r.package,
                                &r.version,
                            )
                        });
                    wrap(artifact_html(
                        r,
                        &records,
                        &history(&d.decisions, &r.purl()),
                        &registry,
                        &action,
                    ))
                }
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
            informational: Default::default(),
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
        let html = artifact_html(&r, &[], &[], "", "");
        assert!(html.contains("ecosystem=PyPI&amp;q=urllib3"));
    }

    #[test]
    #[mvl::partial]
    fn advisories_link_to_osv_and_are_escaped() {
        let r = record(Registry::Pypi, "idna", &["PYSEC-2026-215", "X\"><b>"]);
        let html = artifact_html(&r, &[], &[], "", "");
        assert!(html.contains("href=\"https://osv.dev/vulnerability/PYSEC-2026-215\""));
        assert!(html.contains("https://osv.dev/vulnerability/X%22%3E%3Cb%3E"));
        assert!(!html.contains("<b>"));
        assert!(html.contains("href=\"https://up.example/a\""));
    }

    #[test]
    #[mvl::partial]
    fn an_informational_advisory_names_its_kind() {
        let mut r = record(Registry::Cargo, "paste", &["RUSTSEC-2024-0436", "GHSA-1"]);
        r.informational
            .insert("RUSTSEC-2024-0436".to_string(), "unmaintained".to_string());
        let html = artifact_html(&r, &[], &[], "", "");
        assert!(html.contains("RUSTSEC-2024-0436</a> (unmaintained)"));
        assert!(!html.contains("GHSA-1</a> ("));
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
            let html = artifact_html(&r, &[], &[], "", "");
            assert_eq!(html.contains(&format!("href=\"{url}\"")), linked, "{url}");
        }
    }

    #[mvl::partial]
    fn version(mut r: Record, v: &str, state: State, at: i64, ids: &[&str]) -> Record {
        r.version = v.to_string();
        r.state = state;
        r.state_at = at;
        r.advisories = ids.iter().map(|s| s.to_string()).collect();
        r
    }

    #[test]
    #[mvl::partial]
    fn package_filter_narrows_the_list() {
        let a = record(Registry::Pypi, "idna", &[]);
        let b = record(Registry::Pypi, "urllib3", &[]);
        let all = vec![a, b];
        assert_eq!(matching(all.clone(), "", "", "").len(), 2);
        let only = matching(all.clone(), "", "", "idna");
        assert_eq!(only.len(), 1);
        assert_eq!(only.first().map(|r| r.package.as_str()), Some("idna"));
        assert!(matching(all, "released", "pypi", "idna").is_empty());
        assert!(list_html(&only, "", "pypi", "idna", None).contains("pypi · idna"));
        assert!(list_html(&[], "", "", "", None).contains(">all<"));
    }

    #[test]
    #[mvl::partial]
    fn versions_group_files_and_mark_this_one() {
        let base = record(Registry::Pypi, "idna", &[]);
        let wheel = version(base.clone(), "3.11", State::Blocked, 30, &["PYSEC-1"]);
        let sdist = version(
            base.clone(),
            "3.11",
            State::Released,
            20,
            &["PYSEC-1", "GHSA-2"],
        );
        let older = version(base.clone(), "3.10", State::Released, 10, &[]);
        let other = record(Registry::Pypi, "urllib3", &[]);
        let all = vec![older, sdist, wheel.clone(), other];
        let html = versions_html(&all, &wheel);
        assert_eq!(html.matches("<tr>").count(), 2, "one row per version");
        assert!(html.contains("3.11</a> (this)"));
        assert!(!html.contains("3.10</a> (this)"));
        assert!(html.contains("blocked, released"));
        assert_eq!(html.matches("osv.dev/vulnerability/PYSEC-1").count(), 1);
        assert!(html.contains("osv.dev/vulnerability/GHSA-2"));
        assert!(!html.contains("urllib3\"") && html.contains("package=idna"));
        assert!(html.find("3.11") < html.find("3.10"));
    }

    #[test]
    #[mvl::partial]
    fn versions_escape_and_cap() {
        let hostile = record(Registry::Npm, "<b>\"x", &[]);
        let html = versions_html(std::slice::from_ref(&hostile), &hostile);
        assert!(!html.contains("<b>") && html.contains("package=%3Cb%3E%22x"));
        let many: Vec<Record> = (0..LIST_MAX + 5)
            .map(|n| {
                version(
                    record(Registry::Pypi, "idna", &[]),
                    &format!("1.{n}"),
                    State::Released,
                    n as i64,
                    &[],
                )
            })
            .collect();
        if let Some(first) = many.first() {
            let html = versions_html(&many, first);
            assert_eq!(html.matches("<tr>").count(), LIST_MAX);
        }
    }

    #[test]
    #[mvl::partial]
    fn registry_section_link_notice_and_table() {
        let r = record(Registry::Pypi, "pkg", &[]);
        let link = registry_html(&[], &r, None);
        assert!(link.contains("registry=1"));
        let down = registry_html(&[], &r, Some(&Err("the registry answered 502".to_string())));
        assert!(down.contains("could not be reached") && down.contains("502"));
        let listed = vec![
            Listed {
                version: "1.0".to_string(),
                flag: None,
            },
            Listed {
                version: "2.0".to_string(),
                flag: Some("<b>old</b>".to_string()),
            },
            Listed {
                version: "3.0".to_string(),
                flag: Some(String::new()),
            },
        ];
        let table = registry_html(&[r], &record(Registry::Pypi, "pkg", &[]), Some(&Ok(listed)));
        assert!(table.contains("in sluis"));
        assert!(table.contains("not fetched"));
        assert!(table.contains("&lt;b&gt;old") && !table.contains("<b>old"));
        assert!(table.contains("yanked or deprecated"));
    }
}
