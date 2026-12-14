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
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// The most rows a list shows.
pub const LIST_MAX: usize = 200;

/// The most versions the "Versions in sluis" section shows; the link to the
/// package's full list covers the rest.
pub const VERSIONS_MAX: usize = 5;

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

/// Rows per page when none is asked for, and the most a page may hold.
pub const PER_PAGE: usize = 50;
pub const PER_PAGE_MAX: usize = 200;

/// The column the list is sorted by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    Package,
    Ecosystem,
    Versions,
    State,
    Changed,
}

impl Sort {
    /// The column a `sort=` value names, or `None` for an unknown one.
    #[mvl::total]
    pub fn from_name(name: &str) -> Option<Sort> {
        match name {
            "package" => Some(Sort::Package),
            "eco" => Some(Sort::Ecosystem),
            "versions" => Some(Sort::Versions),
            "state" => Some(Sort::State),
            "changed" => Some(Sort::Changed),
            _ => None,
        }
    }

    /// The `sort=` value for this column.
    #[mvl::total]
    pub fn name(self) -> &'static str {
        match self {
            Sort::Package => "package",
            Sort::Ecosystem => "eco",
            Sort::Versions => "versions",
            Sort::State => "state",
            Sort::Changed => "changed",
        }
    }
}

/// One list row: a package (`version` is `None`), or one record of it.
#[derive(Debug, Clone)]
pub struct Row {
    pub registry: &'static str,
    pub package: String,
    pub version: Option<String>,
    /// How many distinct versions the package has.
    pub versions: usize,
    /// The package's worst state, or the record's state.
    pub worst: State,
    /// Unix seconds of the latest state change.
    pub latest: i64,
}

/// How bad a state is: a package counts under its worst.
#[mvl::total]
pub fn rank(state: State) -> u8 {
    match state {
        State::Released => 0,
        State::Quarantined => 1,
        State::Recalled => 2,
        State::Blocked => 3,
    }
}

#[mvl::total]
fn worse(a: State, b: State) -> State {
    if rank(b) > rank(a) { b } else { a }
}

/// One row per package, under its worst state, with its version count and
/// latest state change.
#[mvl::total]
pub fn package_rows(records: &[Record]) -> Vec<Row> {
    let mut groups: BTreeMap<(&'static str, &str), (BTreeSet<&str>, State, i64)> = BTreeMap::new();
    for r in records {
        let group = groups
            .entry((r.registry.name(), r.package.as_str()))
            .or_insert_with(|| (BTreeSet::new(), r.state, i64::MIN));
        group.0.insert(r.version.as_str());
        group.1 = worse(group.1, r.state);
        group.2 = group.2.max(r.state_at);
    }
    groups
        .into_iter()
        .map(|((registry, package), (versions, worst, latest))| Row {
            registry,
            package: package.to_string(),
            version: None,
            versions: versions.len(),
            worst,
            latest,
        })
        .collect()
}

/// One row per record.
#[mvl::total]
pub fn version_rows(records: &[Record]) -> Vec<Row> {
    records
        .iter()
        .map(|r| Row {
            registry: r.registry.name(),
            package: r.package.clone(),
            version: Some(r.version.clone()),
            versions: 1,
            worst: r.state,
            latest: r.state_at,
        })
        .collect()
}

/// Whether the list shows records (a package's versions, or the quarantined
/// view, which releases one version at a time) rather than packages.
#[mvl::total]
pub fn versions_mode(state: &str, package: &str) -> bool {
    !package.is_empty() || state == "quarantined"
}

/// The records matching `state`, `eco`, `package` and the search `q` (an
/// empty filter matches all). `q` is a case-insensitive substring of the
/// package name.
#[mvl::total]
pub fn select(
    mut records: Vec<Record>,
    state: &str,
    eco: &str,
    package: &str,
    q: &str,
) -> Vec<Record> {
    let q = q.to_lowercase();
    records.retain(|r| {
        (state.is_empty() || r.state.name() == state)
            && (eco.is_empty() || r.registry.name() == eco)
            && (package.is_empty() || r.package == package)
            && (q.is_empty() || r.package.to_lowercase().contains(&q))
    });
    records
}

/// Sort `rows` by `by`, descending if `desc`. Ties fall back to package,
/// ecosystem and version, so the order is total and stable.
#[mvl::total]
pub fn sort_rows(rows: &mut [Row], by: Sort, desc: bool) {
    rows.sort_by(|a, b| {
        let order = match by {
            Sort::Package => a.package.cmp(&b.package),
            Sort::Ecosystem => a.registry.cmp(b.registry),
            Sort::Versions => a.versions.cmp(&b.versions),
            Sort::State => rank(a.worst).cmp(&rank(b.worst)),
            Sort::Changed => a.latest.cmp(&b.latest),
        };
        let order = if desc { order.reverse() } else { order };
        order
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.registry.cmp(b.registry))
            .then_with(|| a.version.cmp(&b.version))
    });
}

/// The page asked for (`asked`, 1-based), clamped to the pages there are,
/// and how many pages there are. An empty result has one page.
#[mvl::total]
pub fn page_of(total: usize, asked: usize, per: usize) -> (usize, usize) {
    let pages = total.div_ceil(per.max(1)).max(1);
    (asked.clamp(1, pages), pages)
}

/// What the list shows and how: the filters, the search, the sort and the
/// page size.
pub struct View {
    pub state: String,
    pub eco: String,
    pub package: String,
    pub q: String,
    pub by: Sort,
    pub desc: bool,
    pub per: usize,
}

/// Where the list is: the page shown, the pages there are, and the total.
pub struct Page {
    pub page: usize,
    pub pages: usize,
    pub total: usize,
}

/// A link to the list under `v` with `by`, `desc` and `page`.
#[mvl::total]
fn list_href(v: &View, by: Sort, desc: bool, page: usize) -> String {
    let mut parts: Vec<String> = Vec::new();
    // The state is always written: an absent one would mean released.
    parts.push(format!("state={}", enc(&v.state)));
    for (key, value) in [
        ("eco", v.eco.as_str()),
        ("package", v.package.as_str()),
        ("q", v.q.as_str()),
    ] {
        if !value.is_empty() {
            parts.push(format!("{key}={}", enc(value)));
        }
    }
    parts.push(format!("sort={}", by.name()));
    parts.push(format!("dir={}", if desc { "desc" } else { "asc" }));
    parts.push(format!("per_page={}", v.per));
    parts.push(format!("page={page}"));
    format!("/artifacts?{}", parts.join("&amp;"))
}

/// The list screen: the search form, the sortable table and the pager.
///
/// In package mode each row links to the package's versions; in versions
/// mode each row links to its artifact page. With a `session` and the
/// quarantined view, each row carries a Release form (#427, ADR-0027).
#[mvl::total]
pub fn list_html(rows: &[Row], v: &View, p: &Page, session: Option<&str>) -> String {
    let versions = versions_mode(&v.state, &v.package);
    let release = session.filter(|_| v.state == "quarantined");
    let body: String = rows.iter().map(|r| row_html(r, release)).collect();
    let noun = if versions { "versions" } else { "packages" };
    format!(
        "<h1>artifacts</h1><p class=\"asof\">{}</p>{}\
         <h2>{} {noun}</h2><table>{}{body}</table>{}",
        escape(&what_label(v)),
        search_html(v),
        p.total,
        header_html(v, versions, release.is_some()),
        pager_html(v, p),
    )
}

/// The filters in words, for the line under the heading.
#[mvl::total]
fn what_label(v: &View) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (label, value) in [
        ("state", &v.state),
        ("eco", &v.eco),
        ("package", &v.package),
    ] {
        if !value.is_empty() {
            parts.push(format!("{label} {value}"));
        }
    }
    if !v.q.is_empty() {
        parts.push(format!("search {}", v.q));
    }
    if parts.is_empty() {
        "all".to_string()
    } else {
        parts.join(" · ")
    }
}

/// The search box, with the filters and sort as hidden fields.
#[mvl::total]
fn search_html(v: &View) -> String {
    let mut hidden = String::new();
    for (name, value) in [
        ("eco", v.eco.clone()),
        ("package", v.package.clone()),
        ("sort", v.by.name().to_string()),
        ("dir", if v.desc { "desc" } else { "asc" }.to_string()),
        ("per_page", v.per.to_string()),
    ] {
        hidden.push_str(&format!(
            "<input type=\"hidden\" name=\"{name}\" value=\"{}\">",
            escape(&value)
        ));
    }
    let options: String = [
        ("", "all states"),
        ("released", "released"),
        ("quarantined", "quarantined"),
        ("recalled", "recalled"),
        ("blocked", "blocked"),
    ]
    .iter()
    .map(|(value, label)| {
        let selected = if v.state == *value { " selected" } else { "" };
        format!("<option value=\"{value}\"{selected}>{label}</option>")
    })
    .collect();
    format!(
        "<form method=\"get\" action=\"/artifacts\">{hidden}\
         <select name=\"state\">{options}</select> \
         <input type=\"search\" name=\"q\" value=\"{}\" placeholder=\"package name\"> \
         <button type=\"submit\">search</button></form>",
        escape(&v.q)
    )
}

/// The table's header row: each column sorts, the current one shows its
/// direction.
#[mvl::total]
fn header_html(v: &View, versions: bool, release: bool) -> String {
    let head = |col: Sort, label: &str| {
        let (desc, mark) = if v.by == col {
            (!v.desc, if v.desc { " ▼" } else { " ▲" })
        } else {
            (col == Sort::Changed, "")
        };
        format!(
            "<th><a href=\"{}\">{}{mark}</a></th>",
            list_href(v, col, desc, 1),
            escape(label)
        )
    };
    format!(
        "<tr>{}{}{}{}{}{}</tr>",
        head(Sort::Package, "package"),
        head(Sort::Ecosystem, "ecosystem"),
        head(
            Sort::Versions,
            if versions { "version" } else { "versions" }
        ),
        head(Sort::State, if versions { "state" } else { "worst state" }),
        head(Sort::Changed, "last change"),
        if release { "<th></th>" } else { "" },
    )
}

/// One row: a package links to its versions, one version to its artifact
/// page; a quarantined version carries its Release form when there is a
/// session.
#[mvl::total]
fn row_html(r: &Row, release: Option<&str>) -> String {
    let (name_href, ver_cell) = match &r.version {
        Some(version) => (
            format!(
                "/artifact?eco={}&amp;package={}&amp;version={}",
                enc(r.registry),
                enc(&r.package),
                enc(version)
            ),
            escape(version),
        ),
        None => (
            format!(
                "/artifacts?eco={}&amp;package={}&amp;state=",
                enc(r.registry),
                enc(&r.package)
            ),
            r.versions.to_string(),
        ),
    };
    let form = match (release, &r.version) {
        (Some(s), Some(version)) => format!(
            "<td>{}</td>",
            super::admin_write::release_form(s, r.registry, &r.package, version)
        ),
        _ => String::new(),
    };
    format!(
        "<tr><td class=\"q\"><a href=\"{name_href}\">{}</a></td><td>{}</td><td>{ver_cell}</td><td>{}</td><td>{}</td>{form}</tr>",
        escape(&r.package),
        escape(r.registry),
        escape(r.worst.name()),
        format_rfc3339(r.latest),
    )
}

/// The pager: prev and next keep the filters, sort and page size.
#[mvl::total]
fn pager_html(v: &View, p: &Page) -> String {
    let prev = if p.page > 1 {
        format!(
            "<a href=\"{}\">prev</a>",
            list_href(v, v.by, v.desc, p.page.saturating_sub(1))
        )
    } else {
        "prev".to_string()
    };
    let next = if p.page < p.pages {
        format!(
            "<a href=\"{}\">next</a>",
            list_href(v, v.by, v.desc, p.page.saturating_add(1))
        )
    } else {
        "next".to_string()
    };
    format!(
        "<p class=\"pager\">{prev} · page {} of {} ({} total) · {next}</p>",
        p.page, p.pages, p.total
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
/// version (PyPI keeps a record per file), newest release first (by
/// publish date, else first seen; ties by state change), at most
/// [`VERSIONS_MAX`]; and the link to the package's full list.
#[mvl::total]
pub fn versions_html(all: &[Record], current: &Record) -> String {
    let mut same: Vec<&Record> = all
        .iter()
        .filter(|r| r.registry == current.registry && r.package == current.package)
        .collect();
    same.sort_by_key(|r| std::cmp::Reverse((r.published_at.unwrap_or(r.first_seen), r.state_at)));
    let mut order: Vec<&str> = Vec::new();
    for r in &same {
        if !order.contains(&r.version.as_str()) {
            order.push(&r.version);
        }
    }
    order.truncate(VERSIONS_MAX);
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
        "<h2>Versions in sluis</h2><p class=\"note\"><a href=\"/artifacts?eco={}&amp;package={}&amp;state=\">all records of {}</a></p><table>{rows}</table>",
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

/// A numeric query parameter, if it parses.
#[mvl::total]
fn number(query: &str, key: &str) -> Option<usize> {
    param(query, key)?.parse().ok()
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
            // No `state` means released; `state=` (empty) means every state.
            let state = param(query, "state").unwrap_or_else(|| "released".to_string());
            let (eco, package, q) = (arg("eco"), arg("package"), arg("q"));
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
            // A bad sort, direction, page or size falls back to the default.
            let by = Sort::from_name(&arg("sort")).unwrap_or(Sort::Changed);
            let desc = match arg("dir").as_str() {
                "asc" => false,
                "desc" => true,
                _ => by == Sort::Changed,
            };
            let per = number(query, "per_page")
                .unwrap_or(PER_PAGE)
                .clamp(1, PER_PAGE_MAX);
            let asked = number(query, "page").unwrap_or(1);
            let mut rows = if versions_mode(&state, &package) {
                let records = select(d.book.records(), &state, &eco, &package, &q);
                version_rows(&records)
            } else {
                let records = select(d.book.records(), "", &eco, "", &q);
                let mut rows = package_rows(&records);
                rows.retain(|r| state.is_empty() || r.worst.name() == state);
                rows
            };
            sort_rows(&mut rows, by, desc);
            let total = rows.len();
            let (page, pages) = page_of(total, asked, per);
            let skip = page.saturating_sub(1).saturating_mul(per);
            let shown: Vec<Row> = rows.into_iter().skip(skip).take(per).collect();
            let view = View {
                state,
                eco,
                package,
                q,
                by,
                desc,
                per,
            };
            let p = Page { page, pages, total };
            Some(wrap(list_html(&shown, &view, &p, session)))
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

    #[mvl::partial]
    fn view(state: &str, package: &str, q: &str) -> View {
        View {
            state: state.to_string(),
            eco: String::new(),
            package: package.to_string(),
            q: q.to_string(),
            by: Sort::Package,
            desc: false,
            per: PER_PAGE,
        }
    }

    #[mvl::partial]
    fn one_page(total: usize) -> Page {
        Page {
            page: 1,
            pages: 1,
            total,
        }
    }

    #[test]
    #[mvl::partial]
    fn package_filter_narrows_the_list() {
        let a = record(Registry::Pypi, "idna", &[]);
        let b = record(Registry::Pypi, "urllib3", &[]);
        let all = vec![a, b];
        assert_eq!(select(all.clone(), "", "", "", "").len(), 2);
        let only = select(all.clone(), "", "", "idna", "");
        assert_eq!(only.len(), 1);
        assert_eq!(only.first().map(|r| r.package.as_str()), Some("idna"));
        assert!(select(all, "released", "pypi", "idna", "").is_empty());
        let rows = version_rows(&only);
        assert!(list_html(&rows, &view("", "idna", ""), &one_page(1), None).contains("pypi"));
        assert!(list_html(&[], &view("", "", ""), &one_page(0), None).contains("all"));
    }

    #[test]
    #[mvl::partial]
    fn search_is_a_case_insensitive_literal_substring() {
        let all = vec![
            record(Registry::Pypi, "Django", &[]),
            record(Registry::Pypi, "idna", &[]),
            record(Registry::Pypi, "a.b+c", &[]),
        ];
        let names =
            |rows: Vec<Record>| -> Vec<String> { rows.into_iter().map(|r| r.package).collect() };
        assert_eq!(names(select(all.clone(), "", "", "", "DJANGO")), ["Django"]);
        assert!(select(all.clone(), "", "", "", "nomatch").is_empty());
        // The dot and plus are literal, not regex or operators.
        assert_eq!(names(select(all.clone(), "", "", "", "a.b+")), ["a.b+c"]);
        assert!(select(all, "", "", "", "a*b").is_empty());
    }

    #[test]
    #[mvl::partial]
    fn packages_count_once_under_their_worst_state() {
        let idna = record(Registry::Pypi, "idna", &[]);
        let mixed = vec![
            version(idna.clone(), "1", State::Released, 10, &[]),
            version(idna.clone(), "2", State::Blocked, 20, &[]),
            version(idna.clone(), "2", State::Released, 5, &[]),
            version(
                record(Registry::Npm, "left-pad", &[]),
                "1",
                State::Released,
                3,
                &[],
            ),
        ];
        let rows = package_rows(&mixed);
        assert_eq!(rows.len(), 2);
        let pypi = rows.iter().find(|r| r.registry == "pypi");
        assert_eq!(pypi.map(|r| r.worst), Some(State::Blocked));
        assert_eq!(pypi.map(|r| r.versions), Some(2));
        assert_eq!(pypi.map(|r| r.latest), Some(20));
    }

    #[test]
    #[mvl::partial]
    fn sort_then_page_and_ties_are_stable() {
        let a = record(Registry::Pypi, "a", &[]);
        let b = record(Registry::Pypi, "b", &[]);
        let c = record(Registry::Pypi, "c", &[]);
        let mut rows = package_rows(&[c, a, b]);
        sort_rows(&mut rows, Sort::Package, true);
        let names: Vec<&str> = rows.iter().map(|r| r.package.as_str()).collect();
        assert_eq!(names, ["c", "b", "a"]);
        // Equal change times fall back to package order, every time.
        let same = |n: &str| version(record(Registry::Pypi, n, &[]), "1", State::Released, 7, &[]);
        let mut ties = version_rows(&[same("z"), same("m")]);
        sort_rows(&mut ties, Sort::Changed, true);
        assert_eq!(ties.first().map(|r| r.package.as_str()), Some("m"));
    }

    #[test]
    #[mvl::partial]
    fn paging_edges_are_clamped_never_empty_pages_or_panics() {
        assert_eq!(page_of(0, 1, 50), (1, 1));
        assert_eq!(page_of(120, 1, 50), (1, 3));
        assert_eq!(page_of(120, 3, 50), (3, 3));
        assert_eq!(page_of(120, 99, 50), (3, 3));
        assert_eq!(page_of(120, 0, 50), (1, 3));
        assert_eq!(page_of(120, usize::MAX, 0), (120, 120));
    }

    #[test]
    #[mvl::partial]
    fn the_pager_keeps_the_filters_and_the_sort() {
        let v = view("quarantined", "", "x");
        let p = Page {
            page: 2,
            pages: 3,
            total: 120,
        };
        let html = list_html(&[], &v, &p, None);
        assert!(html.contains("state=quarantined"));
        assert!(html.contains("q=x"));
        assert!(html.contains("page=3"));
        assert!(html.contains("page=1"));
        assert!(html.contains("page 2 of 3 (120 total)"));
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
        let many: Vec<Record> = (0..VERSIONS_MAX + 5)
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
            assert_eq!(html.matches("<tr>").count(), VERSIONS_MAX);
            assert!(html.contains(">1.9</a>") && !html.contains(">1.4</a>"));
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
