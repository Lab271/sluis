//! The admin screens (#309, ADR-0027), read-only for now: `GET /admin` lists
//! every rule of the policy in force, and `GET /admin/explain` shows what the
//! baseline decides for a version the server has a record of, and which rule
//! decides it. Nothing here writes a record or a log line.
//!
//! They show package names and the reasons of the policy, so like the other
//! name-bearing screens they are served only behind sign-in (ADR-0025).
//! Explain judges with the very function the gate uses
//! ([`baseline::judge`]) on facts built the way the gate builds them, from the
//! record's stored facts and the advisory data as it is now.

use super::{detail::enc, escape, page, query::param};
use crate::book::Book;
use crate::http::response::Response;
use crate::http::server::text;
use crate::osv::db::Advisories;
use crate::policy::baseline::{self, Advisories as Found, Candidate, Held, Ruling, Verdict};
use crate::policy::watch::Watched;
use crate::policy::{CutOff, OnYanked, Permit, Policy};
use crate::record::Record;
use crate::registry::Registry;
use crate::time::format_rfc3339;
use std::sync::Arc;

/// What the admin screens read.
#[derive(Clone)]
pub struct Admin {
    pub book: Arc<Book>,
    pub policy: Arc<Watched>,
    pub advisories: Arc<Advisories>,
}

/// The facts the gate would judge `record` on today: what the record keeps
/// of it, its advisories read from the data now, and its look-alike.
#[mvl::partial]
pub fn candidate_of(record: &Record, advisories: &Advisories) -> Candidate {
    let version = [record.version.clone()];
    let (found, fixes) = match advisories.bearing_on(record.registry, &record.package, &version) {
        Ok(mut bearing) => match bearing.pop() {
            Some(b) => (Found::Checked(b.affecting), b.fixed),
            None => (Found::Checked(Vec::new()), Vec::new()),
        },
        Err(e) => (Found::Unavailable(format!("{e:?}")), Vec::new()),
    };
    Candidate {
        registry: record.registry,
        package: record.package.clone(),
        version: record.version.clone(),
        published_at: record.published_at,
        first_seen: Some(record.first_seen),
        origin: Some(record.upstream_url.clone()),
        advisories: found,
        fixes,
        lookalike: crate::typosquat::lookalike(record.registry, &record.package),
        install_code: record
            .install_code
            .as_deref()
            .map(crate::model::InstallCode::from_description)
            .unwrap_or_default(),
    }
}

/// The `held` a ruling carries, and what kind of ruling it is.
#[mvl::total]
fn kind(ruling: &Ruling) -> (&'static str, &Held) {
    match ruling {
        Ruling::Warn(h) => ("warns", h),
        Ruling::Hold(h) => ("holds", h),
        Ruling::HoldUntil(_, h) => ("holds until its delay is over", h),
        Ruling::HoldForReview(h) => ("holds for review", h),
        Ruling::Block(h) => ("blocks", h),
    }
}

/// The explain page body: the verdict, then every rule that has something to
/// say, in the baseline's order. `rulings` and `verdict` come from the same
/// candidate.
#[mvl::total]
pub fn explain_html(record: &Record, verdict: &Verdict, rulings: &[Ruling]) -> String {
    let (words, rule, reason) = match verdict {
        Verdict::Release => ("released", "-", "no rule holds it".to_string()),
        Verdict::Hold(h) => ("held", h.rule, h.reason.clone()),
        Verdict::Block(h) => ("blocked", h.rule, h.reason.clone()),
    };
    let rows: String = rulings
        .iter()
        .map(|r| {
            let (what, held) = kind(r);
            format!(
                "<tr><td>{}</td><td>{what}</td><td>{}</td></tr>",
                escape(held.rule),
                escape(&held.reason)
            )
        })
        .collect();
    let rows = if rows.is_empty() {
        "<tr><td colspan=\"3\">no rule has anything to say about it</td></tr>".to_string()
    } else {
        rows
    };
    format!(
        "<h2>{} {} {}</h2>\
<p>With the policy in force now the baseline {words} it. Rule: <b>{}</b>. {}</p>\
<p>The record says <b>{}</b>: {}</p>\
<table><tr><td>rule</td><td>ruling</td><td>why</td></tr>{rows}</table>",
        escape(record.registry.name()),
        escape(&record.package),
        escape(&record.version),
        escape(rule),
        escape(&reason),
        escape(record.state.name()),
        escape(&record.reason),
    )
}

/// The form that asks for a version, with what was typed kept.
#[mvl::total]
fn explain_form(eco: &str, package: &str, version: &str) -> String {
    let options: String = Registry::ALL
        .iter()
        .map(|r| {
            let on = if r.name() == eco { " selected" } else { "" };
            format!("<option{on}>{}</option>", escape(r.name()))
        })
        .collect();
    format!(
        "<form method=\"get\" action=\"/admin/explain\"><p>\
<select name=\"eco\">{options}</select> \
<input name=\"package\" value=\"{}\" placeholder=\"package\"> \
<input name=\"version\" value=\"{}\" placeholder=\"version\"> \
<button>Explain</button></p></form>",
        escape(package),
        escape(version)
    )
}

#[mvl::total]
fn table(head: &[&str], rows: &[Vec<String>]) -> String {
    let cell = |s: &String| format!("<td>{}</td>", escape(s));
    let mut out = String::from("<table><tr>");
    out.push_str(
        &head
            .iter()
            .map(|h| format!("<td>{h}</td>"))
            .collect::<String>(),
    );
    out.push_str("</tr>");
    for row in rows {
        out.push_str(&format!(
            "<tr>{}</tr>",
            row.iter().map(cell).collect::<String>()
        ));
    }
    out.push_str("</table>");
    out
}

/// The rules page: every key and table of the policy in force.
#[mvl::total]
pub fn rules_html(policy: &Policy) -> String {
    let yes_no = |p: Permit| {
        if p == Permit::Allow {
            "allow"
        } else {
            "refuse"
        }
    };
    let keys = vec![
        vec!["delay_days".into(), policy.delay_days.to_string()],
        vec![
            "cve_threshold".into(),
            policy
                .cve_threshold
                .map_or("absent: advisories warn only".to_string(), |s| {
                    format!("{s:?}").to_lowercase()
                }),
        ],
        vec![
            "on_yanked".into(),
            if policy.on_yanked == OnYanked::Fail {
                "fail"
            } else {
                "warn"
            }
            .into(),
        ],
        vec![
            "typosquat_distance".into(),
            policy.typosquat_distance.to_string(),
        ],
        vec!["sdists".into(), yes_no(policy.sdists).into()],
        vec!["pth_files".into(), yes_no(policy.pth_files).into()],
        vec![
            "security_fixes".into(),
            policy.security_fixes.map_or("absent".to_string(), |f| {
                format!("{} hours, from {:?} up", f.delay_hours, f.min_severity).to_lowercase()
            }),
        ],
    ];
    let exclusions: Vec<Vec<String>> = policy
        .exclusions
        .iter()
        .map(|e| {
            vec![
                e.registry.name().to_string(),
                e.name.clone(),
                e.versions.clone().unwrap_or_else(|| "every version".into()),
                e.date.clone(),
                e.reason.clone(),
            ]
        })
        .collect();
    let names: Vec<Vec<String>> = policy
        .allowed_names
        .iter()
        .map(|a| {
            vec![
                a.registry.name().to_string(),
                a.name.clone(),
                a.reason.clone(),
            ]
        })
        .collect();
    let sources: Vec<Vec<String>> = policy
        .allowed_sources
        .iter()
        .map(|a| vec![a.name.clone(), a.source.clone(), a.reason.clone()])
        .collect();
    let internal: Vec<Vec<String>> = policy
        .internal
        .iter()
        .map(|i| {
            vec![
                i.registry.name().to_string(),
                i.namespace.clone(),
                i.origin.clone(),
            ]
        })
        .collect();
    let cuts: Vec<Vec<String>> = policy
        .cuts
        .iter()
        .map(|c| {
            let what = match &c.what {
                CutOff::Registry(r) => format!("registry {}", r.name()),
                CutOff::Host(h) => format!("host {h}"),
                CutOff::Jurisdiction(j) => format!("jurisdiction {j}"),
            };
            vec![what, c.reason.clone()]
        })
        .collect();
    format!(
        "<h1>admin</h1><p class=\"asof\">the policy in force · \
<a href=\"/admin/explain\">explain a version</a> · which checks exist: ADR-0026</p>\
<h2>Keys</h2>{}\
<h2>Exclusions</h2>{}\
<h2>Allowed look-alike names</h2>{}\
<h2>Allowed sources</h2>{}\
<h2>Internal namespaces</h2>{}\
<h2>Kill switch</h2>{}",
        table(&["key", "value"], &keys),
        table(
            &["registry", "name", "versions", "since", "reason"],
            &exclusions
        ),
        table(&["registry", "name", "reason"], &names),
        table(&["name", "source", "reason"], &sources),
        table(&["registry", "namespace", "origin"], &internal),
        table(&["what", "reason"], &cuts),
    )
}

/// The answer to `path` if it is an admin screen.
#[mvl::partial]
pub fn answer(a: &Admin, path: &str, query: &str, now: i64) -> Option<Response> {
    let wrap = |title: &str, body: String| {
        let mut r = text(200, "OK", &page(title, &body));
        r.headers = vec![(
            "Content-Type".to_string(),
            "text/html; charset=utf-8".to_string(),
        )];
        r
    };
    let policy = a.policy.in_force();
    match path {
        "/admin" => Some(wrap("sluis: admin", rules_html(&policy))),
        "/admin/explain" => {
            let arg = |k: &str| param(query, k).unwrap_or_default();
            let (eco, package, version) = (arg("eco"), arg("package"), arg("version"));
            let mut body = format!(
                "<h1>explain</h1><p class=\"asof\"><a href=\"/admin\">admin</a></p>{}",
                explain_form(&eco, &package, &version)
            );
            if !package.is_empty() && !version.is_empty() {
                let found = a.book.records().into_iter().find(|r| {
                    r.registry.name() == eco && r.package == package && r.version == version
                });
                match found {
                    Some(record) => {
                        let candidate = candidate_of(&record, &a.advisories);
                        let verdict = baseline::judge(&policy, &candidate, now);
                        let facts = baseline::VersionFacts::from(&candidate);
                        let rulings = baseline::rulings(&policy, &facts, None, now);
                        body.push_str(&explain_html(&record, &verdict, &rulings));
                        body.push_str(&format!(
                            "<p class=\"asof\">as of {} · <a href=\"/artifact?eco={}&amp;package={}&amp;version={}\">the record</a></p>",
                            format_rfc3339(now),
                            enc(&eco),
                            enc(&package),
                            enc(&version)
                        ));
                    }
                    None => body.push_str(
                        "<p>This server has no record of that version: it has not been asked for yet.</p>",
                    ),
                }
            }
            Some(wrap("sluis: explain", body))
        }
        _ => None,
    }
}
