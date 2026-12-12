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

use super::admin_write::{self as w, Controls};
use super::{detail::enc, escape, page, query::param};
use crate::book::Book;
use crate::http::response::Response;
use crate::http::server::text;
use crate::logs::Log;
use crate::osv::db::Advisories;
use crate::policy::baseline::{self, Advisories as Found, Candidate, Held, Ruling, Verdict};
use crate::policy::watch::Watched;
use crate::policy::{CutOff, Informational, OnYanked, Permit, Policy};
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
    /// Where a change is recorded, with who made it.
    pub decisions: Arc<Log>,
    /// The enrollment screens (#303 to #305), when the server enrolls.
    pub enrollment: Option<super::enrolling::EnrollAdmin>,
    /// Whether sign-in runs over https, which names the session cookie
    /// (`__Host-sluis_session`, else `sluis_session`).
    pub secure: bool,
    /// The `clamd` address every fetched artifact is scanned by (#373);
    /// `None` is no scan. Set in `server.toml`, so read-only here.
    pub scanner: Option<String>,
    /// Fetches a version through the gate (#387); `None` where it can't.
    pub fetcher: Option<super::Fetcher>,
    /// The git mirror, whose quarantined attempts the page lists (#456);
    /// `None` where git is not served.
    pub git: Option<crate::gitmirror::GitMirror>,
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
    table_with(head, rows, &[])
}

/// [`table`], and each row followed by its own action (already HTML).
#[mvl::total]
fn table_with(head: &[&str], rows: &[Vec<String>], actions: &[String]) -> String {
    let cell = |s: &String| format!("<td>{}</td>", escape(s));
    let mut out = String::from("<table><tr>");
    out.push_str(
        &head
            .iter()
            .map(|h| format!("<td>{h}</td>"))
            .collect::<String>(),
    );
    if !actions.is_empty() {
        out.push_str("<td></td>");
    }
    out.push_str("</tr>");
    for (i, row) in rows.iter().enumerate() {
        let action = actions
            .get(i)
            .map_or(String::new(), |a| format!("<td>{a}</td>"));
        out.push_str(&format!(
            "<tr>{}{action}</tr>",
            row.iter().map(cell).collect::<String>()
        ));
    }
    out.push_str("</table>");
    out
}

/// A section heading, a one-line hint, and an (i) panel with the full
/// explanation. Both texts are static HTML written here, never user input.
#[mvl::total]
fn section(id: &str, title: &str, hint: &str, help: &str) -> String {
    format!(
        "<h2 id=\"{id}\">{title}</h2><p class=\"note\">{hint}</p>\
<details class=\"help\" id=\"help-{id}\"><summary>(i) more information</summary><div>{help} \
<a href=\"/admin/help#{id}\">Full guide</a></div></details>"
    )
}

pub(super) const KEYS_HELP: &str = "The scalar settings of the policy file (<code>sluis-policy.toml</code>, in git). \
<code>delay_days</code>: a version younger than this fails, so a compromised release is usually recalled before anyone installs it. \
<code>cve_threshold</code>: an advisory at or above this severity fails (absent: advisories warn only). \
<code>on_yanked</code>: whether a version the registry withdrew fails or warns. \
<code>informational</code>: whether an unmaintained or notice advisory warns or blocks. \
<code>typosquat_distance</code>: how many edits from a popular name make a look-alike (0: off). \
<code>sdists</code> and <code>pth_files</code>: permit or refuse PyPI source distributions and wheels with \
<code>.pth</code> files, which run code at install or interpreter start. \
<code>security_fixes</code>: a fix to a known advisory waits hours, not days. \
<code>av scanning</code>: whether every artifact the server fetches is scanned by ClamAV (<code>clamd</code> in <code>server.toml</code>); \
a detection blocks it for good, and a scan that gives no answer holds it back. \
This table is read-only: edit the file in git, then run <code>sluis server reload</code>.";
pub(super) const EXCLUSIONS_HELP: &str = "Packages that must not be used: a version of an excluded package \
(or every version, when none is listed) fails the gate and the audit, with the reason shown in the failure. \
Use it for a package you found to be malicious or unwanted before an advisory exists. \
<b>Add</b> writes an <code>[[exclude]]</code> table (registry, name, optional versions in the registry's range syntax, reason, date) \
to the policy file; <b>remove</b> deletes it.";
pub(super) const NAMES_HELP: &str = "A name within <code>typosquat_distance</code> edits of a popular package \
(<code>crossenv</code> and <code>cross-env</code>) is held by the server and fails the audit. \
When the look-alike is the package you meant, list it here with a reason: that exact name in that registry is then allowed. \
<b>Add</b> writes an <code>[[allow_name]]</code> table; <b>remove</b> deletes it.";
pub(super) const SOURCES_HELP: &str = "A locked package fetched from outside the registry (a cargo <code>git+</code> source, \
an npm git URL or <code>file:</code> path) bypasses every registry, and therefore sluis, so the audit flags it unless it is listed here. \
An entry names the package and the source as the lockfile records it, with a reason. \
<b>Add</b> writes an <code>[[allow_source]]</code> table; <b>remove</b> deletes it.";
pub(super) const GIT_HELP: &str = "A cargo <code>git+</code> dependency is judged by its repository's owner (ADR-0032). \
An owner on the allow-list is served without a prompt; one on neither list is held until an administrator releases it; \
a deny, of an owner or of one repository, wins over the allow-list. The URL is normalised first (case, <code>.git</code>, a trailing slash, <code>?rev=</code>), \
so spelling cannot get round the list, and only <code>https://HOST/OWNER/REPO</code> counts as a repository. \
<b>Add</b> writes an <code>[[allow_git]]</code> or <code>[[deny_git]]</code> table; <b>remove</b> deletes it.";
pub(super) const INTERNAL_HELP: &str = "The namespaces your own registries own, against dependency confusion: \
a name in such a namespace resolves from its internal registry only, never from the public one (not even when the internal one is down), \
and is refused from any other origin. Set in the policy file (<code>[[internal]]</code>: registry, namespace, origin); read-only here.";
pub(super) const KILL_HELP: &str = "The kill switch cuts an upstream: the server stops fetching new versions from it. \
What the mirror already kept still resolves, so builds that only use what they used before keep working; anything new is refused with a message naming the cut and its reason. \
A cut names exactly one of <code>registry</code> (<code>cargo</code>, <code>npm</code>, <code>pypi</code>, <code>go</code>: its public upstream; internal registries stay), \
<code>host</code> (every origin on a host) or <code>jurisdiction</code> (every origin there, for example <code>US</code>), plus a required <code>reason</code>. \
<b>To activate:</b> add a <code>[[cut]]</code> table to the policy file in git, for example \
<code>registry = \"pypi\"</code> and <code>reason = \"incident\"</code>. The server applies it at the next request, or at once with <code>sluis server reload</code>, which prints the diff. \
To lift it, remove the table. An empty table means nothing is cut. \
<b>From this page:</b> when you are signed in and the server can write the policy file, the form under the table cuts an upstream and each row has a Lift button. \
Both ask for a reason and a confirmation, record who did it in the audit log, and edit the same <code>[[cut]]</code> table in the file, \
which takes effect at the next request. Commit the file to git afterwards so the change is kept.";

/// The rules page: every key and table of the policy in force.
#[mvl::total]
pub fn rules_html(
    policy: &Policy,
    controls: Option<&Controls>,
    notice: Option<&str>,
    scanner: Option<&str>,
) -> String {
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
            "informational".into(),
            if policy.informational == Informational::Block {
                "block"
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
        vec![
            "av scanning (server.toml)".into(),
            scanner.map_or("no".to_string(), |address| {
                format!("yes: clamd at {}", escape(address))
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
    let removal = |action: &str, fields: &[(&str, &str)]| {
        controls.map_or(String::new(), |c| w::remove_form(c, action, fields))
    };
    let ex_actions: Vec<String> = policy
        .exclusions
        .iter()
        .map(|e| {
            removal(
                "unexclude",
                &[
                    ("eco", e.registry.name()),
                    ("name", &e.name),
                    ("versions", e.versions.as_deref().unwrap_or("")),
                ],
            )
        })
        .collect();
    let name_actions: Vec<String> = policy
        .allowed_names
        .iter()
        .map(|a| {
            removal(
                "unallow-name",
                &[("eco", a.registry.name()), ("name", &a.name)],
            )
        })
        .collect();
    let source_actions: Vec<String> = policy
        .allowed_sources
        .iter()
        .map(|a| {
            removal(
                "unallow-source",
                &[("name", &a.name), ("source", &a.source)],
            )
        })
        .collect();
    let (add_exclusion, add_name, add_source) =
        controls.map_or((String::new(), String::new(), String::new()), w::add_forms);
    let add_cut = controls.map_or(String::new(), w::cut_form);
    let cut_actions: Vec<String> = policy
        .cuts
        .iter()
        .map(|c| {
            let (kind, value) = match &c.what {
                CutOff::Registry(r) => ("registry", r.name().to_string()),
                CutOff::Host(h) => ("host", h.clone()),
                CutOff::Jurisdiction(j) => ("jurisdiction", j.clone()),
            };
            controls.map_or(String::new(), |ctl| {
                w::lift_form(ctl, &[("kind", kind), ("value", &value)])
            })
        })
        .collect();
    let status = match (controls, notice) {
        (_, Some(n)) => format!("<p><b>{}</b></p>", escape(n)),
        (None, None) => "<p>Read-only: this page cannot change the policy file (no file, or the server cannot write it). Use <code>sluis admin</code>.</p>".to_string(),
        _ => String::new(),
    };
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
    let rules = format!(
        "<h1>admin</h1><p class=\"asof\">the policy in force · \
<a href=\"/admin/explain\">explain a version</a> · <a href=\"/admin/help\">help</a> · which checks exist: ADR-0026</p>{status}\
{}{}\
{}{}{add_exclusion}\
{}{}{add_name}\
{}{}{add_source}\
{}{}\
{}{}{add_cut}",
        section(
            "keys",
            "Keys",
            "The policy's settings, such as the delay for new versions.",
            KEYS_HELP
        ),
        table(&["key", "value"], &keys),
        section(
            "exclusions",
            "Exclusions",
            "Packages that must not be used, each with a reason.",
            EXCLUSIONS_HELP
        ),
        table_with(
            &["registry", "name", "versions", "since", "reason"],
            &exclusions,
            &ex_actions
        ),
        section(
            "allowed-names",
            "Allowed look-alike names",
            "Look-alike names that are what you meant, so they are not held.",
            NAMES_HELP
        ),
        table_with(&["registry", "name", "reason"], &names, &name_actions),
        section(
            "allowed-sources",
            "Allowed sources",
            "Non-registry sources (git, URL, path) the audit accepts.",
            SOURCES_HELP
        ),
        table_with(&["name", "source", "reason"], &sources, &source_actions),
        section(
            "internal",
            "Internal namespaces",
            "Names owned by your own registries, never fetched from the public one.",
            INTERNAL_HELP
        ),
        table(&["registry", "namespace", "origin"], &internal),
        section(
            "kill-switch",
            "Kill switch",
            "Cuts an upstream: known versions keep resolving, new ones are refused.",
            KILL_HELP
        ),
        table_with(&["what", "reason"], &cuts, &cut_actions),
    );
    rules + &git_sections(policy, controls)
}

/// The git source rules (ADR-0032): the owners allowed and the owners or
/// repositories denied, each with its add form and remove buttons.
#[mvl::total]
fn git_sections(policy: &Policy, controls: Option<&Controls>) -> String {
    let removal = |action: &str, fields: &[(&str, &str)]| {
        controls.map_or(String::new(), |c| w::remove_form(c, action, fields))
    };
    let (add_allow, add_deny) = controls.map_or((String::new(), String::new()), w::git_forms);
    let allowed: Vec<Vec<String>> = policy
        .allowed_git
        .iter()
        .map(|a| {
            vec![
                a.host.clone(),
                a.owner.clone(),
                a.repo.clone().unwrap_or_else(|| "every repository".into()),
                a.reason.clone(),
            ]
        })
        .collect();
    let allow_actions: Vec<String> = policy
        .allowed_git
        .iter()
        .map(|a| {
            removal(
                "unallow-git",
                &[
                    ("host", &a.host),
                    ("owner", &a.owner),
                    ("repo", a.repo.as_deref().unwrap_or("")),
                ],
            )
        })
        .collect();
    let denied: Vec<Vec<String>> = policy
        .denied_git
        .iter()
        .map(|d| {
            vec![
                d.host.clone(),
                d.owner.clone(),
                d.repo.clone().unwrap_or_else(|| "every repository".into()),
                d.reason.clone(),
            ]
        })
        .collect();
    let deny_actions: Vec<String> = policy
        .denied_git
        .iter()
        .map(|d| {
            removal(
                "undeny-git",
                &[
                    ("host", &d.host),
                    ("owner", &d.owner),
                    ("repo", d.repo.as_deref().unwrap_or("")),
                ],
            )
        })
        .collect();
    format!(
        "{}{}{add_allow}{}{}{add_deny}",
        section(
            "allowed-git",
            "Allowed git owners and released repositories",
            "Owners whose cargo git repositories are served without a prompt, and single repositories released from quarantine.",
            GIT_HELP
        ),
        table_with(
            &["host", "owner", "repo", "reason"],
            &allowed,
            &allow_actions
        ),
        section(
            "denied-git",
            "Denied git owners and repositories",
            "Refused whatever the allow-list says.",
            GIT_HELP
        ),
        table_with(&["host", "owner", "repo", "reason"], &denied, &deny_actions),
    )
}

/// The git repositories held in quarantine (#456), each with a Release
/// button: it adds the repository to the allow-list on its own.
#[mvl::total]
fn pending_git_section(
    held: &[crate::policy::git::GitRepo],
    controls: Option<&Controls>,
) -> String {
    let rows: Vec<Vec<String>> = held
        .iter()
        .map(|r| vec![r.host.clone(), r.owner.clone(), r.repo.clone()])
        .collect();
    let actions: Vec<String> = held
        .iter()
        .map(|r| {
            controls.map_or(String::new(), |c| {
                w::release_git_form(
                    c,
                    &[("host", &r.host), ("owner", &r.owner), ("repo", &r.repo)],
                )
            })
        })
        .collect();
    format!(
        "{}{}",
        section(
            "pending-git",
            "Git repositories in quarantine",
            "Asked for, not yet released: nothing of them is fetched. Release one repository, or allow its owner above.",
            GIT_HELP
        ),
        table_with(&["host", "owner", "repo"], &rows, &actions),
    )
}

/// A 200 HTML page.
#[mvl::total]
pub(super) fn html(status: u16, title: &str, body: &str) -> Response {
    let reason = if status == 200 { "OK" } else { "Refused" };
    let mut r = text(status, reason, &page(title, body));
    r.headers = vec![(
        "Content-Type".to_string(),
        "text/html; charset=utf-8".to_string(),
    )];
    r
}

/// What a finished change says: the file is ahead of git until it is
/// committed (ADR-0027).
#[mvl::total]
fn done_note(done: &str, ahead_of_git: bool) -> Option<String> {
    let done = Some(done).filter(|d| !d.is_empty())?;
    let tail = if ahead_of_git {
        " The policy file is now ahead of git: commit it."
    } else {
        ""
    };
    Some(format!("Done: {done}.{tail}"))
}

/// The rules page with a `notice`, as `status`: a refused write shows the
/// file as it is now.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn rules_response(
    a: &Admin,
    session: Option<&str>,
    notice: Option<&str>,
    status: u16,
) -> Response {
    let policy = a.policy.in_force();
    let controls = w::controls(a, session);
    let mut body = rules_html(&policy, controls.as_ref(), notice, a.scanner.as_deref());
    if let Some(git) = &a.git {
        body.push_str(&pending_git_section(
            &git.pending_held(&policy),
            controls.as_ref(),
        ));
    }
    html(status, "sluis: admin", &body)
}

/// The answer to `path` if it is an admin screen. `session` is the
/// browser's session cookie, which the forms' token is drawn from.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn answer(
    a: &Admin,
    path: &str,
    query: &str,
    now: i64,
    session: Option<&str>,
) -> Option<Response> {
    let arg = |k: &str| param(query, k).unwrap_or_default();
    match path {
        "/admin" => {
            let note = done_note(&arg("done"), true);
            Some(rules_response(a, session, note.as_deref(), 200))
        }
        "/admin/help" => Some(super::admin_help::help_response()),
        "/admin/explain" => {
            let (eco, package, version) = (arg("eco"), arg("package"), arg("version"));
            let mut body = format!(
                "<h1>explain</h1><p class=\"asof\"><a href=\"/admin\">admin</a></p>{}",
                explain_form(&eco, &package, &version)
            );
            if let Some(note) = done_note(&arg("done"), false) {
                body.push_str(&format!("<p><b>{}</b></p>", escape(&note)));
            }
            if !package.is_empty() && !version.is_empty() {
                let found = a.book.records().into_iter().find(|r| {
                    r.registry.name() == eco && r.package == package && r.version == version
                });
                match found {
                    Some(record) => {
                        let policy = a.policy.in_force();
                        let candidate = candidate_of(&record, &a.advisories);
                        let verdict = baseline::judge(&policy, &candidate, now);
                        let facts = baseline::VersionFacts::from(&candidate);
                        let rulings = baseline::rulings(&policy, &facts, None, now);
                        body.push_str(&explain_html(&record, &verdict, &rulings));
                        if let Some(session) = session {
                            body.push_str(&w::state_form(
                                session,
                                &eco,
                                &package,
                                &version,
                                record.state.name(),
                            ));
                        }
                        body.push_str(&format!(
                            "<p class=\"asof\">as of {} · <a href=\"/artifact?eco={}&amp;package={}&amp;version={}\">the record</a></p>",
                            format_rfc3339(now),
                            enc(&eco),
                            enc(&package),
                            enc(&version)
                        ));
                    }
                    None => {
                        body.push_str(
                            "<p>This server has no record of that version: it has not been asked for yet.</p>",
                        );
                        if let (Some(session), Some(_)) = (session, &a.fetcher) {
                            body.push_str(&w::fetch_form(session, &eco, &package, &version));
                        }
                    }
                }
            }
            Some(html(200, "sluis: explain", &body))
        }
        _ => super::enrolling::answer(a, path, query, now, session),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[mvl::partial]
    fn every_section_has_a_hint_and_an_info_panel() {
        let html = rules_html(&Policy::default(), None, None, None);
        for id in [
            "keys",
            "exclusions",
            "allowed-names",
            "allowed-sources",
            "internal",
            "kill-switch",
            "allowed-git",
            "denied-git",
        ] {
            assert!(html.contains(&format!("<h2 id=\"{id}\">")), "{id} heading");
            assert!(
                html.contains(&format!("<details class=\"help\" id=\"help-{id}\">")),
                "{id} panel"
            );
        }
        assert_eq!(html.matches("<details").count(), 8);
        assert_eq!(html.matches("<h2").count(), 8);
        assert!(!html.contains("<script"));
    }

    #[test]
    #[mvl::partial]
    fn the_kill_switch_panel_says_how_to_activate() {
        let html = rules_html(&Policy::default(), None, None, None);
        for needle in [
            "[[cut]]",
            "sluis server reload",
            "jurisdiction",
            "host",
            "registry",
        ] {
            assert!(html.contains(needle), "{needle}");
        }
    }
}
