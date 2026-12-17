//! Reviewing an SBOM against what the server knows (E10 story 3, #215): for
//! each component of a CycloneDX or SPDX document, whether it came through
//! sluis, its state, the advisories that applied when it was first fetched
//! and those that apply now, and how many users were served it.
//!
//! The client reads the SBOM, reads package URLs, asks the gate's data plane
//! per component (`GET /-/sluis/review?purls=…`, #268), and judges what came
//! back; this module holds both halves. The gate gathers the facts from the
//! book, the advisory data and its `downloads` table.

use crate::json::{self, Value};
use crate::logs::Log;
use crate::osv::Advisory;
use crate::policy::git::GitVerdict;
use crate::policy::{Policy, Severity};
use crate::record::{Record, State};
use crate::registry::{Registry, pypi};
use crate::time::format_rfc3339;
use std::collections::{HashMap, HashSet};

/// What a component's package URL names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A package of a registry sluis serves, by the name its records use.
    Package {
        registry: Registry,
        name: String,
        version: String,
    },
    /// A package of another type (`maven`, `deb`, …): not served by sluis.
    Other(String),
    /// Not a package URL this reads.
    Unreadable,
    /// A package from outside the registry that the policy's
    /// `[[allow_source]]` lists, so the server is not asked.
    Allowed { reason: String },
    /// A package fetched from a git repository (a `vcs_url` qualifier, or the
    /// `github` type), judged by its owner's git policy (ADR-0032).
    Git {
        repo: String,
        commit: String,
        judged: Option<GitJudged>,
    },
}

/// What the git policy says of a repository and its commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitJudged {
    Allowed(String),
    Denied(String),
    Unlisted,
    Unpinned,
}

/// The package URLs an SBOM lists: CycloneDX `components[].purl` (nested
/// components too), or SPDX `packages[].externalRefs[]` of type `purl`.
/// Components without one are left out.
#[mvl::partial]
pub fn purls(sbom: &[u8]) -> Result<Vec<String>, String> {
    let doc = json::parse(sbom).map_err(|e| format!("not JSON: {e:?}"))?;
    let mut out = Vec::new();
    if doc.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
        cyclonedx(doc.get("components"), &mut out);
    } else if doc.get("spdxVersion").is_some() {
        if let Some(Value::Array(packages)) = doc.get("packages") {
            for package in packages {
                let Some(Value::Array(refs)) = package.get("externalRefs") else {
                    continue;
                };
                for reference in refs {
                    let is_purl =
                        reference.get("referenceType").and_then(Value::as_str) == Some("purl");
                    let locator = reference.get("referenceLocator").and_then(Value::as_str);
                    if let (true, Some(purl)) = (is_purl, locator) {
                        out.push(purl.to_string());
                    }
                }
            }
        }
    } else {
        return Err(
            "neither a CycloneDX (`bomFormat`) nor an SPDX (`spdxVersion`) document".to_string(),
        );
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// The purls of CycloneDX `components`, and of the components nested in them.
#[mvl::partial]
fn cyclonedx(components: Option<&Value>, out: &mut Vec<String>) {
    let Some(Value::Array(components)) = components else {
        return;
    };
    for component in components {
        if let Some(purl) = component.get("purl").and_then(Value::as_str) {
            out.push(purl.to_string());
        }
        cyclonedx(component.get("components"), out);
    }
}

/// `%XX` escapes decoded; none for a malformed one.
#[mvl::partial]
pub fn decode(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((first, tail)) = rest.split_first() {
        if *first == b'%' {
            let hex = std::str::from_utf8(tail.get(..2)?).ok()?;
            bytes.push(u8::from_str_radix(hex, 16).ok()?);
            rest = tail.get(2..)?;
        } else {
            bytes.push(*first);
            rest = tail;
        }
    }
    String::from_utf8(bytes).ok()
}

/// What a package URL names (`pkg:TYPE/NAMESPACE/NAME@VERSION?…#…`), with
/// the name as sluis's records write it: cargo's lower-cased, an npm scope
/// with its `@`, PyPI's normalised, a Go module path whole.
#[mvl::partial]
pub fn target(purl: &str) -> Target {
    let Some(rest) = purl.strip_prefix("pkg:") else {
        return Target::Unreadable;
    };
    let rest = rest.split('#').next().unwrap_or("");
    let (rest, qualifiers) = rest.split_once('?').unwrap_or((rest, ""));
    if let Some(git) = git_target(rest, qualifiers) {
        return git;
    }
    let Some((kind, path)) = rest.split_once('/') else {
        return Target::Unreadable;
    };
    let Some((name, version)) = path.rsplit_once('@') else {
        return Target::Unreadable;
    };
    let (Some(name), Some(version)) = (decode(name), decode(version)) else {
        return Target::Unreadable;
    };
    if [name.is_empty(), version.is_empty()].contains(&true) {
        return Target::Unreadable;
    }
    let (registry, name) = match kind.to_ascii_lowercase().as_str() {
        "cargo" => (Registry::Cargo, Some(name.to_ascii_lowercase())),
        "npm" => (Registry::Npm, Some(name)),
        "pypi" => (Registry::Pypi, pypi::normalize(&name)),
        "golang" => (Registry::Go, Some(name)),
        other => return Target::Other(other.to_string()),
    };
    match name {
        Some(name) => Target::Package {
            registry,
            name,
            version: version.to_string(),
        },
        None => Target::Unreadable,
    }
}

/// The git repository and commit a package URL names: a `vcs_url=git+URL@COMMIT`
/// qualifier, or `pkg:github/OWNER/REPO@COMMIT`.
#[mvl::partial]
fn git_target(path: &str, qualifiers: &str) -> Option<Target> {
    let vcs = qualifiers
        .split('&')
        .find_map(|q| q.strip_prefix("vcs_url="))
        .and_then(decode);
    let (repo, commit) = match vcs {
        Some(url) if url.starts_with("git+") => {
            let (repo, commit) = url.rsplit_once('@')?;
            (repo.to_string(), commit.to_string())
        }
        _ => {
            let (owner_repo, commit) = path.strip_prefix("github/")?.rsplit_once('@')?;
            (
                format!("git+https://github.com/{owner_repo}"),
                commit.to_string(),
            )
        }
    };
    Some(Target::Git {
        repo,
        commit,
        judged: None,
    })
}

/// What the server's records say of a version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    /// The worst state among the version's records (blocked, recalled,
    /// quarantined, released).
    pub state: State,
    pub reason: String,
    /// Unix seconds, the earliest of its records.
    pub first_seen: i64,
    /// The advisory IDs its records noted when they were written.
    pub advisories_then: Vec<String>,
    /// How many records (files) it has: one for cargo and npm, one per file
    /// for PyPI and Go.
    pub files: usize,
}

/// The advisories that apply to a version now.
#[derive(Debug, Clone, PartialEq)]
pub enum Now {
    Checked(Vec<Advisory>),
    /// No current advisory data for its registry.
    Unavailable(String),
}

/// One component, with what was found about it.
#[derive(Debug, Clone, PartialEq)]
pub struct Assessment {
    pub purl: String,
    pub target: Target,
    /// `None`: no record, so it never came through this server.
    pub known: Option<Known>,
    /// `None` for a component that isn't a package of a registry sluis serves.
    pub now: Option<Now>,
    /// How many users were served it, from the proxies' uploaded logs.
    pub users: usize,
}

/// One thing to report about a component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule: &'static str,
    pub fails: bool,
    pub detail: String,
}

impl Finding {
    /// `fail`, `info` (a decision the policy already made: `allowed`) or
    /// `warn`: only a warning is counted as one.
    #[mvl::total]
    pub fn level(&self) -> &'static str {
        match (self.fails, self.rule == "allowed") {
            (true, _) => "fail",
            (false, true) => "info",
            (false, false) => "warn",
        }
    }
}

/// How bad a state is, for the worst of a version's records.
#[mvl::total]
pub fn rank(state: State) -> u8 {
    match state {
        State::Blocked => 4,
        State::Recalled => 3,
        State::Quarantined => 2,
        State::Released => 1,
    }
}

/// What an advisory is labelled with: its informational kind when it has one
/// (a notice names no severity, #410), else its severity.
#[mvl::total]
fn label(advisory: &Advisory) -> String {
    match (&advisory.informational, advisory.severity) {
        (Some(kind), _) => kind.clone(),
        (None, Some(s)) => format!("{s:?}").to_lowercase(),
        (None, None) => "severity unknown".to_string(),
    }
}

/// What to report about one component. Fails: not known to sluis,
/// recalled, blocked, or a malware advisory now. Warns: held, an advisory now
/// (new since its first fetch, or not), no advisory data, a package type sluis
/// doesn't serve.
#[mvl::partial]
pub fn findings(assessment: &Assessment) -> Vec<Finding> {
    let finding = |rule: &'static str, fails: bool, detail: String| Finding {
        rule,
        fails,
        detail,
    };
    if let Target::Allowed { reason } = &assessment.target {
        return vec![finding(
            "allowed",
            false,
            format!("a non-registry source, allowed by policy: {reason}"),
        )];
    }
    if let Target::Git {
        repo,
        commit,
        judged: Some(judged),
    } = &assessment.target
    {
        return vec![git_finding(repo, commit, judged)];
    }
    let Target::Package { registry, .. } = &assessment.target else {
        let detail = match &assessment.target {
            Target::Other(kind) => format!("a {kind} package: not a registry sluis serves"),
            _ => "not a package URL sluis reads".to_string(),
        };
        return vec![finding("not-checked", false, detail)];
    };
    let Some(known) = &assessment.known else {
        return vec![finding(
            "unknown",
            true,
            format!(
                "not known to the sluis server: it never came through it (resolve {} packages through sluis)",
                registry.name()
            ),
        )];
    };
    let mut out = Vec::new();
    match known.state {
        State::Blocked => out.push(finding("blocked", true, known.reason.clone())),
        State::Recalled => out.push(finding("recalled", true, known.reason.clone())),
        State::Quarantined => out.push(finding("held", false, known.reason.clone())),
        State::Released => {}
    }
    match &assessment.now {
        Some(Now::Checked(advisories)) => {
            for advisory in advisories {
                let malware = advisory.id.starts_with("MAL-");
                let severity = label(advisory);
                let new = if known.advisories_then.contains(&advisory.id) {
                    ""
                } else {
                    ", new since it was first fetched"
                };
                out.push(finding(
                    if malware { "malware" } else { "advisory" },
                    malware,
                    format!("{} ({severity}{new}): {}", advisory.id, advisory.summary),
                ));
            }
        }
        Some(Now::Unavailable(why)) => {
            out.push(finding(
                "not-checked",
                false,
                format!("advisories now: {why}"),
            ));
        }
        None => {}
    }
    out
}

/// What to report about a git component, from the git policy's verdict.
#[mvl::total]
fn git_finding(repo: &str, commit: &str, judged: &GitJudged) -> Finding {
    let at = format!("git `{repo}` at commit {commit}");
    let (rule, fails, detail) = match judged {
        GitJudged::Allowed(reason) => (
            "allowed",
            false,
            format!("{at}: owner allowed by policy: {reason}"),
        ),
        GitJudged::Denied(reason) => (
            "git-denied",
            true,
            format!("{at}: refused by policy: {reason}"),
        ),
        GitJudged::Unlisted => (
            "git-unlisted",
            true,
            format!("{at}: owner not on the git allow-list (sluis admin allow-git <owner>)"),
        ),
        GitJudged::Unpinned => (
            "git-unpinned",
            true,
            format!("{at}: not a full commit hash"),
        ),
    };
    Finding {
        rule,
        fails,
        detail,
    }
}

/// The answer for a reviewed SBOM: each component with its facts and
/// findings, and a summary.
#[mvl::partial]
pub fn answer(assessments: &[Assessment]) -> Value {
    let text = |s: &str| Value::String(s.to_string());
    let number = |n: usize| Value::Number(n as f64);
    let mut through = 0usize;
    let mut failures = 0usize;
    let mut warnings = 0usize;
    let mut components = Vec::new();
    for a in assessments {
        let found = findings(a);
        failures = failures.saturating_add(found.iter().filter(|f| f.fails).count());
        warnings = warnings.saturating_add(found.iter().filter(|f| f.level() == "warn").count());
        let mut fields = vec![("purl".to_string(), text(&a.purl))];
        if let Target::Package {
            registry,
            name,
            version,
        } = &a.target
        {
            fields.push(("registry".to_string(), text(registry.name())));
            fields.push(("name".to_string(), text(name)));
            fields.push(("version".to_string(), text(version)));
        }
        fields.push(("through_sluis".to_string(), Value::Bool(a.known.is_some())));
        if let Some(known) = &a.known {
            through = through.saturating_add(1);
            fields.push(("state".to_string(), text(known.state.name())));
            fields.push(("reason".to_string(), text(&known.reason)));
            fields.push((
                "first_seen".to_string(),
                text(&format_rfc3339(known.first_seen)),
            ));
            fields.push(("files".to_string(), number(known.files)));
            fields.push((
                "advisories_then".to_string(),
                Value::Array(known.advisories_then.iter().map(|id| text(id)).collect()),
            ));
        }
        match &a.now {
            Some(Now::Checked(advisories)) => fields.push((
                "advisories_now".to_string(),
                Value::Array(advisories.iter().map(|adv| text(&adv.id)).collect()),
            )),
            Some(Now::Unavailable(why)) => {
                fields.push(("advisories_now_unavailable".to_string(), text(why)));
            }
            None => {}
        }
        fields.push(("users".to_string(), number(a.users)));
        fields.push((
            "findings".to_string(),
            Value::Array(
                found
                    .iter()
                    .map(|f| {
                        Value::Object(vec![
                            ("rule".to_string(), text(f.rule)),
                            ("fails".to_string(), Value::Bool(f.fails)),
                            ("level".to_string(), text(f.level())),
                            ("detail".to_string(), text(&f.detail)),
                        ])
                    })
                    .collect(),
            ),
        ));
        components.push(Value::Object(fields));
    }
    Value::Object(vec![
        ("components".to_string(), Value::Array(components)),
        (
            "summary".to_string(),
            Value::Object(vec![
                ("components".to_string(), number(assessments.len())),
                ("through_sluis".to_string(), number(through)),
                ("failures".to_string(), number(failures)),
                ("warnings".to_string(), number(warnings)),
            ]),
        ),
    ])
}

/// The base of a package URL: without qualifiers and subpath, so a PyPI or Go
/// file's record (`…?file_name=…`) counts for its version.
#[mvl::total]
pub fn base_purl(purl: &str) -> &str {
    let purl = purl.split('#').next().unwrap_or(purl);
    purl.split('?').next().unwrap_or(purl)
}

/// `FAIL`, `info` or `warn`: how a finding of an answer starts its line.
#[mvl::partial]
fn line_level(finding: &Value) -> &'static str {
    let level = finding.get("level").and_then(Value::as_str);
    match (finding.get("fails"), level) {
        (Some(Value::Bool(true)), _) => "FAIL",
        (_, Some("info")) => "info",
        _ => "warn",
    }
}

/// The text report of a review answer ([`answer`]), as `sluis audit` writes
/// its own: one line per failure, one per warning or info unless `quiet`, and a
/// summary line (always when something fails).
#[mvl::partial]
pub fn text(answer: &Value, quiet: bool) -> String {
    let field = |v: &Value, name: &str| {
        v.get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let count = |name: &str| {
        answer
            .get("summary")
            .and_then(|s| s.get(name))
            .and_then(|n| match n {
                Value::Number(n) => Some(*n as u64),
                _ => None,
            })
            .unwrap_or(0)
    };
    let mut out = String::new();
    if let Some(Value::Array(components)) = answer.get("components") {
        for component in components {
            let subject = match field(component, "registry") {
                r if r.is_empty() => field(component, "purl"),
                r => format!(
                    "{r}:{}@{}",
                    field(component, "name"),
                    field(component, "version")
                ),
            };
            let Some(Value::Array(found)) = component.get("findings") else {
                continue;
            };
            for f in found {
                let level = line_level(f);
                if level == "FAIL" || !quiet {
                    out.push_str(&format!(
                        "{level} {subject} {}: {}\n",
                        field(f, "rule"),
                        field(f, "detail")
                    ));
                }
            }
        }
    }
    let head = format!(
        "sluis sbom: {} components · {} through sluis · ",
        count("components"),
        count("through_sluis")
    );
    match (count("failures"), count("warnings")) {
        (0, _) if quiet => {}
        (0, 0) => out.push_str(&format!("{head}ok\n")),
        (0, w) => out.push_str(&format!("{head}ok ({w} warnings)\n")),
        (f, _) => out.push_str(&format!("{head}FAILED ({f} findings)\n")),
    }
    out
}

/// Whether a review answer has a failing finding.
#[mvl::partial]
pub fn failed(answer: &Value) -> bool {
    !matches!(
        answer.get("summary").and_then(|s| s.get("failures")),
        Some(Value::Number(n)) if *n == 0.0
    )
}

/// Where the gate answers what it knows of package URLs (#268):
/// `{REVIEW_PATH}?purls=a,b`, each percent-encoded, at most [`MAX_PURLS`].
pub const REVIEW_PATH: &str = "/-/sluis/review";

/// The most package URLs one review request may ask about.
pub const MAX_PURLS: usize = 25;

/// `text` percent-encoded, so a package URL travels in a query value.
#[mvl::total]
pub fn encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// What the records of one version say together: the worst state (and its
/// reason), the earliest first-seen, and every advisory they noted. `None`
/// without records.
#[mvl::partial]
pub fn known(records: &[Record]) -> Option<Known> {
    let worst = records.iter().max_by_key(|r| rank(r.state))?;
    let mut advisories_then: Vec<String> = records
        .iter()
        .flat_map(|r| r.advisories.iter().cloned())
        .collect();
    advisories_then.sort();
    advisories_then.dedup();
    Some(Known {
        state: worst.state,
        reason: worst.reason.clone(),
        first_seen: records
            .iter()
            .map(|r| r.first_seen)
            .min()
            .unwrap_or(worst.first_seen),
        advisories_then,
        files: records.len(),
    })
}

/// Who was served each artifact, by its package URL, from the gate's
/// `downloads` table (no table, or one that can't be read, counts as
/// nothing served). A user is an enrolment, which outlives its renewed
/// certificates; else a certificate fingerprint; else, for a row from
/// before #472, the name it gave (ADR-0036).
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn served_users(downloads: Option<&Log>) -> HashMap<String, HashSet<String>> {
    let mut users: HashMap<String, HashSet<String>> = HashMap::new();
    let Some(Ok(events)) = downloads.map(|log| log.lines(0)) else {
        return users;
    };
    for doc in events {
        let field = |name: &str| doc.get(name).and_then(Value::as_str).map(str::to_string);
        let who = field("enrolment-id")
            .or_else(|| field("cert-fingerprint"))
            .or_else(|| field("who"));
        if let (Some(purl), Some(who)) = (field("purl"), who) {
            users.entry(purl).or_default().insert(who);
        }
    }
    users
}

/// What the gate says of one component: the facts of an [`Assessment`]
/// without the package URL.
#[mvl::partial]
pub fn facts_json(assessment: &Assessment) -> Value {
    let text = |s: &str| Value::String(s.to_string());
    let mut fields = Vec::new();
    if let Some(known) = &assessment.known {
        fields.push((
            "known".to_string(),
            Value::Object(vec![
                ("state".to_string(), text(known.state.name())),
                ("reason".to_string(), text(&known.reason)),
                (
                    "first_seen".to_string(),
                    Value::Number(known.first_seen as f64),
                ),
                (
                    "advisories_then".to_string(),
                    Value::Array(known.advisories_then.iter().map(|id| text(id)).collect()),
                ),
                ("files".to_string(), Value::Number(known.files as f64)),
            ]),
        ));
    }
    match &assessment.now {
        Some(Now::Checked(advisories)) => fields.push((
            "advisories_now".to_string(),
            Value::Array(
                advisories
                    .iter()
                    .map(|a| {
                        Value::Object(vec![
                            ("id".to_string(), text(&a.id)),
                            (
                                "severity".to_string(),
                                a.severity.map_or(Value::Null, |s| {
                                    text(&format!("{s:?}").to_lowercase())
                                }),
                            ),
                            ("summary".to_string(), text(&a.summary)),
                        ])
                    })
                    .collect(),
            ),
        )),
        Some(Now::Unavailable(why)) => {
            fields.push(("advisories_now_unavailable".to_string(), text(why)));
        }
        None => {}
    }
    fields.push(("users".to_string(), Value::Number(assessment.users as f64)));
    Value::Object(fields)
}

/// What the git policy says of a git component: its owner's verdict, and
/// whether the commit is pinned in full.
#[mvl::partial]
pub fn judge_git(repo: &str, commit: &str, policy: &Policy) -> GitJudged {
    match policy.git_verdict(repo) {
        GitVerdict::Deny { reason } => GitJudged::Denied(reason),
        GitVerdict::Quarantine => GitJudged::Unlisted,
        GitVerdict::Allow { .. } if !crate::audit::is_commit(commit) => GitJudged::Unpinned,
        GitVerdict::Allow { reason } => GitJudged::Allowed(reason),
    }
}

/// The reason of the `[[allow_source]]` entry that names this package, if
/// any. A purl carries no source, so the match is on the name.
#[mvl::partial]
pub fn allowed_reason(target: &Target, policy: &Policy) -> Option<String> {
    let Target::Package { registry, name, .. } = target else {
        return None;
    };
    policy
        .allowed_sources
        .iter()
        .find(|a| registry.same_package(&a.name, name))
        .map(|a| a.reason.clone())
}

/// What the gate's policy says of a component, in the answer's JSON
/// (#413): `{"allowed": REASON}` for a package an `[[allow_source]]` entry
/// names, `{"git": {"verdict": …, "reason": …}}` for a git component.
/// `None` for anything the policy has no say in.
#[mvl::partial]
pub fn policy_facts(target: &Target, policy: &Policy) -> Option<Value> {
    let text = |s: &str| Value::String(s.to_string());
    if let Some(reason) = allowed_reason(target, policy) {
        return Some(Value::Object(vec![("allowed".to_string(), text(&reason))]));
    }
    let Target::Git { repo, commit, .. } = target else {
        return None;
    };
    let (verdict, reason) = match judge_git(repo, commit, policy) {
        GitJudged::Allowed(r) => ("allowed", r),
        GitJudged::Denied(r) => ("denied", r),
        GitJudged::Unlisted => ("unlisted", String::new()),
        GitJudged::Unpinned => ("unpinned", String::new()),
    };
    Some(Value::Object(vec![(
        "git".to_string(),
        Value::Object(vec![
            ("verdict".to_string(), text(verdict)),
            ("reason".to_string(), text(&reason)),
        ]),
    )]))
}

/// `target` with what the gate's policy said of it ([`policy_facts`]).
#[mvl::partial]
fn judged_target(mut target: Target, facts: &Value) -> Target {
    let text = |v: &Value, name: &str| v.get(name).and_then(Value::as_str).map(str::to_string);
    if let Some(reason) = text(facts, "allowed") {
        return Target::Allowed { reason };
    }
    if let (Target::Git { judged, .. }, Some(git)) = (&mut target, facts.get("git")) {
        let reason = text(git, "reason").unwrap_or_default();
        *judged = match text(git, "verdict").as_deref() {
            Some("allowed") => Some(GitJudged::Allowed(reason)),
            Some("denied") => Some(GitJudged::Denied(reason)),
            Some("unlisted") => Some(GitJudged::Unlisted),
            Some("unpinned") => Some(GitJudged::Unpinned),
            _ => None,
        };
    }
    target
}

/// The [`Assessment`] of `purl` from the gate's answer for it ([`facts_json`]).
#[mvl::partial]
pub fn assessment(purl: &str, facts: &Value) -> Assessment {
    let text = |v: &Value, name: &str| v.get(name).and_then(Value::as_str).map(str::to_string);
    let number = |v: &Value, name: &str| match v.get(name) {
        Some(Value::Number(n)) => *n,
        _ => 0.0,
    };
    let known = facts.get("known").and_then(|k| {
        Some(Known {
            state: State::from_name(&text(k, "state")?)?,
            reason: text(k, "reason").unwrap_or_default(),
            first_seen: number(k, "first_seen") as i64,
            advisories_then: match k.get("advisories_then") {
                Some(Value::Array(ids)) => ids
                    .iter()
                    .filter_map(|id| id.as_str().map(str::to_string))
                    .collect(),
                _ => Vec::new(),
            },
            files: number(k, "files") as usize,
        })
    });
    let now = match (
        facts.get("advisories_now"),
        text(facts, "advisories_now_unavailable"),
    ) {
        (Some(Value::Array(list)), _) => Some(Now::Checked(
            list.iter()
                .filter_map(|a| {
                    Some(Advisory {
                        id: text(a, "id")?,
                        severity: match text(a, "severity").as_deref() {
                            Some("low") => Some(Severity::Low),
                            Some("medium") => Some(Severity::Medium),
                            Some("high") => Some(Severity::High),
                            Some("critical") => Some(Severity::Critical),
                            _ => None,
                        },
                        withdrawn: false,
                        informational: None,
                        summary: text(a, "summary").unwrap_or_default(),
                    })
                })
                .collect(),
        )),
        (_, Some(why)) => Some(Now::Unavailable(why)),
        _ => None,
    };
    let target = judged_target(target(purl), facts);
    Assessment {
        purl: purl.to_string(),
        target,
        known,
        now,
        users: number(facts, "users") as usize,
    }
}
