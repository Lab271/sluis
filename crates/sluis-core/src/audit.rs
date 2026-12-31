//! The standalone audit (E2b): what `sluis audit` runs over a project's
//! locked dependencies, with no sluis server. Four checks, each producing
//! [`Finding`]s that explain themselves (package, version, rule, why, what to
//! do): non-registry sources, the policy's exclusion list, OSV advisories
//! ([`crate::osv`]) and publish age and hashes against the registries
//! ([`metadata`]).
//!
//! [`run`] is the only function that touches the network. It fails the whole
//! audit (an [`AuditError`], exit code 2) when a check can't be made: never
//! "no findings" for "couldn't ask".

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::model::{LockSource, LockfileEntry};
use crate::osv::{self, Endpoint, Verdict};
use crate::policy::git::GitVerdict;
use crate::policy::{Informational, Policy};
use crate::registry::Registry;

pub mod images;
pub mod lockfiles;
pub mod metadata;
pub mod ranges;
pub mod report;
pub mod server;

/// One thing found about a locked package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// A stable rule id: `source`, `excluded`, `dependency-confusion`,
    /// `typosquat`, `malware`, `advisory`, `delay`, `security-fix`, `hash`,
    /// `yanked`, `missing`, `no-lock-hash`, `no-publish-time`,
    /// `no-registry-hash`, `not-checked`; and, against a server, `blocked`,
    /// `recalled`, `held` and `unknown` (spec 003, Req 9; docs/audit-json.md).
    pub rule: &'static str,
    pub registry: Registry,
    pub name: String,
    pub version: String,
    /// Whether it fails the audit under the policy.
    pub fails: bool,
    /// What was found.
    pub detail: String,
    /// What to do about it.
    pub advice: String,
    /// The informational kind of an advisory that has one (`unmaintained`,
    /// `notice`, `unsound`): a notice, not a vulnerability (#410).
    pub kind: Option<String>,
}

/// Where advisories come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsvMode {
    /// Ask OSV (sends the dependency list to it).
    Online(Endpoint),
    /// Read the bulk data under this root (sends nothing).
    Offline(PathBuf),
}

/// What an audit needs besides the locked packages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub policy: Policy,
    pub origin: metadata::Origin,
    pub osv: OsvMode,
    /// Unix seconds: the audit's clock, passed in (ADR-0004).
    pub now: i64,
}

/// The rule of a locked version the registry lists a newer version for.
/// Reported in [`Report::newer`]: never a failure, never a warning.
pub const NEWER: &str = "newer-version";

/// The result of an audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub lockfiles: usize,
    /// Distinct registry, name and version.
    pub packages: usize,
    pub delay_days: u32,
    /// Sorted by package, version, registry and rule.
    pub findings: Vec<Finding>,
    /// Container images referenced without a digest: reported, not failed.
    pub images: Vec<images::ImageRef>,
    /// Locked versions the registry lists a newer version for (rule
    /// [`NEWER`]): reported, never a failure or a warning. Sorted, without
    /// repeats.
    pub newer: Vec<Finding>,
    /// The lockfiles that lock each package, by registry name, package and
    /// version, so a finding says where to look (#450). Empty until the
    /// caller fills it from [`lockfiles::locations`].
    pub locations: BTreeMap<(String, String, String), Vec<PathBuf>>,
}

impl Report {
    /// The report with `notes` among its findings, in order.
    #[mvl::total]
    pub fn with_notes(mut self, notes: Vec<Finding>) -> Report {
        self.findings.extend(notes);
        self.findings.sort_by(|a, b| {
            (&a.name, &a.version, a.registry.name(), a.rule).cmp(&(
                &b.name,
                &b.version,
                b.registry.name(),
                b.rule,
            ))
        });
        self.findings.dedup();
        self
    }

    /// The report of the informational advisories only (#410): of `kind`, or of
    /// any kind when `None`. What the audit found otherwise is left out.
    #[mvl::total]
    pub fn informational_only(mut self, kind: Option<&str>) -> Report {
        self.findings.retain(|f| {
            f.kind
                .as_deref()
                .is_some_and(|k| kind.is_none_or(|w| w == k))
        });
        self.images.clear();
        self
    }

    /// Whether any finding fails the audit.
    #[mvl::total]
    pub fn failed(&self) -> bool {
        self.findings.iter().any(|f| f.fails)
    }
}

/// Why the audit couldn't be run to the end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    Osv(osv::OsvError),
    Metadata(metadata::MetaError),
    /// Server mode: the server couldn't be asked, or its snapshot trusted.
    Server(server::ServerError),
}

/// Audit `locked` (from `lockfiles` lockfiles) under the options' policy.
#[mvl::partial]
pub fn run(
    locked: &[(Registry, LockfileEntry)],
    lockfiles: usize,
    options: &Options,
) -> Result<Report, AuditError> {
    let policy = &options.policy;
    let mut findings = local_findings(locked, policy);
    findings.extend(exclusions(locked, policy));
    // Internal packages are checked against their own registry's origin
    // only: asking the public registries or OSV about them would tell them
    // the internal names, and compare against whatever they have instead.
    let public: Vec<(Registry, LockfileEntry)> = locked
        .iter()
        .filter(|(registry, entry)| policy.internal_for(*registry, &entry.name).is_none())
        .cloned()
        .collect();
    let advisories = match &options.osv {
        OsvMode::Online(endpoint) => {
            osv::audit_online(endpoint, &public, policy.cve_threshold).map_err(AuditError::Osv)?
        }
        OsvMode::Offline(root) => {
            osv::db::audit(root, &public, policy.cve_threshold).map_err(AuditError::Osv)?
        }
    };
    let block = policy.informational == Informational::Block;
    findings.extend(advisories.iter().map(|f| advisory(f, block)));
    // Fixes are found only in the offline data: OSV's online batch query
    // answers what affects a version, not what it fixes, so online a fix
    // waits the full delay (#190).
    let fixes = match (&options.osv, policy.security_fixes) {
        (OsvMode::Offline(root), Some(_)) => {
            osv::db::fixes(root, &public).map_err(AuditError::Osv)?
        }
        _ => metadata::Fixes::new(),
    };
    let facts = metadata::check(&options.origin, &public, policy, &fixes, options.now)
        .map_err(AuditError::Metadata)?;
    let (newer, checked): (Vec<Finding>, Vec<Finding>) =
        facts.iter().map(fact).partition(|f| f.rule == NEWER);
    findings.extend(checked);
    let mut report = report(locked, lockfiles, policy, findings);
    report.newer = sorted(newer);
    Ok(report)
}

/// Findings in report order, without repeats: [`report`] does the same for
/// the findings that count.
#[mvl::total]
fn sorted(mut findings: Vec<Finding>) -> Vec<Finding> {
    findings.sort_by(|a, b| {
        (&a.name, &a.version, a.registry.name(), a.rule).cmp(&(
            &b.name,
            &b.version,
            b.registry.name(),
            b.rule,
        ))
    });
    findings.dedup();
    findings
}

/// What the lockfile and the local policy alone decide, for both modes:
/// non-registry sources, dependency confusion and look-alikes.
#[mvl::partial]
fn local_findings(locked: &[(Registry, LockfileEntry)], policy: &Policy) -> Vec<Finding> {
    let mut findings = sources(locked, policy);
    findings.extend(confusion(locked, policy));
    findings.extend(lookalikes(locked, policy));
    findings
}

/// The findings in report order, without repeats, and the package count.
#[mvl::partial]
fn report(
    locked: &[(Registry, LockfileEntry)],
    lockfiles: usize,
    policy: &Policy,
    mut findings: Vec<Finding>,
) -> Report {
    findings.sort_by(|a, b| {
        (&a.name, &a.version, a.registry.name(), a.rule).cmp(&(
            &b.name,
            &b.version,
            b.registry.name(),
            b.rule,
        ))
    });
    findings.dedup();
    let mut packages: Vec<(&str, &str, &str)> = locked
        .iter()
        .map(|(r, e)| (r.name(), e.name.as_str(), e.version.as_str()))
        .collect();
    packages.sort();
    packages.dedup();
    Report {
        lockfiles,
        packages: packages.len(),
        delay_days: policy.delay_days,
        findings,
        images: Vec::new(),
        newer: Vec::new(),
        locations: BTreeMap::new(),
    }
}

/// A package fetched from outside the registry fails unless the policy
/// allowlists that name and source, or (a git source) its repository's owner
/// is on the git allow-list and the lockfile pins a commit (ADR-0032).
#[mvl::total]
fn sources(locked: &[(Registry, LockfileEntry)], policy: &Policy) -> Vec<Finding> {
    let mut out = Vec::new();
    for (registry, entry) in locked {
        let LockSource::NonRegistry { source } = &entry.source else {
            continue;
        };
        let allowed = policy
            .allowed_sources
            .iter()
            .any(|a| registry.same_package(&a.name, &entry.name) && a.source == *source);
        if allowed {
            continue;
        }
        let (rule, detail, advice) = non_registry(source, policy);
        if rule.is_empty() {
            continue;
        }
        out.push(Finding {
            kind: None,
            rule,
            registry: *registry,
            name: entry.name.clone(),
            version: entry.version.clone(),
            fails: true,
            detail,
            advice,
        });
    }
    out
}

/// The rule, detail and advice for a non-registry `source`; an empty rule
/// means nothing to report.
#[mvl::total]
pub fn non_registry(source: &str, policy: &Policy) -> (&'static str, String, String) {
    if !source.starts_with("git+") {
        return (
            "source",
            format!("comes from `{source}`, not the registry, so no registry check applies"),
            "depend on the registry release, or add an [[allow_source]] entry with a reason to the policy".to_string(),
        );
    }
    let (repo, commit) = source.split_once('#').unwrap_or((source, ""));
    let repo = repo.split('?').next().unwrap_or("");
    let named = match commit.is_empty() {
        true => repo.to_string(),
        false => format!("{repo} at commit {commit}"),
    };
    match policy.git_verdict(source) {
        GitVerdict::Deny { reason } => (
            "git-denied",
            format!("comes from git `{named}`, which the policy refuses: {reason}"),
            "depend on a registry release, or remove the [[deny_git]] entry if it no longer applies".to_string(),
        ),
        GitVerdict::Quarantine => (
            "git-unlisted",
            format!("comes from git `{named}`, whose owner is not on the git allow-list, so sluis does not serve it"),
            "ask an administrator to run `sluis admin allow-git <owner>`, or add an [[allow_source]] entry with a reason".to_string(),
        ),
        GitVerdict::Allow { .. } if !is_commit(commit) => (
            "git-unpinned",
            format!("comes from git `{repo}` without a commit pin, so what it builds can change"),
            "pin the dependency to a commit (`rev = \"...\"`) and regenerate the lockfile".to_string(),
        ),
        GitVerdict::Allow { .. } => ("", String::new(), String::new()),
    }
}

/// Whether `text` is a full commit hash: 40 (sha-1) or 64 (sha-256) hex digits.
#[mvl::total]
pub fn is_commit(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.chars().all(|c| c.is_ascii_hexdigit())
}

/// Audit `locked` against a sluis server (E4-S10): what the server decided
/// about every locked version, plus the checks that need nothing but the
/// lockfile and the local policy (non-registry sources, dependency
/// confusion, look-alikes). The advisories, the delay and the exclusions are
/// the server's to judge: its answer includes them.
#[mvl::partial]
pub fn run_server(
    locked: &[(Registry, LockfileEntry)],
    lockfiles: usize,
    policy: &Policy,
    server: &server::Server,
    follower: &crate::snapshot::Follower,
) -> Result<Report, AuditError> {
    let mut findings = local_findings(locked, policy);
    findings.extend(server::check(server, follower, locked).map_err(AuditError::Server)?);
    Ok(report(locked, lockfiles, policy, findings))
}

/// A locked name in an internal namespace that the lockfile records
/// against another registry than its internal one fails: the lockfile was
/// resolved where an attacker can publish that name (spec 002, Req 4).
#[mvl::total]
fn confusion(locked: &[(Registry, LockfileEntry)], policy: &Policy) -> Vec<Finding> {
    let mut out = Vec::new();
    for (registry, entry) in locked {
        let Some(internal) = policy.internal_for(*registry, &entry.name) else {
            continue;
        };
        // `go.sum` records no URL, so there is no registry to compare.
        if *registry == Registry::Go {
            continue;
        }
        let LockSource::Registry { url } = &entry.source else {
            continue;
        };
        // cargo records `registry+URL` or `sparse+URL`.
        let bare = url.split_once('+').map_or(url.as_str(), |(_, u)| u);
        if crate::policy::origin_key(bare) != crate::policy::origin_key(&internal.origin) {
            out.push(Finding {
            kind: None,
                rule: "dependency-confusion",
                registry: *registry,
                name: entry.name.clone(),
                version: entry.version.clone(),
                fails: true,
                detail: format!(
                    "in the internal namespace {}, but locked from {url}, not the internal registry {}",
                    internal.namespace, internal.origin
                ),
                advice: "resolve it again against the internal registry (through sluis), and check what the public package did".to_string(),
            });
        }
    }
    out
}

/// A locked registry package whose name is within the policy's typosquat
/// distance of a popular one fails, unless the policy allows the name: the
/// gate holds it too (E4-S6).
#[mvl::partial]
fn lookalikes(locked: &[(Registry, LockfileEntry)], policy: &Policy) -> Vec<Finding> {
    let mut out = Vec::new();
    if policy.typosquat_distance == 0 {
        return out;
    }
    for (registry, entry) in locked {
        if !matches!(entry.source, LockSource::Registry { .. }) {
            continue;
        }
        let Some(near) = crate::typosquat::lookalike(*registry, &entry.name) else {
            continue;
        };
        let counts = [
            near.distance <= policy.typosquat_distance,
            !policy.name_allowed(*registry, &entry.name),
        ];
        if !counts.contains(&false) {
            out.push(Finding {
            kind: None,
                rule: "typosquat",
                registry: *registry,
                name: entry.name.clone(),
                version: entry.version.clone(),
                fails: true,
                detail: format!(
                    "looks like the popular {} ({} edit{} away)",
                    near.popular,
                    near.distance,
                    if near.distance == 1 { "" } else { "s" }
                ),
                advice: format!(
                    "check it is the package you meant, not {}; if it is, allow it with [[allow_name]] in the policy",
                    near.popular
                ),
            });
        }
    }
    out
}

/// A package on the policy's exclusion list fails.
#[mvl::total]
fn exclusions(locked: &[(Registry, LockfileEntry)], policy: &Policy) -> Vec<Finding> {
    let mut out = Vec::new();
    for (registry, entry) in locked {
        for excluded in &policy.exclusions {
            if excluded.covers(*registry, &entry.name, &entry.version) {
                out.push(Finding {
                    kind: None,
                    rule: "excluded",
                    registry: *registry,
                    name: entry.name.clone(),
                    version: entry.version.clone(),
                    fails: true,
                    detail: format!(
                        "on the exclusion list since {}: {}",
                        excluded.date, excluded.reason
                    ),
                    advice: "move to a version outside the excluded range, or remove the package"
                        .to_string(),
                });
            }
        }
    }
    out
}

#[mvl::total]
fn advisory(found: &osv::Finding, block_informational: bool) -> Finding {
    let a = &found.advisory;
    let malware = a.id.starts_with("MAL-");
    let severity = match (&a.informational, a.severity) {
        (Some(kind), _) => kind.clone(),
        (None, Some(s)) => format!("{s:?}").to_lowercase(),
        (None, None) => "severity unknown".to_string(),
    };
    Finding {
        rule: if malware { "malware" } else { "advisory" },
        registry: found.registry,
        name: found.name.clone(),
        version: found.version.clone(),
        fails: osv::enforce(found.verdict, a, block_informational) == Verdict::Fails,
        detail: if a.summary.is_empty() {
            format!("{} ({severity})", a.id)
        } else {
            format!("{} ({severity}): {}", a.id, a.summary)
        },
        kind: a.informational.clone(),
        advice: if malware {
            "remove it; anything that installed or ran it may be compromised".to_string()
        } else if a.informational.is_some() {
            "a notice, not a vulnerability: look for a maintained replacement".to_string()
        } else {
            "upgrade to a fixed version".to_string()
        },
    }
}

#[mvl::total]
fn fact(found: &metadata::MetaFinding) -> Finding {
    use metadata::Issue;
    let (rule, detail, advice) = match &found.issue {
        Issue::TooYoung {
            age_seconds,
            delay_days,
            fix: None,
            ..
        } => (
            "delay",
            format!(
                "published {}; the policy delay is {delay_days}d",
                age(*age_seconds)
            ),
            "pin the previous version, or wait until the delay has passed".to_string(),
        ),
        Issue::TooYoung {
            age_seconds,
            fix: Some((advisory, hours)),
            ..
        } => (
            "delay",
            format!(
                "published {}; it fixes {advisory}, so it waits {hours}h ([security_fixes])",
                age(*age_seconds)
            ),
            "wait until it has waited its hours, or pin the previous version".to_string(),
        ),
        Issue::ReleasedEarly { advisory, hours } => (
            "security-fix",
            format!(
                "younger than the delay, released after {hours}h: it fixes {advisory} ([security_fixes])"
            ),
            "nothing to do; it is a fix taken early by policy".to_string(),
        ),
        Issue::HashMismatch { locked, registry } => (
            "hash",
            format!("the lockfile has {locked} but the registry has {registry}"),
            "regenerate the lockfile from a trusted source: the lockfile was altered or the registry diverged".to_string(),
        ),
        Issue::GoneUpstream { yanked } => (
            "yanked",
            if *yanked {
                "yanked by its publisher".to_string()
            } else {
                "no longer in the registry".to_string()
            },
            "move to a version the registry still lists".to_string(),
        ),
        Issue::PackageMissing => (
            "missing",
            "the registry has no package by this name".to_string(),
            "check the name: a package the registry never heard of may be a substituted or private one".to_string(),
        ),
        Issue::UnhashedFormat(note) => (
            "no-lock-hash",
            format!("{note}; checked by name and version only"),
            "use a lockfile that records the registry's hash to have it cross-checked".to_string(),
        ),
        Issue::NoLockHash => (
            "no-lock-hash",
            "the lockfile records no hash for it, so nothing can be cross-checked".to_string(),
            "regenerate the lockfile from a trusted source".to_string(),
        ),
        Issue::NoPublishTime => (
            "no-publish-time",
            "the registry gives no publish time, so the delay can't be applied".to_string(),
            "none needed unless the delay matters for this package".to_string(),
        ),
        Issue::NoRegistryHash => (
            "no-registry-hash",
            "the registry gives no hash to compare the lockfile's with".to_string(),
            "none needed".to_string(),
        ),
        Issue::NotChecked { source } => (
            "not-checked",
            format!("from `{source}`, a registry this audit doesn't ask"),
            "audit it through the sluis that fronts that registry".to_string(),
        ),
        Issue::Newer { available } => (
            NEWER,
            // The detail is the version itself: what the report shows.
            available.clone(),
            "move to it when your requirements allow".to_string(),
        ),
    };
    Finding {
        kind: None,

        rule,
        registry: found.registry,
        name: found.name.clone(),
        version: found.version.clone(),
        fails: found.fails,
        detail,
        advice,
    }
}

/// How long ago as `45m ago`, `3h ago` or `2d ago`, rounded down; a negative
/// one (a publish time in the future) as `in the future`.
#[mvl::total]
fn age(seconds: i64) -> String {
    match seconds {
        s if s < 0 => "in the future".to_string(),
        s if s < 3600 => format!("{}m ago", s.div_euclid(60)),
        s if s < 86_400 => format!("{}h ago", s.div_euclid(3600)),
        s => format!("{}d ago", s.div_euclid(86_400)),
    }
}
