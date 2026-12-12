//! The policy file (E2b-S2, `docs/policy.md`): the delay, the exclusion list,
//! the CVE threshold and the allowlist for non-registry sources, kept in git
//! as `sluis-policy.toml`. `sluis audit` reads it standalone; the server's
//! baseline and exclusion list (E4-S1, E4-S3) reuse this format rather than
//! inventing a second one.
//!
//! Unknown tables and keys are errors, so a typo never silently disables a
//! rule. Version ranges are stored as written and checked for shape only; the
//! audit matches them (each ecosystem has its own range semantics).

use crate::registry::Registry;
use crate::toml::{self, Table, Value};
use git::{AllowedGit, DeniedGit, GitVerdict};

pub mod baseline;
pub mod edit;
pub mod git;
pub mod watch;

/// The lowest advisory severity that fails an audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// `[security_fixes]` (#190): a version an advisory names as its fix waits
/// `delay_hours`, not the delay, so the upgrade isn't stuck behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityFixes {
    pub delay_hours: u32,
    /// The least severity of an advisory the version fixes; one of unknown
    /// severity never qualifies.
    pub min_severity: Severity,
}

/// What the audit does with a locked version the registry has withdrawn
/// (cargo: yanked; npm: unpublished).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnYanked {
    /// Report it, and pass.
    Warn,
    /// Fail the audit.
    Fail,
}

/// What an informational advisory (`unmaintained`, `notice`) does. No `hold`:
/// a hold ends when its rule stops holding, and a notice never does (#410).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Informational {
    /// Report it, and pass.
    Warn,
    /// Block the version and fail the audit.
    Block,
}

/// A package (and optionally versions of it) that must not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exclusion {
    pub registry: Registry,
    pub name: String,
    /// The versions excluded, in the registry's own range syntax; `None` is
    /// every version.
    pub versions: Option<String>,
    pub reason: String,
    /// `YYYY-MM-DD`.
    pub date: String,
}

impl Exclusion {
    /// Whether this exclusion covers `version` of `name` in `registry`.
    #[mvl::total]
    pub fn covers(&self, registry: Registry, name: &str, version: &str) -> bool {
        let named = self.registry == registry && registry.same_package(&self.name, name);
        let in_range = self
            .versions
            .as_deref()
            .is_none_or(|range| crate::audit::ranges::matches(registry, range, version));
        ![named, in_range].contains(&false)
    }
}

/// An internal registry (spec 002, Req 20): the names in its namespace
/// resolve from it and never from the public registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Internal {
    pub registry: Registry,
    /// A cargo name prefix (`acme-`), or an npm scope (`@acme`).
    pub namespace: String,
    /// `https://host[:port]` (or `http://` for a registry on the server's
    /// own network), without a path.
    pub origin: String,
    /// Where it is, as the kill switch knows jurisdictions (`NL`, `EU`),
    /// if the policy says.
    pub jurisdiction: Option<String>,
}

/// What the kill switch cuts (spec 002, Req 8): new versions aren't fetched
/// from it, and what the mirror kept keeps resolving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CutOff {
    /// A registry's public upstream (its internal registries stay).
    Registry(Registry),
    /// Every origin on this host.
    Host(String),
    /// Every origin in this jurisdiction.
    Jurisdiction(String),
}

/// One `[[cut]]` table: what, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    pub what: CutOff,
    pub reason: String,
}

/// The jurisdiction of the public registries' hosts, as far as sluis knows.
#[mvl::total]
pub fn public_jurisdiction(host: &str) -> Option<&'static str> {
    match host {
        "index.crates.io" | "static.crates.io" | "crates.io" | "registry.npmjs.org" => Some("US"),
        _ => None,
    }
}

impl Internal {
    /// Whether `name` is in this namespace.
    #[mvl::total]
    pub fn owns(&self, registry: Registry, name: &str) -> bool {
        registry == self.registry && registry.namespace_holds(&self.namespace, name)
    }
}

/// A URL's origin as `scheme://host:port`, the port spelled out, so two
/// spellings of one origin compare equal; `None` if it isn't `http(s)://`.
#[mvl::total]
pub fn origin_key(url: &str) -> Option<String> {
    let (scheme, rest, port) = if let Some(rest) = url.strip_prefix("https://") {
        ("https", rest, 443)
    } else {
        ("http", url.strip_prefix("http://")?, 80)
    };
    let authority = rest.split('/').next().unwrap_or("");
    // A bracketed IPv6 host keeps its colons; a port follows the bracket.
    let (host, after) = match authority.strip_prefix('[') {
        Some(inner) => {
            let (host, after) = inner.split_once(']')?;
            (format!("[{host}]"), after.to_string())
        }
        None => match authority.split_once(':') {
            Some((host, p)) => (host.to_string(), format!(":{p}")),
            None => (authority.to_string(), String::new()),
        },
    };
    let port = match after.strip_prefix(':') {
        Some(p) => p.parse::<u16>().ok()?,
        None if after.is_empty() => port,
        None => return None,
    };
    (!host.is_empty()).then(|| format!("{scheme}://{}:{port}", host.to_ascii_lowercase()))
}

/// A name the typosquat score would hold, allowed with a reason: it looks
/// like a popular one and is what was meant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedName {
    pub registry: Registry,
    pub name: String,
    pub reason: String,
}

/// A locked package that is allowed to come from outside the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedSource {
    pub name: String,
    /// The source as the lockfile records it.
    pub source: String,
    pub reason: String,
}

/// Whether a kind of artifact is served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permit {
    Allow,
    Refuse,
}

/// What an audit enforces. `Policy::default()` is what applies with no file:
/// a 3-day delay, no exclusions, no allowlist, and CVEs and withdrawn versions warn only. An OSV
/// `MAL-` advisory always fails, whatever the policy says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub delay_days: u32,
    /// `None`: advisories are reported but never fail.
    pub cve_threshold: Option<Severity>,
    pub on_yanked: OnYanked,
    /// What an informational advisory (`unmaintained`, `notice`) does (#410).
    pub informational: Informational,
    pub exclusions: Vec<Exclusion>,
    pub allowed_sources: Vec<AllowedSource>,
    /// Internal registries and the namespaces they own.
    pub internal: Vec<Internal>,
    /// The kill switch.
    pub cuts: Vec<Cut>,
    /// How many edits from a popular name make a look-alike (0: none).
    pub typosquat_distance: u32,
    /// Whether an sdist, which builds from source on install, is served.
    pub sdists: Permit,
    /// Whether a wheel with `.pth` files, which run at interpreter start,
    /// is served.
    pub pth_files: Permit,
    /// Look-alikes that are what was meant.
    pub allowed_names: Vec<AllowedName>,
    /// `None`: a fix waits the full delay, like any version.
    pub security_fixes: Option<SecurityFixes>,
    /// Owners whose git repositories are served without a prompt.
    pub allowed_git: Vec<AllowedGit>,
    /// Owners or repositories that are refused.
    pub denied_git: Vec<DeniedGit>,
    /// Directories `sluis audit` leaves out, such as test fixtures (#445).
    pub audit_skips: Vec<AuditSkip>,
}

/// A directory under the audited root that holds lockfiles the audit
/// leaves out: test fixtures and spikes whose findings are the point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditSkip {
    /// Relative to the audited root, `/`-separated, no `..`.
    pub path: String,
    pub reason: String,
}

impl Policy {
    /// What the policy says of the git repository at `url` (ADR-0032).
    #[mvl::total]
    pub fn git_verdict(&self, url: &str) -> GitVerdict {
        git::verdict(&self.allowed_git, &self.denied_git, url)
    }

    /// The internal registry whose namespace `name` is in, if any.
    #[mvl::total]
    pub fn internal_for(&self, registry: Registry, name: &str) -> Option<&Internal> {
        self.internal.iter().find(|i| i.owns(registry, name))
    }

    /// Whether `name` is allowed as a look-alike.
    #[mvl::total]
    pub fn name_allowed(&self, registry: Registry, name: &str) -> bool {
        self.allowed_names
            .iter()
            .any(|a| a.registry == registry && registry.same_package(&a.name, name))
    }

    /// The cut that applies to fetching from `url` for `registry`, if any.
    /// `public` says whether `url` is the registry's public upstream.
    #[mvl::total]
    pub fn cut_for(&self, registry: Registry, url: &str, public: bool) -> Option<&Cut> {
        let key = origin_key(url)?;
        let host = key
            .split_once("://")
            .map(|(_, rest)| rest.rsplit_once(':').map_or(rest, |(h, _)| h))
            .unwrap_or("")
            .to_string();
        let jurisdiction = self
            .internal
            .iter()
            .find(|i| origin_key(&i.origin).as_deref() == Some(key.as_str()))
            .and_then(|i| i.jurisdiction.clone())
            .or_else(|| public_jurisdiction(&host).map(str::to_string));
        self.cuts.iter().find(|cut| match &cut.what {
            CutOff::Registry(r) => public && *r == registry,
            CutOff::Host(h) => h.eq_ignore_ascii_case(&host),
            CutOff::Jurisdiction(j) => jurisdiction
                .as_deref()
                .is_some_and(|mine| mine.eq_ignore_ascii_case(j)),
        })
    }
}

impl Default for Policy {
    #[mvl::total]
    fn default() -> Self {
        Policy {
            delay_days: 3,
            cve_threshold: None,
            on_yanked: OnYanked::Warn,
            informational: Informational::Warn,
            exclusions: Vec::new(),
            allowed_sources: Vec::new(),
            internal: Vec::new(),
            cuts: Vec::new(),
            typosquat_distance: 1,
            sdists: Permit::Allow,
            pth_files: Permit::Allow,
            allowed_names: Vec::new(),
            security_fixes: None,
            allowed_git: Vec::new(),
            denied_git: Vec::new(),
            audit_skips: Vec::new(),
        }
    }
}

/// Why a policy file was refused: the 1-based line and what is wrong there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    pub line: usize,
    pub what: String,
}

/// The tables written `[[name]]`, once per entry.
const LISTS: [&str; 8] = [
    "exclude",
    "allow_source",
    "allow_git",
    "deny_git",
    "internal",
    "cut",
    "allow_name",
    "audit_skip",
];

/// Read a policy file. The first problem is the error.
#[mvl::total]
pub fn parse(text: &str) -> Result<Policy, PolicyError> {
    let tables = toml::read(text).map_err(|e| err(e.line, e.what))?;
    let mut policy = Policy::default();
    for table in &tables {
        match (table.name.as_str(), table.array) {
            ("", _) => top(table, &mut policy)?,
            ("audit_skip", true) => policy.audit_skips.push(audit_skip(table)?),
            (name, true) if LISTS.contains(&name) => entry(name, table, &mut policy)?,
            ("security_fixes", false) => policy.security_fixes = Some(security_fixes(table)?),
            (name, false) if LISTS.contains(&name) => {
                return Err(err(
                    table.line,
                    format!("`{}` is a list: write [[{}]]", table.name, table.name),
                ));
            }
            ("security_fixes", true) => {
                return Err(err(
                    table.line,
                    "`security_fixes` is one table: write [security_fixes]",
                ));
            }
            (other, _) => return Err(err(table.line, format!("unknown table `{other}`"))),
        }
    }
    Ok(policy)
}

/// Add the `[[name]]` entry `table` to its list in `policy`.
#[mvl::total]
fn entry(name: &str, table: &toml::Table, policy: &mut Policy) -> Result<(), PolicyError> {
    match name {
        "exclude" => policy.exclusions.push(exclusion(table)?),
        "allow_source" => policy.allowed_sources.push(allowed_source(table)?),
        "allow_git" => policy.allowed_git.push(allowed_git(table)?),
        "deny_git" => policy.denied_git.push(denied_git(table)?),
        "internal" => policy.internal.push(internal(table)?),
        "cut" => policy.cuts.push(cut(table)?),
        _ => policy.allowed_names.push(allowed_name(table)?),
    }
    Ok(())
}

#[mvl::total]
fn err(line: usize, what: impl Into<String>) -> PolicyError {
    PolicyError {
        line,
        what: what.into(),
    }
}

/// `allow` or `refuse`, for `key`.
#[mvl::total]
fn permit(line: usize, key: &str, value: &str) -> Result<Permit, PolicyError> {
    match value {
        "allow" => Ok(Permit::Allow),
        "refuse" => Ok(Permit::Refuse),
        _ => Err(err(line, format!("{key} must be allow or refuse"))),
    }
}

/// `low`, `medium`, `high` or `critical`, for `key`.
#[mvl::total]
fn severity(line: usize, key: &str, value: &str) -> Result<Severity, PolicyError> {
    match value {
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        _ => Err(err(
            line,
            format!("{key} must be low, medium, high or critical"),
        )),
    }
}

/// `[security_fixes]`: `delay_hours` (default 24) and `min_severity`
/// (default `high`).
#[mvl::total]
fn security_fixes(table: &Table) -> Result<SecurityFixes, PolicyError> {
    check_keys(table, &["delay_hours", "min_severity"])?;
    let mut fixes = SecurityFixes {
        delay_hours: 24,
        min_severity: Severity::High,
    };
    for field in &table.fields {
        match (field.key.as_str(), &field.value) {
            ("delay_hours", Value::Int(hours)) => {
                fixes.delay_hours = u32::try_from(*hours)
                    .ok()
                    .filter(|h| *h <= 8760)
                    .ok_or_else(|| err(field.line, "delay_hours must be 0 to 8760"))?;
            }
            ("min_severity", Value::Str(s)) => {
                fixes.min_severity = severity(field.line, "min_severity", s)?;
            }
            (key, _) => return Err(err(field.line, format!("wrong type for `{key}`"))),
        }
    }
    Ok(fixes)
}

#[mvl::total]
fn distance(line: usize, d: i64) -> Result<u32, PolicyError> {
    u32::try_from(d)
        .ok()
        .filter(|d| *d <= crate::typosquat::MAX_DISTANCE)
        .ok_or_else(|| err(line, "typosquat_distance must be 0, 1 or 2"))
}

#[mvl::total]
fn delay(line: usize, days: i64) -> Result<u32, PolicyError> {
    u32::try_from(days)
        .ok()
        .filter(|d| *d <= 3650)
        .ok_or_else(|| err(line, "delay_days must be 0 to 3650"))
}

/// `on_yanked` (`warn` or `fail`) and `informational` (`warn` or `block`).
#[mvl::total]
fn choice(policy: &mut Policy, key: &str, line: usize, value: &str) -> Result<(), PolicyError> {
    match (key, value) {
        ("on_yanked", "warn") => policy.on_yanked = OnYanked::Warn,
        ("on_yanked", "fail") => policy.on_yanked = OnYanked::Fail,
        ("informational", "warn") => policy.informational = Informational::Warn,
        ("informational", "block") => policy.informational = Informational::Block,
        ("on_yanked", _) => return Err(err(line, "on_yanked must be warn or fail")),
        _ => return Err(err(line, "informational must be warn or block")),
    }
    Ok(())
}

#[mvl::total]
fn top(table: &Table, policy: &mut Policy) -> Result<(), PolicyError> {
    for field in &table.fields {
        match (field.key.as_str(), &field.value) {
            ("delay_days", Value::Int(days)) => policy.delay_days = delay(field.line, *days)?,
            ("cve_threshold", Value::Str(s)) => {
                policy.cve_threshold = Some(severity(field.line, "cve_threshold", s)?);
            }
            ("typosquat_distance", Value::Int(d)) => {
                policy.typosquat_distance = distance(field.line, *d)?;
            }
            ("sdists", Value::Str(s)) => policy.sdists = permit(field.line, "sdists", s)?,
            ("pth_files", Value::Str(s)) => {
                policy.pth_files = permit(field.line, "pth_files", s)?;
            }
            ("on_yanked" | "informational", Value::Str(s)) => {
                choice(policy, field.key.as_str(), field.line, s)?;
            }
            (
                "delay_days" | "cve_threshold" | "on_yanked" | "informational"
                | "typosquat_distance" | "sdists" | "pth_files",
                _,
            ) => {
                return Err(err(field.line, format!("wrong type for `{}`", field.key)));
            }
            (key, _) => return Err(err(field.line, format!("unknown key `{key}`"))),
        }
    }
    Ok(())
}

#[mvl::total]
fn exclusion(table: &Table) -> Result<Exclusion, PolicyError> {
    check_keys(table, &["registry", "name", "versions", "reason", "date"])?;
    let registry_name = string(table, "registry")?;
    let registry = Registry::from_name(&registry_name).ok_or_else(|| {
        err(
            table.line,
            format!("registry must be {}", Registry::names()),
        )
    })?;
    let versions = optional_string(table, "versions")?;
    if let Some(range) = versions.as_ref().filter(|r| !valid_range(registry, r)) {
        return Err(err(
            table.line,
            format!("`{range}` is not a {} version range", registry.name()),
        ));
    }
    let date = match table.fields.iter().find(|f| f.key == "date") {
        Some(f) => match &f.value {
            Value::Date(d) => d.clone(),
            _ => return Err(err(f.line, "date must be a date, YYYY-MM-DD")),
        },
        None => return Err(err(table.line, "missing `date`")),
    };
    Ok(Exclusion {
        registry,
        name: string(table, "name")?,
        versions,
        reason: string(table, "reason")?,
        date,
    })
}

#[mvl::total]
fn allowed_source(table: &Table) -> Result<AllowedSource, PolicyError> {
    check_keys(table, &["name", "source", "reason"])?;
    Ok(AllowedSource {
        name: string(table, "name")?,
        source: string(table, "source")?,
        reason: string(table, "reason")?,
    })
}

/// `host` as written (default github.com), lower case; a host is a bare name.
#[mvl::total]
fn git_host(table: &Table) -> Result<String, PolicyError> {
    let host = optional_string(table, "host")?
        .unwrap_or_else(|| "github.com".to_string())
        .to_ascii_lowercase();
    if host.contains(['/', '@', ':', ' ']) {
        return Err(err(table.line, "host is a bare name such as github.com"));
    }
    Ok(host)
}

/// A repository owner or name: one path segment, kept lower case.
#[mvl::total]
fn git_name(table: &Table, key: &str) -> Result<String, PolicyError> {
    let name = string(table, key)?.to_ascii_lowercase();
    if name.contains(['/', '@', ':', ' ']) || name.starts_with('.') {
        return Err(err(
            table.line,
            format!("`{key}` is a single name, no slash"),
        ));
    }
    Ok(name)
}

#[mvl::total]
fn allowed_git(table: &Table) -> Result<AllowedGit, PolicyError> {
    check_keys(table, &["host", "owner", "repo", "reason"])?;
    let repo = match optional_string(table, "repo")? {
        Some(_) => Some(
            git_name(table, "repo")?
                .trim_end_matches(".git")
                .to_string(),
        ),
        None => None,
    };
    Ok(AllowedGit {
        host: git_host(table)?,
        owner: git_name(table, "owner")?,
        repo,
        reason: string(table, "reason")?,
    })
}

#[mvl::total]
fn denied_git(table: &Table) -> Result<DeniedGit, PolicyError> {
    check_keys(table, &["host", "owner", "repo", "reason"])?;
    let repo = match optional_string(table, "repo")? {
        Some(_) => Some(
            git_name(table, "repo")?
                .trim_end_matches(".git")
                .to_string(),
        ),
        None => None,
    };
    Ok(DeniedGit {
        host: git_host(table)?,
        owner: git_name(table, "owner")?,
        repo,
        reason: string(table, "reason")?,
    })
}

#[mvl::total]
fn audit_skip(table: &Table) -> Result<AuditSkip, PolicyError> {
    check_keys(table, &["path", "reason"])?;
    let path = string(table, "path")?;
    let path = path.trim_matches('/').to_string();
    if path.split('/').any(|part| matches!(part, "" | "." | "..")) {
        return Err(err(
            table.line,
            "`path` must be a directory under the audited root, like tests/fixtures",
        ));
    }
    Ok(AuditSkip {
        path,
        reason: string(table, "reason")?,
    })
}

#[mvl::total]
fn internal(table: &Table) -> Result<Internal, PolicyError> {
    check_keys(table, &["registry", "namespace", "origin", "jurisdiction"])?;
    let registry_name = string(table, "registry")?;
    let registry = Registry::from_name(&registry_name).ok_or_else(|| {
        err(
            table.line,
            format!("registry must be {}", Registry::names()),
        )
    })?;
    let namespace = string(table, "namespace")?;
    if !registry.namespace_is_valid(&namespace) {
        return Err(err(
            table.line,
            "an npm namespace is a scope (`@acme`), a cargo namespace a name prefix (`acme-`)",
        ));
    }
    let origin = string(table, "origin")?;
    let bare = origin
        .split_once("://")
        .is_some_and(|(_, rest)| !rest.trim_end_matches('/').contains('/'));
    if ![origin_key(&origin).is_some(), bare].contains(&false) {
        Ok(Internal {
            registry,
            namespace,
            origin: origin.trim_end_matches('/').to_string(),
            jurisdiction: optional_string(table, "jurisdiction")?,
        })
    } else {
        Err(err(
            table.line,
            "origin must be https://host[:port] or http://host[:port], without a path",
        ))
    }
}

#[mvl::total]
fn allowed_name(table: &Table) -> Result<AllowedName, PolicyError> {
    check_keys(table, &["registry", "name", "reason"])?;
    let registry_name = string(table, "registry")?;
    Ok(AllowedName {
        registry: Registry::from_name(&registry_name).ok_or_else(|| {
            err(
                table.line,
                format!("registry must be {}", Registry::names()),
            )
        })?,
        name: string(table, "name")?,
        reason: string(table, "reason")?,
    })
}

#[mvl::total]
fn cut(table: &Table) -> Result<Cut, PolicyError> {
    check_keys(table, &["registry", "host", "jurisdiction", "reason"])?;
    let registry = optional_string(table, "registry")?;
    let host = optional_string(table, "host")?;
    let jurisdiction = optional_string(table, "jurisdiction")?;
    let what = match (registry, host, jurisdiction) {
        (Some(name), None, None) => {
            CutOff::Registry(Registry::from_name(&name).ok_or_else(|| {
                err(
                    table.line,
                    format!("registry must be {}", Registry::names()),
                )
            })?)
        }
        (None, Some(host), None) => CutOff::Host(host),
        (None, None, Some(j)) => CutOff::Jurisdiction(j),
        _ => {
            return Err(err(
                table.line,
                "a cut names one of `registry`, `host` or `jurisdiction`",
            ));
        }
    };
    Ok(Cut {
        what,
        reason: string(table, "reason")?,
    })
}

/// Every key of `table` is one of `known`.
#[mvl::total]
fn check_keys(table: &Table, known: &[&str]) -> Result<(), PolicyError> {
    match table
        .fields
        .iter()
        .find(|f| !known.contains(&f.key.as_str()))
    {
        Some(f) => Err(err(f.line, format!("unknown key `{}`", f.key))),
        None => Ok(()),
    }
}

/// A string field that may be absent.
#[mvl::total]
fn optional_string(table: &Table, key: &str) -> Result<Option<String>, PolicyError> {
    match table.fields.iter().find(|f| f.key == key) {
        Some(f) => match &f.value {
            Value::Str(s) if !s.is_empty() => Ok(Some(s.clone())),
            _ => Err(err(f.line, format!("`{key}` must be a non-empty string"))),
        },
        None => Ok(None),
    }
}

/// A string field that must be there.
#[mvl::total]
fn string(table: &Table, key: &str) -> Result<String, PolicyError> {
    optional_string(table, key)?.ok_or_else(|| err(table.line, format!("missing `{key}`")))
}

/// Whether `range` is a version range in the registry's own syntax, as the
/// audit will read it.
#[mvl::total]
fn valid_range(registry: Registry, range: &str) -> bool {
    crate::audit::ranges::readable(registry, range)
}
