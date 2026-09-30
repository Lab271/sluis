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

pub mod baseline;
pub mod edit;
pub mod watch;

/// The lowest advisory severity that fails an audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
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
        let named = self.registry == registry && same_name(registry, &self.name, name);
        let in_range = self
            .versions
            .as_deref()
            .is_none_or(|range| crate::audit::ranges::matches(registry, range, version));
        ![named, in_range].contains(&false)
    }
}

/// Whether two names are the same package: cargo treats `-` and `_` as one
/// and ignores case; npm names are exact.
#[mvl::total]
pub fn same_name(registry: Registry, a: &str, b: &str) -> bool {
    match registry {
        Registry::Cargo => a
            .chars()
            .map(|c| {
                if c == '_' {
                    '-'
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .eq(b.chars().map(|c| {
                if c == '_' {
                    '-'
                } else {
                    c.to_ascii_lowercase()
                }
            })),
        Registry::Npm => a == b,
    }
}

/// A locked package that is allowed to come from outside the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedSource {
    pub name: String,
    /// The source as the lockfile records it.
    pub source: String,
    pub reason: String,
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
    pub exclusions: Vec<Exclusion>,
    pub allowed_sources: Vec<AllowedSource>,
}

impl Default for Policy {
    #[mvl::total]
    fn default() -> Self {
        Policy {
            delay_days: 3,
            cve_threshold: None,
            on_yanked: OnYanked::Warn,
            exclusions: Vec::new(),
            allowed_sources: Vec::new(),
        }
    }
}

/// Why a policy file was refused: the 1-based line and what is wrong there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    pub line: usize,
    pub what: String,
}

/// Read a policy file. The first problem is the error.
#[mvl::total]
pub fn parse(text: &str) -> Result<Policy, PolicyError> {
    let tables = toml::read(text).map_err(|e| err(e.line, e.what))?;
    let mut policy = Policy::default();
    for table in &tables {
        match table.name.as_str() {
            "" => top(table, &mut policy)?,
            "exclude" => policy.exclusions.push(exclusion(table)?),
            "allow_source" => policy.allowed_sources.push(allowed_source(table)?),
            other => return Err(err(table.line, format!("unknown table `{other}`"))),
        }
    }
    Ok(policy)
}

#[mvl::total]
fn err(line: usize, what: impl Into<String>) -> PolicyError {
    PolicyError {
        line,
        what: what.into(),
    }
}

#[mvl::total]
fn top(table: &Table, policy: &mut Policy) -> Result<(), PolicyError> {
    for field in &table.fields {
        match (field.key.as_str(), &field.value) {
            ("delay_days", Value::Int(days)) => {
                policy.delay_days = u32::try_from(*days)
                    .ok()
                    .filter(|d| *d <= 3650)
                    .ok_or_else(|| err(field.line, "delay_days must be 0 to 3650"))?;
            }
            ("cve_threshold", Value::Str(s)) => {
                policy.cve_threshold = Some(match s.as_str() {
                    "low" => Severity::Low,
                    "medium" => Severity::Medium,
                    "high" => Severity::High,
                    "critical" => Severity::Critical,
                    _ => {
                        return Err(err(
                            field.line,
                            "cve_threshold must be low, medium, high or critical",
                        ));
                    }
                });
            }
            ("on_yanked", Value::Str(s)) => {
                policy.on_yanked = match s.as_str() {
                    "warn" => OnYanked::Warn,
                    "fail" => OnYanked::Fail,
                    _ => return Err(err(field.line, "on_yanked must be warn or fail")),
                };
            }
            ("delay_days" | "cve_threshold" | "on_yanked", _) => {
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
    let registry = Registry::from_name(&registry_name)
        .ok_or_else(|| err(table.line, "registry must be `cargo` or `npm`"))?;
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
