//! The security baseline (spec 002, Req 3; E4-S1): what the gate decides
//! about one version, as a pure function of the policy, the facts it has
//! about the version and the current time, passed in as a value (ADR-0004).
//! The gate holds no team rules; those live in downstreams (spec 001, Req 9).
//!
//! The same judgement applies to an artifact the gate is about to release
//! and to every version listed in the metadata it serves: a version the
//! baseline doesn't release is neither served nor listed.

// Imported under another name: the totality check counts a call to a
// function named `judge` from `judge` as recursion.
use crate::model::InstallCode;
use crate::osv::{Advisory, Verdict as AdvisoryVerdict, judge as advisory_verdict};
use crate::policy::{Permit, Policy, origin_key};
use crate::registry::Registry;
use crate::time::format_rfc3339;
use crate::typosquat::Lookalike;

/// One version, and what the gate knows about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub registry: Registry,
    pub package: String,
    pub version: String,
    /// Unix seconds, when the registry says it was published.
    pub published_at: Option<i64>,
    /// Unix seconds, when the gate first saw it.
    pub first_seen: Option<i64>,
    /// The URL it (or the metadata listing it) was fetched from, where
    /// layer 1 says.
    pub origin: Option<String>,
    /// What OSV says about it.
    pub advisories: Advisories,
    /// The popular name its name is close to, if any.
    pub lookalike: Option<Lookalike>,
    /// The code it runs on install, for one artifact; nothing known when
    /// judging a version from metadata.
    pub install_code: InstallCode,
}

/// What is known of a version's advisories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Advisories {
    /// Checked against current data: these affect it (none withdrawn).
    Checked(Vec<Advisory>),
    /// Couldn't be checked, and must be before it is released: why not.
    Unavailable(String),
    /// Not asked: listing a version in metadata doesn't wait for them.
    NotChecked,
}

/// What the baseline decides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Release,
    /// Not yet: kept in quarantine, and released when the rule no longer
    /// holds it, without an administrator.
    Hold(Held),
    /// Refused by policy: kept, never served, until the policy changes.
    Block(Held),
}

/// Why a version isn't released.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// A stable rule id: `dependency-confusion`, `excluded`, `malware`,
    /// `advisory`, `advisories` (couldn't be checked), `typosquat`, `delay`.
    pub rule: &'static str,
    /// Why, in words, for the refusal and the record.
    pub reason: String,
}

impl Verdict {
    /// Whether the version is released.
    #[mvl::total]
    pub fn released(&self) -> bool {
        matches!(self, Verdict::Release)
    }
}

/// Where the delay counts from, and why: the publish time the registry gives,
/// else when the gate first saw the version, else `now`.
#[mvl::total]
fn delay_start(candidate: &Candidate, now: i64) -> (i64, &'static str) {
    match (candidate.published_at, candidate.first_seen) {
        (Some(published), _) => (published, "published"),
        (None, Some(seen)) => (seen, "first seen by this sluis server"),
        (None, None) => (now, "first seen by this sluis server"),
    }
}

/// The instant the delay stops holding `candidate` (unix seconds): what a
/// cached view of it is good until.
#[mvl::total]
pub fn delay_until(policy: &Policy, candidate: &Candidate, now: i64) -> i64 {
    let delay = i64::from(policy.delay_days).saturating_mul(86_400);
    delay_start(candidate, now).0.saturating_add(delay)
}

/// Judge one version against the baseline. Blocking rules come first: a
/// version both excluded and too young is reported as excluded.
///
/// The delay (spec 002, Req 4) counts from the publish time the registry
/// gives, else from when the gate first saw the version (at or after the
/// publish time, so at least as strict), else from `now`.
#[mvl::total]
pub fn judge(policy: &Policy, candidate: &Candidate, now: i64) -> Verdict {
    // A name in an internal namespace only ever comes from its internal
    // registry (spec 002, Req 4 and 20). Layer 1 routes it there; this
    // catches anything that arrived another way.
    if let Some(internal) = policy.internal_for(candidate.registry, &candidate.package) {
        if let Some(url) = &candidate.origin {
            if origin_key(url) != origin_key(&internal.origin) {
                return Verdict::Block(Held {
                    rule: "dependency-confusion",
                    reason: format!(
                        "{} is in the internal namespace {}, but came from {url}, not the internal registry {}",
                        candidate.package, internal.namespace, internal.origin
                    ),
                });
            }
        }
    }
    if let Some(excluded) = policy
        .exclusions
        .iter()
        .find(|e| e.covers(candidate.registry, &candidate.package, &candidate.version))
    {
        return Verdict::Block(Held {
            rule: "excluded",
            reason: format!(
                "on the exclusion list since {}: {}",
                excluded.date, excluded.reason
            ),
        });
    }
    match &candidate.advisories {
        Advisories::Checked(found) => {
            // Malware first: it is the one that must never be missed.
            let mut failing: Vec<&Advisory> = found
                .iter()
                .filter(|a| advisory_verdict(a, policy.cve_threshold) == AdvisoryVerdict::Fails)
                .collect();
            failing.sort_by_key(|a| (!a.id.starts_with("MAL-"), a.id.clone()));
            if let Some(advisory) = failing.first() {
                let malware = advisory.id.starts_with("MAL-");
                let severity = match advisory.severity {
                    Some(s) => format!("{s:?}").to_lowercase(),
                    None => "severity unknown".to_string(),
                };
                return Verdict::Block(Held {
                    rule: if malware { "malware" } else { "advisory" },
                    reason: format!(
                        "OSV advisory {} ({}): {}",
                        advisory.id,
                        if malware {
                            "malware"
                        } else {
                            severity.as_str()
                        },
                        advisory.summary
                    ),
                });
            }
        }
        Advisories::Unavailable(why) => {
            return Verdict::Hold(Held {
                rule: "advisories",
                reason: format!("its advisories can't be checked: {why}"),
            });
        }
        Advisories::NotChecked => {}
    }
    if let (true, Permit::Refuse) = (candidate.install_code.build, policy.sdists) {
        return Verdict::Block(Held {
            rule: "install-code",
            reason: "it builds from source on install, and the policy refuses sdists (sdists = \"refuse\"): use a wheel".to_string(),
        });
    }
    if let (false, Permit::Refuse) = (candidate.install_code.startup.is_empty(), policy.pth_files) {
        return Verdict::Block(Held {
            rule: "install-code",
            reason: format!(
                "it runs code at interpreter start ({}), and the policy refuses .pth files (pth_files = \"refuse\")",
                candidate.install_code.startup.join(", ")
            ),
        });
    }
    if let Some(lookalike) = &candidate.lookalike {
        let near = [
            lookalike.distance <= policy.typosquat_distance,
            !policy.name_allowed(candidate.registry, &candidate.package),
        ];
        if !near.contains(&false) {
            return Verdict::Hold(Held {
                rule: "typosquat",
                reason: format!(
                    "{} looks like the popular {} ({} edit{} away); if it is what you meant, allow it with [[allow_name]] in the policy",
                    candidate.package,
                    lookalike.popular,
                    lookalike.distance,
                    if lookalike.distance == 1 { "" } else { "s" }
                ),
            });
        }
    }
    let (since, basis) = delay_start(candidate, now);
    let until = delay_until(policy, candidate, now);
    if now < until {
        return Verdict::Hold(Held {
            rule: "delay",
            reason: format!(
                "{basis} {}, younger than the {}-day delay; it is released from {}",
                format_rfc3339(since),
                policy.delay_days,
                format_rfc3339(until)
            ),
        });
    }
    Verdict::Release
}
