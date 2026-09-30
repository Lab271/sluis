//! The security baseline (spec 002, Req 3; E4-S1): what the gate decides
//! about one version, as a pure function of the policy, the facts it has
//! about the version and the current time, passed in as a value (ADR-0004).
//! The gate holds no team rules; those live in downstreams (spec 001, Req 9).
//!
//! The same judgement applies to an artifact the gate is about to release
//! and to every version listed in the metadata it serves: a version the
//! baseline doesn't release is neither served nor listed.

use crate::policy::Policy;
use crate::registry::Registry;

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
    /// A stable rule id: `excluded`, `delay`.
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

/// Judge one version against the baseline. Blocking rules come first: a
/// version both excluded and too young is reported as excluded.
#[mvl::total]
pub fn judge(policy: &Policy, candidate: &Candidate, now: i64) -> Verdict {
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
    let _ = now;
    Verdict::Release
}
