//! The security baseline (spec 002, Req 3; E4-S1): what the gate decides
//! about one version, as a pure function of the policy, the facts it has
//! about the version and the current time, passed in as a value (ADR-0004).
//! The gate holds no team rules; those live in downstreams (spec 001, Req 9).
//!
//! The same judgement applies to an artifact the gate is about to release
//! and to every version listed in the metadata it serves: a version the
//! baseline doesn't release is neither served nor listed.
//!
//! The baseline is a list of rules ([`RULES`], #204): each takes the facts of
//! a version (and of its previous version, where known) and returns a
//! [`Ruling`] with its reason, or nothing. A new rule is one function and one
//! entry in the list.

// Imported under another name: the totality check counts a call to a
// function named `judge` from `judge` as recursion.
use crate::model::InstallCode;
use crate::osv::{Advisory, Verdict as AdvisoryVerdict, enforce, judge as advisory_verdict};
use crate::policy::Informational;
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
    /// The advisories (none withdrawn) that name this very version as their
    /// fix: with `[security_fixes]`, it may wait less than the delay (#190).
    pub fixes: Vec<Advisory>,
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
    /// `advisory`, `advisories` (couldn't be checked), `install-code`,
    /// `typosquat`, `delay`; and `security-fix` for the note on a fix
    /// released before the delay. Records keep it in their reason; rescan and
    /// the metadata views act on it ([`Held::recalls`], [`Held::is_delay`]).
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

impl Held {
    /// Whether a rule that also recalls a version already released (E4-S6):
    /// an advisory, malware, or an exclusion added after the release.
    #[mvl::total]
    pub fn recalls(&self) -> bool {
        matches!(self.rule, "malware" | "advisory" | "excluded")
    }

    /// Whether only the delay holds it, so it is released at a known instant.
    /// Tied to the one [`delay`] rule: a second rule ruling
    /// [`Ruling::HoldUntil`] would need its instant carried on [`Verdict`].
    #[mvl::total]
    pub fn is_delay(&self) -> bool {
        self.rule == "delay"
    }
}

/// The rule behind a reason the baseline wrote, read back off a record
/// (its reason without [`crate::record::BY_POLICY`]). A record keeps a
/// rule in its reason ([`Held::rule`]), so this knows each rule by the
/// words it is given; `None` for a reason no rule wrote, such as an
/// administrator's or a failed check's. `baseline_rules_are_known_by_their_reasons`
/// in `tests/unit/baseline.rs` runs every rule through this, so reworded
/// reasons fail the build instead of miscounting.
#[mvl::total]
pub fn rule_of_reason(reason: &str) -> Option<&'static str> {
    const OPENING: [(&str, &str); 4] = [
        ("on the exclusion list since ", "excluded"),
        ("its advisories can", "advisories"),
        ("it builds from source on install, ", "install-code"),
        ("it runs code at interpreter start (", "install-code"),
    ];
    const WITHIN: [(&str, &str); 3] = [
        (" looks like the popular ", "typosquat"),
        (", younger than ", "delay"),
        (" is in the internal namespace ", "dependency-confusion"),
    ];
    if let Some((_, rule)) = OPENING.iter().find(|(words, _)| reason.starts_with(words)) {
        return Some(rule);
    }
    if let Some((_, rule)) = WITHIN.iter().find(|(words, _)| reason.contains(words)) {
        return Some(rule);
    }
    if reason.starts_with("OSV advisory ") {
        if reason.contains("(malware): ") {
            return Some("malware");
        }
        return Some("advisory");
    }
    None
}

/// Everything the rules may read about one version. Each registry's adapter
/// fills what its metadata says; a fact it doesn't know stays `None` or
/// empty, and a rule over it then doesn't apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionFacts {
    pub registry: Registry,
    pub package: String,
    pub version: String,
    /// Unix seconds, when the registry says it was published.
    pub published_at: Option<i64>,
    /// Unix seconds, when the gate first saw it.
    pub first_seen: Option<i64>,
    /// The URL it (or the metadata listing it) was fetched from.
    pub origin: Option<String>,
    pub advisories: Advisories,
    /// The advisories that name this very version as their fix.
    pub fixes: Vec<Advisory>,
    pub lookalike: Option<Lookalike>,
    pub install_code: InstallCode,
    /// The licence, as the registry gives it (an SPDX expression for most).
    pub licence: Option<String>,
    /// The registry withdrew it, and why if it says.
    pub yanked: Option<String>,
    // The next four are input for rules still to come (#204, spec 004 Req 2):
    // no adapter fills them and no rule reads them yet.
    /// The registry marks it deprecated (npm) or retracted (Go): the message.
    pub deprecated: Option<String>,
    /// Who published it, as the registry names them.
    pub publisher: Option<String>,
    /// Where an attestation says it was built (the source repository and
    /// workflow), when there is one.
    pub provenance: Option<String>,
    /// The names of the packages it depends on.
    pub dependencies: Vec<String>,
}

impl From<&Candidate> for VersionFacts {
    #[mvl::total]
    fn from(candidate: &Candidate) -> VersionFacts {
        VersionFacts {
            registry: candidate.registry,
            package: candidate.package.clone(),
            version: candidate.version.clone(),
            published_at: candidate.published_at,
            first_seen: candidate.first_seen,
            origin: candidate.origin.clone(),
            advisories: candidate.advisories.clone(),
            fixes: candidate.fixes.clone(),
            lookalike: candidate.lookalike.clone(),
            install_code: candidate.install_code.clone(),
            licence: None,
            yanked: None,
            deprecated: None,
            publisher: None,
            provenance: None,
            dependencies: Vec::new(),
        }
    }
}

/// What one rule decides about a version it applies to; a rule that doesn't
/// apply returns nothing, and a version no rule holds is released.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ruling {
    /// Released, with a note for the record and the audit.
    Warn(Held),
    /// Held until the facts change (its advisories can be checked again).
    Hold(Held),
    /// Held until this instant (unix seconds), then released.
    HoldUntil(i64, Held),
    /// Held until a person decides: a policy change lets it through.
    HoldForReview(Held),
    /// Refused by policy.
    Block(Held),
}

/// A rule: the policy, the version's facts, its previous version's facts
/// where known, and the time. With no previous version (`None`, which is all
/// [`judge`] passes today), a rule that compares against it doesn't apply.
pub type Rule = fn(&Policy, &VersionFacts, Option<&VersionFacts>, i64) -> Option<Ruling>;

/// The baseline, in order: blocking rules first, so a version both excluded
/// and too young is reported as excluded.
pub const RULES: [Rule; 7] = [
    internal_namespace,
    exclusions,
    advisories,
    install_build,
    install_startup,
    typosquat,
    delay,
];

/// Where the delay counts from, and why: the publish time the registry gives,
/// else when the gate first saw the version, else `now`.
#[mvl::total]
fn delay_start(
    published_at: Option<i64>,
    first_seen: Option<i64>,
    now: i64,
) -> (i64, &'static str) {
    match (published_at, first_seen) {
        (Some(published), _) => (published, "published"),
        (None, Some(seen)) => (seen, "first seen by this sluis server"),
        (None, None) => (now, "first seen by this sluis server"),
    }
}

/// The policy's delay, in seconds.
#[mvl::total]
fn full_delay(policy: &Policy) -> i64 {
    i64::from(policy.delay_days).saturating_mul(86_400)
}

/// The advisory that lets a version wait `[security_fixes] delay_hours`
/// instead of the delay (#190): one it fixes, not malware, of a known
/// severity at or above `min_severity`, when that is shorter. The first by
/// ID, so the record names the same one every time.
#[mvl::total]
pub fn shortening_fix(policy: &Policy, fixes: &[Advisory]) -> Option<(u32, Advisory)> {
    let rule = policy.security_fixes?;
    if hours_in_seconds(rule.delay_hours) >= full_delay(policy) {
        return None;
    }
    fixes
        .iter()
        .filter(|a| !a.withdrawn && !a.id.starts_with("MAL-"))
        .filter(|a| a.severity.is_some_and(|s| s >= rule.min_severity))
        .min_by(|a, b| a.id.cmp(&b.id))
        .map(|a| (rule.delay_hours, a.clone()))
}

#[mvl::total]
fn hours_in_seconds(hours: u32) -> i64 {
    i64::from(hours).saturating_mul(3_600)
}

/// How long a version with these fixes waits, in seconds.
#[mvl::total]
fn delay_for(policy: &Policy, fixes: &[Advisory]) -> i64 {
    shortening_fix(policy, fixes)
        .map_or_else(|| full_delay(policy), |(hours, _)| hours_in_seconds(hours))
}

/// The instant the delay stops holding `candidate` (unix seconds): what a
/// cached view of it is good until.
#[mvl::total]
pub fn delay_until(policy: &Policy, candidate: &Candidate, now: i64) -> i64 {
    let (start, _) = delay_start(candidate.published_at, candidate.first_seen, now);
    start.saturating_add(delay_for(policy, &candidate.fixes))
}

/// The note for the record of a version released before the delay because
/// it fixes an advisory (#190); `None` for any other release.
#[mvl::total]
pub fn released_early(policy: &Policy, candidate: &Candidate, now: i64) -> Option<String> {
    match delay(policy, &VersionFacts::from(candidate), None, now)? {
        Ruling::Warn(note) => Some(note.reason),
        _ => None,
    }
}

/// Every rule's ruling on a version, in [`RULES`] order.
#[mvl::total]
pub fn rulings(
    policy: &Policy,
    facts: &VersionFacts,
    previous: Option<&VersionFacts>,
    now: i64,
) -> Vec<Ruling> {
    RULES
        .iter()
        .filter_map(|rule| rule(policy, facts, previous, now))
        .collect()
}

/// Judge one version against the baseline: the first ruling that doesn't
/// release it decides; a warning releases it.
///
/// The delay (spec 002, Req 4) counts from the publish time the registry
/// gives, else from when the gate first saw the version (at or after the
/// publish time, so at least as strict), else from `now`.
#[mvl::total]
pub fn judge(policy: &Policy, candidate: &Candidate, now: i64) -> Verdict {
    let facts = VersionFacts::from(candidate);
    // Rule by rule, stopping at the first that decides: judge runs for every
    // version listed in served metadata.
    RULES
        .iter()
        .find_map(|rule| match rule(policy, &facts, None, now)? {
            // TODO(#185): carry the warning's reason to the record.
            Ruling::Warn(_) => None,
            Ruling::Hold(held) | Ruling::HoldUntil(_, held) | Ruling::HoldForReview(held) => {
                Some(Verdict::Hold(held))
            }
            Ruling::Block(held) => Some(Verdict::Block(held)),
        })
        .unwrap_or(Verdict::Release)
}

/// A name in an internal namespace only ever comes from its internal
/// registry (spec 002, Req 4 and 20). Layer 1 routes it there; this catches
/// anything that arrived another way.
#[mvl::total]
pub fn internal_namespace(
    policy: &Policy,
    facts: &VersionFacts,
    _previous: Option<&VersionFacts>,
    _now: i64,
) -> Option<Ruling> {
    let internal = policy.internal_for(facts.registry, &facts.package)?;
    let url = facts.origin.as_ref()?;
    if origin_key(url) == origin_key(&internal.origin) {
        return None;
    }
    Some(Ruling::Block(Held {
        rule: "dependency-confusion",
        reason: format!(
            "{} is in the internal namespace {}, but came from {url}, not the internal registry {}",
            facts.package, internal.namespace, internal.origin
        ),
    }))
}

/// A version on the exclusion list.
#[mvl::total]
pub fn exclusions(
    policy: &Policy,
    facts: &VersionFacts,
    _previous: Option<&VersionFacts>,
    _now: i64,
) -> Option<Ruling> {
    let excluded = policy
        .exclusions
        .iter()
        .find(|e| e.covers(facts.registry, &facts.package, &facts.version))?;
    Some(Ruling::Block(Held {
        rule: "excluded",
        reason: format!(
            "on the exclusion list since {}: {}",
            excluded.date, excluded.reason
        ),
    }))
}

/// Malware, and advisories at or above the policy's threshold, block; a
/// version whose advisories can't be checked waits until they can.
#[mvl::total]
pub fn advisories(
    policy: &Policy,
    facts: &VersionFacts,
    _previous: Option<&VersionFacts>,
    _now: i64,
) -> Option<Ruling> {
    let found = match &facts.advisories {
        Advisories::Checked(found) => found,
        Advisories::Unavailable(why) => {
            return Some(Ruling::Hold(Held {
                rule: "advisories",
                reason: format!("its advisories can't be checked: {why}"),
            }));
        }
        Advisories::NotChecked => return None,
    };
    // Malware first: it is the one that must never be missed.
    let mut failing: Vec<&Advisory> = found
        .iter()
        .filter(|a| {
            let verdict = advisory_verdict(a, policy.cve_threshold);
            enforce(verdict, a, policy.informational == Informational::Block)
                == AdvisoryVerdict::Fails
        })
        .collect();
    failing.sort_by_key(|a| (!a.id.starts_with("MAL-"), a.id.clone()));
    let advisory = failing.first()?;
    let malware = advisory.id.starts_with("MAL-");
    let severity = match (&advisory.informational, advisory.severity) {
        (Some(kind), _) => kind.clone(),
        (None, Some(s)) => format!("{s:?}").to_lowercase(),
        (None, None) => "severity unknown".to_string(),
    };
    Some(Ruling::Block(Held {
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
    }))
}

/// An artifact that builds from source on install, when the policy refuses
/// sdists.
#[mvl::total]
pub fn install_build(
    policy: &Policy,
    facts: &VersionFacts,
    _previous: Option<&VersionFacts>,
    _now: i64,
) -> Option<Ruling> {
    let (true, Permit::Refuse) = (facts.install_code.build, policy.sdists) else {
        return None;
    };
    Some(Ruling::Block(Held {
        rule: "install-code",
        reason: "it builds from source on install, and the policy refuses sdists (sdists = \"refuse\"): use a wheel".to_string(),
    }))
}

/// An artifact that runs code at interpreter start, when the policy refuses
/// `.pth` files.
#[mvl::total]
pub fn install_startup(
    policy: &Policy,
    facts: &VersionFacts,
    _previous: Option<&VersionFacts>,
    _now: i64,
) -> Option<Ruling> {
    let (false, Permit::Refuse) = (facts.install_code.startup.is_empty(), policy.pth_files) else {
        return None;
    };
    Some(Ruling::Block(Held {
        rule: "install-code",
        reason: format!(
            "it runs code at interpreter start ({}), and the policy refuses .pth files (pth_files = \"refuse\")",
            facts.install_code.startup.join(", ")
        ),
    }))
}

/// A name close to a popular one, unless the policy allows it: held until
/// someone says it is what they meant.
#[mvl::total]
pub fn typosquat(
    policy: &Policy,
    facts: &VersionFacts,
    _previous: Option<&VersionFacts>,
    _now: i64,
) -> Option<Ruling> {
    let lookalike = facts.lookalike.as_ref()?;
    let near = [
        lookalike.distance <= policy.typosquat_distance,
        !policy.name_allowed(facts.registry, &facts.package),
    ];
    if near.contains(&false) {
        return None;
    }
    Some(Ruling::HoldForReview(Held {
        rule: "typosquat",
        reason: format!(
            "{} looks like the popular {} ({} edit{} away); if it is what you meant, allow it with [[allow_name]] in the policy",
            facts.package,
            lookalike.popular,
            lookalike.distance,
            if lookalike.distance == 1 { "" } else { "s" }
        ),
    }))
}

/// A version younger than the policy's delay, held until it is old enough.
/// A fix for an advisory waits `[security_fixes] delay_hours` instead
/// (#190), and is released with a note saying so.
#[mvl::total]
pub fn delay(
    policy: &Policy,
    facts: &VersionFacts,
    _previous: Option<&VersionFacts>,
    now: i64,
) -> Option<Ruling> {
    let (since, basis) = delay_start(facts.published_at, facts.first_seen, now);
    let fix = shortening_fix(policy, &facts.fixes);
    let until = since.saturating_add(delay_for(policy, &facts.fixes));
    let wait = match &fix {
        Some((hours, advisory)) => format!(
            "the {hours}-hour wait for a fix of {} ({})",
            advisory.id,
            severity_word(advisory)
        ),
        None => format!("the {}-day delay", policy.delay_days),
    };
    if now < until {
        return Some(Ruling::HoldUntil(
            until,
            Held {
                rule: "delay",
                reason: format!(
                    "{basis} {}, younger than {wait}; it is released from {}",
                    format_rfc3339(since),
                    format_rfc3339(until)
                ),
            },
        ));
    }
    let (hours, advisory) = fix?;
    let full = since.saturating_add(full_delay(policy));
    if now >= full {
        return None;
    }
    Some(Ruling::Warn(Held {
        rule: "security-fix",
        reason: format!(
            "released after {hours} hours, before the {}-day delay: it fixes {} ({}) ([security_fixes])",
            policy.delay_days,
            advisory.id,
            severity_word(&advisory)
        ),
    }))
}

/// An advisory's severity in words.
#[mvl::total]
fn severity_word(advisory: &Advisory) -> String {
    match advisory.severity {
        Some(s) => format!("{s:?}").to_lowercase(),
        None => "severity unknown".to_string(),
    }
}
