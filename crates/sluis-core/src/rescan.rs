//! Rescans and recall (spec 002, Req 2; E4-S7): when OSV's data changes, the
//! released artifacts of the packages it changed for are checked again, and
//! one a new malware advisory (or a CVE at or above the threshold) now
//! affects is **recalled**: kept, never served, and gone from the metadata,
//! even though it was released and cached before. Recall is the answer to
//! malware that stays undetected for months, which the delay can't catch.
//!
//! A recall the rescan makes carries a `policy:` reason, so a later rescan
//! lifts it when the advisory is withdrawn; an administrator's recall stays.
//! Every artifact looked at gets its advisory list brought up to date.
//! Downstreams learn of a recall through the snapshot (ADR-0013).

use crate::book::{Book, Draft, Id};
use crate::osv;
use crate::osv::db::Advisories as AdvisoryData;
use crate::policy::Policy;
use crate::policy::baseline::{self, Advisories, Candidate, Verdict};
use crate::record::Record;
use crate::record::{BY_POLICY, State};
use crate::registry::Registry;
use std::io;

/// What one rescan did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Artifacts looked at.
    pub checked: usize,
    /// Recalled now: purl, and why.
    pub recalled: Vec<(String, String)>,
    /// Released again, their advisory withdrawn: purls.
    pub lifted: Vec<String>,
    /// Artifacts whose advisories couldn't be read, or that have no kept
    /// bytes to check: purl, and why. Nothing is changed for them.
    pub unchecked: Vec<(String, String)>,
}

/// Whether a record is in the rescan: in `packages` (all when `None`), and
/// released, or recalled by policy (so the rescan may lift its own recall).
#[mvl::total]
fn in_rescan_scope(record: &Record, packages: Option<&[(Registry, String)]>) -> bool {
    let in_scope = packages.is_none_or(|p| {
        p.iter()
            .any(|(r, name)| *r == record.registry && *name == record.package)
    });
    let rescannable = match record.state {
        State::Released => true,
        State::Recalled => record.by_policy(),
        State::Quarantined | State::Blocked => false,
    };
    in_scope && rescannable
}

/// Rescan the artifacts of `packages` (every artifact when `None`) against
/// `data`, under `policy`, at `now`.
#[mvl::partial]
#[mvl::effect(Fs, Console)]
pub fn run(
    book: &Book,
    data: &AdvisoryData,
    policy: &Policy,
    packages: Option<&[(Registry, String)]>,
    now: i64,
) -> io::Result<Report> {
    let mut report = Report::default();
    let mut records = book.records();
    records.sort_by(|a, b| (a.package.as_str(), a.version.as_str()).cmp(&(&b.package, &b.version)));
    for record in records {
        if !in_rescan_scope(&record, packages) {
            continue;
        }
        if record.sluis_sha256.is_none() {
            report.unchecked.push((
                record.purl(),
                "no sha256 is recorded, so there are no kept bytes to check".to_string(),
            ));
            continue;
        }
        let id: Id = record.id();
        book.refresh(std::slice::from_ref(&id));
        let Some(record) = book.record(&id) else {
            continue;
        };
        report.checked = report.checked.saturating_add(1);
        let found = match data.affecting(
            record.registry,
            &record.package,
            std::slice::from_ref(&record.version),
        ) {
            Ok(mut found) => found.pop().unwrap_or_default(),
            Err(e) => {
                report.unchecked.push((record.purl(), format!("{e:?}")));
                continue;
            }
        };
        let ids: Vec<String> = found.iter().map(|a| a.id.clone()).collect();
        let kinds = osv::kinds(&found);
        let candidate = Candidate {
            registry: record.registry,
            package: record.package.clone(),
            version: record.version.clone(),
            published_at: record.published_at,
            first_seen: Some(record.first_seen),
            origin: None,
            advisories: Advisories::Checked(found),
            // The delay doesn't recall, so what shortens it doesn't matter.
            fixes: Vec::new(),
            lookalike: None,
            // Only the advisory and exclusion rules recall.
            install_code: crate::model::InstallCode::default(),
        };
        // Only the advisory and exclusion rules recall: the delay and the rest
        // decide at release, not afterwards.
        let recall = match baseline::judge(policy, &candidate, now) {
            Verdict::Block(held) if held.recalls() => Some(held.reason),
            _ => None,
        };
        let (state, reason) = match (&recall, record.state) {
            (Some(why), _) => (State::Recalled, format!("{BY_POLICY}{why}")),
            (None, State::Recalled) => (
                State::Released,
                "released again: the advisory that recalled it no longer applies".to_string(),
            ),
            (None, _) => (record.state, record.reason.clone()),
        };
        let unchanged = [
            state == record.state,
            reason == record.reason,
            ids == record.advisories,
            kinds == record.informational,
        ];
        if !unchanged.contains(&false) {
            continue;
        }
        let draft = Draft {
            sluis_sha256: record.sluis_sha256.clone(),
            native: record.native.clone(),
            upstream_url: record.upstream_url.clone(),
            published_at: record.published_at,
            licence: record.licence.clone(),
            yanked: record.yanked.clone(),
            install_code: record.install_code.clone(),
            advisories: ids,
            informational: kinds,
            state,
            reason: reason.clone(),
        };
        // An administrator's change made meanwhile stands: the write refuses.
        if book.write(&id, draft).is_err() {
            continue;
        }
        match (state, record.state) {
            (State::Recalled, State::Released) => report.recalled.push((record.purl(), reason)),
            (State::Released, State::Recalled) => report.lifted.push(record.purl()),
            _ => {}
        }
    }
    Ok(report)
}
