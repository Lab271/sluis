//! One package's versions and why each is or isn't served: the data behind
//! `sluis explain` and the gate's `/-/sluis/explain/` endpoint.

use crate::book::Book;
use crate::record::State;
use crate::registry::Registry;
use std::collections::BTreeMap;

/// One version's standing, as `sluis explain` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub version: String,
    /// The state of the version's worst record.
    pub state: State,
    /// Why it stands there: that record's reason.
    pub reason: String,
    /// Unix seconds of the last state change.
    pub since: i64,
}

/// Every version the book has a record of for `package` on `registry`, in
/// version order. A version kept in several records (a PyPI version's wheel
/// and sdist, a Go module's zip and `go.mod`) stands in its worst one.
#[mvl::total]
pub fn of_package(book: &Book, registry: Registry, package: &str) -> Vec<Entry> {
    // Worst record per version, by state rank: a version is only ever as
    // served as its worst record.
    let mut worst: BTreeMap<String, (u8, State, String, i64)> = BTreeMap::new();
    for record in book.records() {
        if record.registry != registry {
            continue;
        }
        if record.package != package {
            continue;
        }
        match worst.get(&record.version) {
            Some((kept, _, _, _)) if *kept >= state_rank(record.state) => {}
            _ => {
                worst.insert(
                    record.version.clone(),
                    (
                        state_rank(record.state),
                        record.state,
                        record.reason.clone(),
                        record.state_at,
                    ),
                );
            }
        }
    }
    let mut entries: Vec<Entry> = worst
        .into_iter()
        .map(|(version, (_, state, reason, since))| Entry {
            version,
            state,
            reason,
            since,
        })
        .collect();
    entries.sort_by_key(|a| version_key(&a.version));
    entries
}

/// The order a version stands in: released before quarantined before
/// recalled before blocked.
#[mvl::total]
fn state_rank(state: State) -> u8 {
    match state {
        State::Released => 0,
        State::Quarantined => 1,
        State::Recalled => 2,
        State::Blocked => 3,
    }
}

/// Sort key for a version: numeric runs as numbers, so `0.10` sorts after
/// `0.9`; anything unparsable sorts as 0.
#[mvl::total]
pub fn version_key(version: &str) -> Vec<u64> {
    version
        .split(['.', '-', '+'])
        .map(|part| {
            part.chars()
                .filter(|c| c.is_ascii_digit())
                .fold(0u64, |n, c| {
                    n.checked_mul(10)
                        .and_then(|n| n.checked_add(u64::from(c.to_digit(10).unwrap_or(0))))
                        .unwrap_or(n)
                })
        })
        .collect()
}
