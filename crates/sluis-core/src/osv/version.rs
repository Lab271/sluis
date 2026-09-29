//! Semantic versions and OSV `affected` ranges, for matching a locked
//! version against an advisory without asking OSV (E2b-S3, offline mode).
//! Cargo and npm both use semver, so OSV's `SEMVER` and `ECOSYSTEM` ranges
//! are read the same way for both.

use std::cmp::Ordering;

use crate::json::Value;

/// A semantic version: `major.minor.patch` and pre-release identifiers.
/// Build metadata (`+…`) doesn't take part in ordering and is dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<String>,
}

impl Version {
    /// A version like `1`, `1.2`, `1.2.3-rc.1` or `v1.2.3`; missing parts are
    /// zero. `None` if it isn't one.
    #[mvl::total]
    pub fn parse(text: &str) -> Option<Version> {
        let text = text.strip_prefix('v').unwrap_or(text);
        let text = text.split('+').next()?;
        let (core, pre) = match text.split_once('-') {
            Some((core, pre)) => (core, pre.split('.').map(str::to_string).collect()),
            None => (text, Vec::new()),
        };
        let mut numbers = core.split('.').map(|part| part.parse::<u64>().ok());
        let major = numbers.next()??;
        let minor = numbers.next().unwrap_or(Some(0))?;
        let patch = numbers.next().unwrap_or(Some(0))?;
        if [numbers.next().is_some(), pre.iter().any(String::is_empty)].contains(&true) {
            return None;
        }
        Some(Version {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Ord for Version {
    #[mvl::total]
    fn cmp(&self, other: &Version) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                // A release is newer than its own pre-releases.
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => compare_pre(&self.pre, &other.pre),
            })
    }
}

impl PartialOrd for Version {
    #[mvl::total]
    fn partial_cmp(&self, other: &Version) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Pre-release identifiers: numeric ones numerically and below alphanumeric
/// ones; a shorter list is below a longer one it prefixes.
#[mvl::total]
fn compare_pre(a: &[String], b: &[String]) -> Ordering {
    for (x, y) in a.iter().zip(b) {
        let order = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(x), Ok(y)) => x.cmp(&y),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => x.cmp(y),
        };
        if order != Ordering::Equal {
            return order;
        }
    }
    a.len().cmp(&b.len())
}

/// Whether `version` of `name` in `ecosystem` is listed as affected by an OSV
/// document: named in an `affected[].versions` list, or inside one of its
/// `SEMVER` or `ECOSYSTEM` ranges. `GIT` ranges name commits, not releases,
/// and are ignored.
#[mvl::total]
pub fn affects(advisory: &Value, ecosystem: &str, name: &str, version: &str) -> bool {
    let Some(Value::Array(affected)) = advisory.get("affected") else {
        return false;
    };
    let target = Version::parse(version);
    affected.iter().any(|entry| {
        let package = entry.get("package");
        let is_it = package
            .and_then(|p| p.get("ecosystem"))
            .and_then(Value::as_str)
            == Some(ecosystem)
            && package.and_then(|p| p.get("name")).and_then(Value::as_str) == Some(name);
        // A version that doesn't parse can't be placed in a range: fail closed.
        is_it
            && (lists(entry, version)
                || target
                    .as_ref()
                    .map_or_else(|| has_ranges(entry), |t| in_ranges(entry, t)))
    })
}

#[mvl::total]
fn lists(entry: &Value, version: &str) -> bool {
    match entry.get("versions") {
        Some(Value::Array(versions)) => versions.iter().any(|v| v.as_str() == Some(version)),
        _ => false,
    }
}

#[mvl::total]
fn has_ranges(entry: &Value) -> bool {
    matches!(entry.get("ranges"), Some(Value::Array(r)) if r.iter().any(|range| {
        matches!(
            range.get("type").and_then(Value::as_str),
            Some("SEMVER" | "ECOSYSTEM")
        )
    }))
}

#[mvl::total]
fn in_ranges(entry: &Value, target: &Version) -> bool {
    let Some(Value::Array(ranges)) = entry.get("ranges") else {
        return false;
    };
    ranges.iter().any(|range| {
        let kind = range.get("type").and_then(Value::as_str);
        matches!(kind, Some("SEMVER" | "ECOSYSTEM")) && in_events(range, target)
    })
}

/// The kinds of range event that change whether a version is affected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    Introduced,
    Fixed,
    LastAffected,
}

/// Walk a range's events in version order: `introduced` starts being
/// affected at that version, `fixed` stops at it, `last_affected` stops after
/// it.
#[mvl::total]
fn in_events(range: &Value, target: &Version) -> bool {
    let Some(Value::Array(events)) = range.get("events") else {
        return false;
    };
    let mut parsed: Vec<(Version, Event)> = Vec::new();
    for event in events {
        let found = [
            ("introduced", Event::Introduced),
            ("fixed", Event::Fixed),
            ("last_affected", Event::LastAffected),
        ]
        .into_iter()
        .find_map(|(key, kind)| {
            let text = event.get(key).and_then(Value::as_str)?;
            Some(Version::parse(text).map(|v| (v, kind)))
        });
        match found {
            Some(Some(pair)) => parsed.push(pair),
            // An event this reader can't place makes the range unreadable:
            // treat the version as affected rather than pass it silently.
            Some(None) => return true,
            None => {}
        }
    }
    parsed.sort_by(|a, b| a.0.cmp(&b.0));
    let mut affected = false;
    for (version, kind) in &parsed {
        match kind {
            Event::Introduced if target >= version => affected = true,
            Event::Fixed if target >= version => affected = false,
            Event::LastAffected if target > version => affected = false,
            _ => {}
        }
    }
    affected
}
