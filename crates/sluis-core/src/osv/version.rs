//! Semantic versions and OSV `affected` ranges, for matching a locked
//! version against an advisory without asking OSV (E2b-S3, offline mode).
//! Cargo and npm both use semver, so OSV's `SEMVER` and `ECOSYSTEM` ranges
//! are read the same way for both; PyPI's `ECOSYSTEM` ranges are PEP 440
//! (E5-S4).

use std::cmp::Ordering;

use crate::json::Value;
use crate::registry::pypi;
use crate::registry::pypi::version::Version as Pep440;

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
    match ecosystem {
        // PEP 440 versions, ordered as pip orders them.
        "PyPI" => affects_by(
            advisory,
            ecosystem,
            name,
            version,
            pep440_public,
            pypi::same_name,
        ),
        _ => affects_by(
            advisory,
            ecosystem,
            name,
            version,
            Version::parse,
            |a, b| a == b,
        ),
    }
}

/// Whether an OSV document names `version` of `name` in `ecosystem` as a
/// `fixed` event of one of its `SEMVER` or `ECOSYSTEM` ranges: the version
/// itself, not merely a later one (#190). A version that doesn't parse
/// fixes nothing.
#[mvl::total]
pub fn fixes(advisory: &Value, ecosystem: &str, name: &str, version: &str) -> bool {
    match ecosystem {
        "PyPI" => fixes_by(
            advisory,
            ecosystem,
            name,
            version,
            pep440_public,
            pypi::same_name,
        ),
        _ => fixes_by(
            advisory,
            ecosystem,
            name,
            version,
            Version::parse,
            |a, b| a == b,
        ),
    }
}

/// [`fixes`], with versions read and compared by `parse`'s type.
#[mvl::total]
fn fixes_by<V: Ord>(
    advisory: &Value,
    ecosystem: &str,
    name: &str,
    version: &str,
    parse: fn(&str) -> Option<V>,
    same_name: fn(&str, &str) -> bool,
) -> bool {
    let (Some(Value::Array(affected)), Some(target)) = (advisory.get("affected"), parse(version))
    else {
        return false;
    };
    affected.iter().any(|entry| {
        let package = entry.get("package");
        let is_it = package
            .and_then(|p| p.get("ecosystem"))
            .and_then(Value::as_str)
            == Some(ecosystem)
            && package
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .is_some_and(|listed| same_name(listed, name));
        let Some(Value::Array(ranges)) = entry.get("ranges") else {
            return false;
        };
        is_it
            && ranges.iter().any(|range| {
                let kind = range.get("type").and_then(Value::as_str);
                let Some(Value::Array(events)) = range.get("events") else {
                    return false;
                };
                matches!(kind, Some("SEMVER" | "ECOSYSTEM"))
                    && events.iter().any(|event| {
                        event
                            .get("fixed")
                            .and_then(Value::as_str)
                            .and_then(parse)
                            .is_some_and(|fixed| fixed == target)
                    })
            })
    })
}

/// A PEP 440 version without its local label: a local build (`2.3.0+ubuntu1`)
/// is the release's code, so an advisory for the release affects it too.
#[mvl::total]
fn pep440_public(text: &str) -> Option<Pep440> {
    Pep440::parse(text.split('+').next()?)
}

/// [`affects`], with versions read and ordered by `parse`'s type.
#[mvl::total]
fn affects_by<V: Ord>(
    advisory: &Value,
    ecosystem: &str,
    name: &str,
    version: &str,
    parse: fn(&str) -> Option<V>,
    same_name: fn(&str, &str) -> bool,
) -> bool {
    let Some(Value::Array(affected)) = advisory.get("affected") else {
        return false;
    };
    let target = parse(version);
    affected.iter().any(|entry| {
        let package = entry.get("package");
        let is_it = package
            .and_then(|p| p.get("ecosystem"))
            .and_then(Value::as_str)
            == Some(ecosystem)
            && package
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .is_some_and(|listed| same_name(listed, name));
        // A version that doesn't parse can't be placed in a range: fail closed.
        is_it
            && (lists(entry, version, target.as_ref(), parse)
                || target
                    .as_ref()
                    .map_or_else(|| has_ranges(entry), |t| in_ranges(entry, t, parse)))
    })
}

/// Whether `affected[].versions` names the version: as written, or as the
/// same version spelled another way (PyPI's `1.0` is `1.0.0`).
#[mvl::total]
fn lists<V: Ord>(
    entry: &Value,
    version: &str,
    target: Option<&V>,
    parse: fn(&str) -> Option<V>,
) -> bool {
    match entry.get("versions") {
        Some(Value::Array(versions)) => versions.iter().filter_map(Value::as_str).any(|v| {
            let same = target.is_some_and(|t| parse(v).is_some_and(|listed| listed == *t));
            [v == version, same].contains(&true)
        }),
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
fn in_ranges<V: Ord>(entry: &Value, target: &V, parse: fn(&str) -> Option<V>) -> bool {
    let Some(Value::Array(ranges)) = entry.get("ranges") else {
        return false;
    };
    ranges.iter().any(|range| {
        let kind = range.get("type").and_then(Value::as_str);
        matches!(kind, Some("SEMVER" | "ECOSYSTEM")) && in_events(range, target, parse)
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
fn in_events<V: Ord>(range: &Value, target: &V, parse: fn(&str) -> Option<V>) -> bool {
    let Some(Value::Array(events)) = range.get("events") else {
        return false;
    };
    let mut parsed: Vec<(V, Event)> = Vec::new();
    for event in events {
        let found = [
            ("introduced", Event::Introduced),
            ("fixed", Event::Fixed),
            ("last_affected", Event::LastAffected),
        ]
        .into_iter()
        .find_map(|(key, kind)| {
            let text = event.get(key).and_then(Value::as_str)?;
            Some(parse(text).map(|v| (v, kind)))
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
