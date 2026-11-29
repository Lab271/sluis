//! Version ranges of the policy's exclusion list (E2b-S5), in each
//! ecosystem's own syntax: cargo requirements (`>=0.2, <0.5`, `^1.2`, `~1`,
//! `1.*`, a bare `1.2` meaning `^1.2`) and npm ranges (`>=1.3.0 <1.4.0 ||
//! 2.x`, `1.2.3 - 2.3.4`, `^`, `~`, x-ranges, a bare `1.2` meaning `1.2.x`),
//! and PyPI's PEP 440 specifiers (`>=1.0, <2.0`, `~=1.4`, `==1.4.*`, read by
//! `registry::pypi::version`).
//!
//! Every range is lowered to bounds on a [`Version`] and checked. Pre-release
//! versions are compared by order only, without npm's or cargo's extra rule
//! that hides them from ranges that don't mention one: for an exclusion list
//! matching more is the safe side. A range this reader can't parse also
//! matches: a broken exclusion fails the audit rather than pass silently.

use crate::osv::version::Version;
use crate::registry::Registry;
use crate::registry::pypi::version as pep440;

/// How a bound compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cmp {
    Ge,
    Gt,
    Lt,
    Le,
    Eq,
}

/// One requirement on a version.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Bound {
    cmp: Cmp,
    version: Version,
}

/// The operator in front of a version in a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    /// None written: caret for cargo, an x-range for npm.
    Bare,
    Eq,
    Gt,
    Ge,
    Lt,
    Le,
    Tilde,
    Caret,
}

/// A version as written in a range, possibly partial (`1`, `1.2`, `1.x`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Partial {
    major: u64,
    minor: Option<u64>,
    patch: Option<u64>,
    /// The whole version, when all three numbers are given.
    full: Option<Version>,
}

/// `Some(None)` is a wildcard (`*`, `x`, empty): any version.
#[mvl::total]
fn partial(text: &str) -> Option<Option<Partial>> {
    let text = text.trim();
    let text = text.strip_prefix('v').unwrap_or(text);
    if matches!(text, "" | "*" | "x" | "X") {
        return Some(None);
    }
    let core = text.split('+').next()?;
    let (numbers, _pre) = core.split_once('-').unwrap_or((core, ""));
    let mut parts = numbers.split('.').map(|p| match p {
        "x" | "X" | "*" => Some(None),
        n => n.parse::<u64>().ok().map(Some),
    });
    let major = parts.next()??;
    let minor = parts.next().unwrap_or(Some(None))?;
    let patch = parts.next().unwrap_or(Some(None))?;
    let gap = matches!((minor, patch), (None, Some(_)));
    if [parts.next().is_some(), gap].contains(&true) {
        return None;
    }
    let full = match (minor, patch) {
        (Some(_), Some(_)) => Some(Version::parse(text)?),
        _ => None,
    };
    Some(Some(Partial {
        major: major?,
        minor,
        patch,
        full,
    }))
}

#[mvl::total]
fn ver(major: u64, minor: u64, patch: u64) -> Option<Version> {
    Version::parse(&format!("{major}.{minor}.{patch}"))
}

/// The lowest version the partial names.
#[mvl::total]
fn lowest(p: &Partial) -> Option<Version> {
    match &p.full {
        Some(full) => Some(full.clone()),
        None => ver(p.major, p.minor.unwrap_or(0), p.patch.unwrap_or(0)),
    }
}

/// The first version past everything the partial names (`1.2` gives `1.3.0`).
#[mvl::total]
fn past(p: &Partial) -> Option<Version> {
    match p.minor {
        None => ver(p.major.saturating_add(1), 0, 0),
        Some(minor) => ver(p.major, minor.saturating_add(1), 0),
    }
}

/// Where `^p` stops: the first version that may break compatibility.
#[mvl::total]
fn caret_upper(p: &Partial) -> Option<Version> {
    match (p.major, p.minor, p.patch) {
        (major, _, _) if major > 0 => ver(major.saturating_add(1), 0, 0),
        (_, None, _) => ver(1, 0, 0),
        (_, Some(minor), _) if minor > 0 => ver(0, minor.saturating_add(1), 0),
        (_, Some(_), None) => ver(0, 1, 0),
        (_, Some(_), Some(patch)) => ver(0, 0, patch.saturating_add(1)),
    }
}

#[mvl::total]
fn bound(cmp: Cmp, version: Option<Version>) -> Option<Bound> {
    version.map(|version| Bound { cmp, version })
}

/// Bare comparators mean different things per registry.
#[mvl::total]
fn resolve_op(op: Op, registry: Registry, term: &str) -> Op {
    match (op, registry) {
        // `1.2.*` is `~1.2` in cargo, not a caret.
        (Op::Bare, Registry::Cargo) if term.contains('*') => Op::Tilde,
        (Op::Bare, Registry::Cargo) => Op::Caret,
        (Op::Bare, Registry::Npm) => Op::Eq,
        (other, _) => other,
    }
}

/// `[lowest, past)`: what a partial version like `1.2` spans.
#[mvl::total]
fn span(p: &Partial) -> Option<Vec<Bound>> {
    Some(vec![bound(Cmp::Ge, lowest(p))?, bound(Cmp::Lt, past(p))?])
}

/// A comparison against a full version, or against what a partial one spans.
#[mvl::total]
fn against(p: &Partial, full_cmp: Cmp, partial_bound: Option<Bound>) -> Option<Vec<Bound>> {
    match &p.full {
        Some(full) => Some(vec![bound(full_cmp, Some(full.clone()))?]),
        None => Some(vec![partial_bound?]),
    }
}

/// The bounds `op term` stands for; empty for a wildcard.
#[mvl::total]
fn lower(registry: Registry, op: Op, term: &str) -> Option<Vec<Bound>> {
    let Some(p) = partial(term)? else {
        return Some(Vec::new());
    };
    match resolve_op(op, registry, term) {
        Op::Eq | Op::Bare => match &p.full {
            Some(_) => against(&p, Cmp::Eq, None),
            None => span(&p),
        },
        Op::Ge => Some(vec![bound(Cmp::Ge, lowest(&p))?]),
        Op::Gt => against(&p, Cmp::Gt, bound(Cmp::Ge, past(&p))),
        Op::Lt => Some(vec![bound(Cmp::Lt, lowest(&p))?]),
        Op::Le => against(&p, Cmp::Le, bound(Cmp::Lt, past(&p))),
        Op::Tilde => span(&p),
        Op::Caret => Some(vec![
            bound(Cmp::Ge, lowest(&p))?,
            bound(Cmp::Lt, caret_upper(&p))?,
        ]),
    }
}

/// Split an operator off the front of a comparator.
#[mvl::total]
fn split_op(text: &str) -> (Op, &str) {
    for (prefix, op) in [
        (">=", Op::Ge),
        ("<=", Op::Le),
        (">", Op::Gt),
        ("<", Op::Lt),
        ("=", Op::Eq),
        ("~", Op::Tilde),
        ("^", Op::Caret),
    ] {
        if let Some(rest) = text.strip_prefix(prefix) {
            return (op, rest.trim());
        }
    }
    (Op::Bare, text)
}

#[mvl::total]
fn holds(bounds: &[Bound], version: &Version) -> bool {
    bounds.iter().all(|b| match b.cmp {
        Cmp::Ge => *version >= b.version,
        Cmp::Gt => *version > b.version,
        Cmp::Lt => *version < b.version,
        Cmp::Le => *version <= b.version,
        Cmp::Eq => *version == b.version,
    })
}

/// A cargo requirement: comma-separated comparators, all of which hold.
#[mvl::total]
fn cargo_bounds(range: &str) -> Option<Vec<Bound>> {
    let mut all = Vec::new();
    for comparator in range.split(',') {
        let (op, term) = split_op(comparator.trim());
        if comparator.trim().is_empty() {
            return None;
        }
        all.extend(lower(Registry::Cargo, op, term)?);
    }
    Some(all)
}

/// One `||` alternative of an npm range.
#[mvl::total]
fn npm_alternative(alternative: &str) -> Option<Vec<Bound>> {
    let mut tokens: Vec<String> = Vec::new();
    let mut pending = String::new();
    for token in alternative.split_whitespace() {
        if token
            .chars()
            .all(|c| matches!(c, '<' | '>' | '=' | '~' | '^'))
        {
            pending.push_str(token);
        } else {
            tokens.push(format!("{pending}{token}"));
            pending.clear();
        }
    }
    if !pending.is_empty() {
        return None;
    }
    if let [from, dash, to] = tokens.as_slice() {
        if dash == "-" {
            let mut bounds = lower(Registry::Npm, Op::Ge, from)?;
            bounds.extend(lower(Registry::Npm, Op::Le, to)?);
            return Some(bounds);
        }
    }
    let mut all = Vec::new();
    for token in &tokens {
        let (op, term) = split_op(token);
        all.extend(lower(Registry::Npm, op, term)?);
    }
    Some(all)
}

/// Whether `range` is one this module can read, in `registry`'s syntax: what
/// [`matches`] would otherwise treat as matching everything.
#[mvl::total]
pub fn readable(registry: Registry, range: &str) -> bool {
    match registry {
        Registry::Cargo => cargo_bounds(range).is_some(),
        Registry::Npm => npm_readable(range),
        Registry::Pypi => pep440::specifier_readable(range),
        // Go has no range syntax of its own: an exclusion is written as npm
        // writes ranges, with or without the `v` Go puts before a version.
        Registry::Go => npm_readable(&go_as_npm(range)),
    }
}

#[mvl::total]
fn npm_readable(range: &str) -> bool {
    range.split("||").all(|a| npm_alternative(a).is_some())
}

/// A Go range as npm writes it: the `v` before each version taken off
/// (`>=v1.2.0 <v1.4.0` is `>=1.2.0 <1.4.0`), only where a digit follows and no
/// letter or digit comes before it, so a pre-release such as `-dev` is left.
#[mvl::total]
fn go_as_npm(range: &str) -> String {
    let chars: Vec<char> = range.chars().collect();
    chars
        .iter()
        .enumerate()
        .filter(|(at, c)| {
            let digit_follows = chars
                .get(at.saturating_add(1))
                .is_some_and(char::is_ascii_digit);
            let word_before = at
                .checked_sub(1)
                .and_then(|before| chars.get(before))
                .is_some_and(char::is_ascii_alphanumeric);
            !(**c == 'v' && digit_follows && !word_before)
        })
        .map(|(_, c)| *c)
        .collect()
}

/// Whether `version` is in `range`, in `registry`'s syntax. A range or
/// version this can't read matches (see the module doc).
#[mvl::total]
pub fn matches(registry: Registry, range: &str, version: &str) -> bool {
    match registry {
        Registry::Go => semver_matches(Registry::Npm, &go_as_npm(range), version),
        Registry::Pypi => {
            // PEP 440, not semver: `1.0a1` and `1!2.0` are PyPI versions.
            pep440::specifier_matches(range, version).unwrap_or(true)
        }
        Registry::Cargo | Registry::Npm => semver_matches(registry, range, version),
    }
}

/// [`matches`] for the semver ecosystems: cargo's requirements and npm's
/// ranges.
#[mvl::total]
fn semver_matches(registry: Registry, range: &str, version: &str) -> bool {
    let Some(version) = Version::parse(version) else {
        return true;
    };
    match registry {
        Registry::Cargo => match cargo_bounds(range) {
            Some(bounds) => holds(&bounds, &version),
            None => true,
        },
        Registry::Npm => {
            let mut readable = false;
            for alternative in range.split("||") {
                match npm_alternative(alternative) {
                    Some(bounds) if holds(&bounds, &version) => return true,
                    Some(_) => readable = true,
                    None => return true,
                }
            }
            !readable
        }
        // Read above, as PEP 440.
        Registry::Pypi => true,
        // Read above, as npm.
        Registry::Go => true,
    }
}
