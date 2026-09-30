//! Metadata served downward is built from the released set (spec 002, Req 1;
//! E3-S5): a version held in quarantine, recalled or blocked doesn't appear
//! in the index file or packument, so the package manager resolves the
//! previous version. The ETag is computed over what is served, so it changes
//! when the set does.
//!
//! Both functions refuse metadata they can't parse rather than guess: a
//! version that should be hidden must never slip through unread.

use crate::hash::Sha256;
use crate::json::{self, JsonError, Value};
use crate::osv::version::Version;

/// Why metadata couldn't be filtered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterError {
    /// Not JSON, or not the shape a registry's metadata has.
    Unparsable(String),
}

/// A cargo sparse index file without the lines of `held` versions. Every
/// other line is kept byte for byte.
#[mvl::total]
pub fn cargo_index(body: &[u8], held: &[String]) -> Result<Vec<u8>, FilterError> {
    let text = std::str::from_utf8(body)
        .map_err(|_| FilterError::Unparsable("the index file is not UTF-8".to_string()))?;
    let mut kept: Vec<&str> = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let entry = json::parse(line.as_bytes()).map_err(unparsable)?;
        let vers = entry.get("vers").and_then(Value::as_str);
        match vers {
            Some(version) if held.iter().any(|h| h == version) => {}
            _ => kept.push(line),
        }
    }
    let mut out = kept.join("\n");
    if !kept.is_empty() {
        out.push('\n');
    }
    Ok(out.into_bytes())
}

/// An npm packument without the `held` versions: they leave `versions` and
/// `time`, and a dist-tag that pointed at one moves to the highest release
/// left (or goes, if none is).
#[mvl::total]
pub fn npm_packument(body: &[u8], held: &[String]) -> Result<Vec<u8>, FilterError> {
    let document = json::parse(body).map_err(unparsable)?;
    let Value::Object(fields) = document else {
        return Err(FilterError::Unparsable(
            "the packument is not a JSON object".to_string(),
        ));
    };
    let is_held = |version: &str| held.iter().any(|h| h == version);
    let remaining: Vec<String> = match fields.iter().find(|(k, _)| k == "versions") {
        Some((_, Value::Object(versions))) => versions
            .iter()
            .map(|(v, _)| v.clone())
            .filter(|v| !is_held(v))
            .collect(),
        _ => Vec::new(),
    };
    let fixed = fields
        .into_iter()
        .map(|(key, value)| match (key.as_str(), value) {
            ("versions" | "time", Value::Object(entries)) => (
                key,
                Value::Object(entries.into_iter().filter(|(v, _)| !is_held(v)).collect()),
            ),
            ("dist-tags", Value::Object(tags)) => (
                key,
                Value::Object(
                    tags.into_iter()
                        .filter_map(|(tag, target)| retarget(tag, target, &is_held, &remaining))
                        .collect(),
                ),
            ),
            (_, value) => (key, value),
        })
        .collect();
    Ok(Value::Object(fixed).to_json().into_bytes())
}

/// A dist-tag after held versions are gone: unchanged, moved to the highest
/// release that remains, or dropped.
#[mvl::total]
fn retarget(
    tag: String,
    target: Value,
    is_held: &impl Fn(&str) -> bool,
    remaining: &[String],
) -> Option<(String, Value)> {
    let held_target = target.as_str().is_some_and(is_held);
    if !held_target {
        return Some((tag, target));
    }
    highest(remaining).map(|v| (tag, Value::String(v)))
}

/// The highest version by semver, preferring releases to pre-releases.
#[mvl::total]
fn highest(versions: &[String]) -> Option<String> {
    let parsed = |v: &&String| Version::parse(v).map(|p| (p, v.contains('-')));
    let best = |pre: bool| {
        versions
            .iter()
            .filter_map(|v| {
                parsed(&v)
                    .filter(|(_, p)| *p == pre)
                    .map(|(p, _)| (p, v.clone()))
            })
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, v)| v)
    };
    best(false).or_else(|| best(true))
}

#[mvl::total]
fn unparsable(error: JsonError) -> FilterError {
    FilterError::Unparsable(format!("{error:?}"))
}

/// A strong ETag for a body: `"sluis-"` and the start of its SHA-256.
#[mvl::total]
pub fn etag_for(body: &[u8]) -> String {
    let digest = Sha256::of(body);
    format!("\"sluis-{}\"", digest.hex().get(..32).unwrap_or(""))
}
