//! What a registry says about a version besides its hash: when it was
//! published and its licence, read from the same index files and packuments
//! layer 2 already passes (E3-S6: they go into the artifact record's
//! sidecar). Best effort: metadata that doesn't say, or doesn't parse,
//! records nothing.

use crate::json::{self, Value};
use crate::references::ArtifactKey;
use crate::registry::Registry;
use crate::registry::cargo;
use crate::registry::npm;
use crate::time::parse_rfc3339;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// The upstream facts of one version.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// Unix seconds.
    pub published_at: Option<i64>,
    pub licence: Option<String>,
}

/// The facts seen so far, shared by one layer's request threads.
#[derive(Debug, Clone, Default)]
pub struct FactsMap(Arc<Mutex<HashMap<ArtifactKey, Facts>>>);

impl FactsMap {
    /// The facts recorded for `key`, if any.
    #[mvl::total]
    pub fn get(&self, key: &ArtifactKey) -> Facts {
        self.0
            .lock()
            .ok()
            .and_then(|m| m.get(key).cloned())
            .unwrap_or_default()
    }

    /// Record every version's facts from a metadata body at `rest` (the path
    /// after `/cargo` or `/npm`).
    #[mvl::total]
    pub fn observe(&self, registry: Registry, rest: &str, body: &[u8]) {
        let found = match registry {
            Registry::Cargo => match cargo::route(rest) {
                Some(cargo::Route::Index(path)) => {
                    let package = path.rsplit('/').next().unwrap_or("").to_string();
                    vec![(package, cargo_facts(body))]
                }
                _ => Vec::new(),
            },
            Registry::Npm => npm::packument_name(rest)
                .map(|package| {
                    let files = npm_facts(body)
                        .into_iter()
                        .map(|(version, facts)| (npm::tarball_file(&package, &version), facts))
                        .collect();
                    vec![(package, files)]
                })
                .unwrap_or_default(),
        };
        let Ok(mut map) = self.0.lock() else {
            return;
        };
        for (package, versions) in found {
            for (artifact, facts) in versions {
                map.insert((registry, package.clone(), artifact), facts);
            }
        }
    }
}

/// Every version a metadata body (an index file or a packument) lists, with
/// its facts: what the gate judges before it serves the metadata (E4-S1).
#[mvl::total]
pub fn versions(registry: Registry, body: &[u8]) -> Vec<(String, Facts)> {
    match registry {
        Registry::Cargo => cargo_facts(body),
        Registry::Npm => npm_facts(body),
    }
}

/// `(version, facts)` for every version in a sparse index file. The
/// artifact part of a cargo key is the version.
#[mvl::total]
fn cargo_facts(body: &[u8]) -> Vec<(String, Facts)> {
    body.split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .filter_map(|line| json::parse(line).ok())
        .filter_map(|entry| {
            let version = entry.get("vers").and_then(Value::as_str)?.to_string();
            let published_at = entry
                .get("pubtime")
                .and_then(Value::as_str)
                .and_then(parse_rfc3339);
            Some((
                version,
                Facts {
                    published_at,
                    licence: None,
                },
            ))
        })
        .collect()
}

/// `(version, facts)` for every version in a packument.
#[mvl::total]
fn npm_facts(body: &[u8]) -> Vec<(String, Facts)> {
    let Ok(document) = json::parse(body) else {
        return Vec::new();
    };
    let Some(Value::Object(versions)) = document.get("versions") else {
        return Vec::new();
    };
    versions
        .iter()
        .map(|(version, entry)| {
            let published_at = npm::version_published_at(&document, version)
                .as_deref()
                .and_then(parse_rfc3339);
            let licence = match entry.get("license") {
                Some(Value::String(s)) => Some(s.clone()),
                Some(other) => other
                    .get("type")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                None => None,
            };
            (
                version.clone(),
                Facts {
                    published_at,
                    licence,
                },
            )
        })
        .collect()
}
