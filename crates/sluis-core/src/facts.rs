//! What a registry says about a version besides its hash: when it was
//! published and its licence, read from the same index files and packuments
//! layer 2 already passes (E3-S6: they go into the artifact record's
//! sidecar). Best effort: metadata that doesn't say, or doesn't parse,
//! records nothing.

use crate::book::Id;
use crate::registry::Registry;
use crate::registry::cargo;
use crate::registry::go;
use crate::registry::npm;
use crate::registry::pypi;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// The upstream facts of one version.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// Unix seconds.
    pub published_at: Option<i64>,
    pub licence: Option<String>,
    /// The registry withdrew it, and why if it says (PyPI's yanked files:
    /// still served, skipped by installers unless pinned, PEP 592).
    pub yanked: Option<String>,
}

/// The facts seen so far, by registry, package and version (a version's
/// artifacts share them), shared by one layer's request threads.
#[derive(Debug, Clone, Default)]
pub struct FactsMap(Arc<Mutex<HashMap<VersionId, Facts>>>);

/// A package version: registry, package and version.
type VersionId = (Registry, String, String);

impl FactsMap {
    /// The facts recorded for the version of `id`, if any.
    #[mvl::total]
    pub fn get(&self, id: &Id) -> Facts {
        let version = (id.0, id.1.clone(), id.2.clone());
        self.0
            .lock()
            .ok()
            .and_then(|m| m.get(&version).cloned())
            .unwrap_or_default()
    }

    /// Record every version's facts from a metadata body at `rest` (the path
    /// after `/cargo` or `/npm`).
    #[mvl::total]
    pub fn observe(&self, registry: Registry, rest: &str, body: &[u8]) {
        self.observe_versions(registry, rest, &versions(registry, body));
    }

    /// [`FactsMap::observe`] for versions already read from the body with
    /// [`versions`], so a caller that needs them too parses it once.
    #[mvl::total]
    pub fn observe_versions(&self, registry: Registry, rest: &str, versions: &[(String, Facts)]) {
        let package = match registry {
            Registry::Cargo => match cargo::route(rest) {
                Some(cargo::Route::Index(path)) => Some(cargo::index_name(&path).to_string()),
                _ => None,
            },
            Registry::Npm => npm::packument_name(rest),
            Registry::Pypi => pypi::page_name(rest),
            Registry::Go => go::module_name(rest),
        };
        let Some(package) = package else {
            return;
        };
        let Ok(mut map) = self.0.lock() else {
            return;
        };
        for (version, facts) in versions {
            map.insert((registry, package.clone(), version.clone()), facts.clone());
        }
    }
}

/// Every version a metadata body (an index file or a packument) lists, with
/// its facts: what the gate judges before it serves the metadata (E4-S1).
#[mvl::total]
pub fn versions(registry: Registry, body: &[u8]) -> Vec<(String, Facts)> {
    match registry {
        Registry::Cargo => cargo::index_facts(body),
        Registry::Npm => npm::packument_facts(body),
        Registry::Pypi => pypi::page_facts(body),
        // Times come from each version's `.info` (E6-S4).
        Registry::Go => Vec::new(),
    }
}
