//! Which native hash current metadata gives an artifact (spec 001, Req 3 and
//! 14). A layer records every version's hash from the index files and
//! packuments it passes with a 200, and asks for the metadata itself when it
//! hasn't seen it. The records live in memory only, so nothing restored from
//! disk can forge them.

use crate::json;
use crate::model::NativeHash;
use crate::registry::Registry;
use crate::registry::cargo;
use crate::registry::npm;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// One artifact as a request names it: registry, package, and the version
/// (cargo) or tarball file name (npm).
pub type ArtifactKey = (Registry, String, String);

/// The artifact a registry path (after `/cargo` or `/npm`) names, if it names
/// one: a crate download or an npm tarball.
#[mvl::total]
pub fn artifact_key(registry: Registry, rest: &str) -> Option<ArtifactKey> {
    match registry {
        Registry::Cargo => cargo::download_target(rest)
            .map(|(name, version)| (registry, name.to_ascii_lowercase(), version)),
        Registry::Npm => npm::tarball_target(rest).map(|(package, file)| (registry, package, file)),
    }
}

/// The full path of the metadata that gives `key` its hash: the crate's
/// sparse index file, or the package's packument.
#[mvl::total]
pub fn metadata_path(key: &ArtifactKey) -> String {
    let (registry, package, _) = key;
    let rest = match registry {
        Registry::Cargo => format!("/index{}", cargo::index_path(package)),
        Registry::Npm => npm::packument_path(package),
    };
    format!("/{}{rest}", registry.name())
}

/// The artifact's name as a developer reads it, for refusals and the log.
#[mvl::total]
pub fn describe(key: &ArtifactKey) -> String {
    let (registry, package, artifact) = key;
    format!("{package} {artifact} from the {} registry", registry.name())
}

/// The hashes current metadata gives each artifact, shared by one layer's
/// request threads.
#[derive(Debug, Clone, Default)]
pub struct References(Arc<Mutex<HashMap<ArtifactKey, NativeHash>>>);

impl References {
    /// The recorded hash for `key`, if metadata that named it has been seen.
    #[mvl::total]
    pub fn lookup(&self, key: &ArtifactKey) -> Option<NativeHash> {
        self.0.lock().ok()?.get(key).cloned()
    }

    /// The hash for `key`: recorded, or read from the metadata `fetch`
    /// returns for [`metadata_path`] (a 200 body, or `None`).
    #[mvl::partial]
    pub fn expected<F>(&self, key: &ArtifactKey, fetch: F) -> Option<NativeHash>
    where
        F: FnOnce(&str) -> Option<Vec<u8>>,
    {
        if let Some(native) = self.lookup(key) {
            return Some(native);
        }
        let path = metadata_path(key);
        let body = fetch(&path)?;
        let rest = path
            .strip_prefix(&format!("/{}", key.0.name()))
            .unwrap_or(&path)
            .to_string();
        self.observe(key.0, &rest, &body);
        self.lookup(key)
    }

    /// Record every version's hash from a metadata body at `rest` (the path
    /// after `/cargo` or `/npm`). Metadata that doesn't parse records nothing.
    #[mvl::total]
    pub fn observe(&self, registry: Registry, rest: &str, body: &[u8]) {
        let entries = match registry {
            Registry::Cargo => match cargo::route(rest) {
                Some(cargo::Route::Index(path)) => {
                    let package = path.rsplit('/').next().unwrap_or("").to_string();
                    cargo::index_cksums(body).ok().map(|e| (package, e))
                }
                _ => None,
            },
            Registry::Npm => npm::packument_name(rest).and_then(|package| {
                json::parse(body)
                    .ok()
                    .and_then(|doc| npm::tarball_integrities(&doc).ok())
                    .map(|e| (package, e))
            }),
        };
        let Some((package, entries)) = entries else {
            return;
        };
        if let Ok(mut map) = self.0.lock() {
            for (artifact, native) in entries {
                map.insert((registry, package.clone(), artifact), native);
            }
        }
    }
}
