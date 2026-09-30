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
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// One artifact as a request names it: registry, package, and the version
/// (cargo) or tarball file name (npm). Unlike [`crate::model::ArtifactId`],
/// whose third part is always the version, npm's `artifact` is the file name,
/// because that is what a request and a lockfile carry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ArtifactKey {
    pub registry: Registry,
    pub package: String,
    pub artifact: String,
}

/// The artifact a registry path (after `/cargo` or `/npm`) names, if it names
/// one: a crate download or an npm tarball.
#[mvl::total]
pub fn artifact_key(registry: Registry, rest: &str) -> Option<ArtifactKey> {
    match registry {
        Registry::Cargo => cargo::download_target(rest).map(|(name, version)| ArtifactKey {
            registry,
            package: name.to_ascii_lowercase(),
            artifact: version,
        }),
        Registry::Npm => npm::tarball_target(rest).map(|(package, file)| ArtifactKey {
            registry,
            package,
            artifact: file,
        }),
    }
}

/// The package a registry path (after `/cargo` or `/npm`) is about: an
/// artifact's, an index file's or a packument's.
#[mvl::total]
pub fn package_name(registry: Registry, rest: &str) -> Option<String> {
    if let Some(key) = artifact_key(registry, rest) {
        return Some(key.package);
    }
    match registry {
        Registry::Cargo => match cargo::route(rest)? {
            cargo::Route::Index(path) => path.rsplit('/').next().map(str::to_string),
            cargo::Route::Config | cargo::Route::Download(_) => None,
        },
        Registry::Npm => npm::packument_name(rest),
    }
}

/// The artifact's registry, package and version: cargo's version, or the
/// version in an npm tarball's file name. The inverse is [`artifact_name`].
#[mvl::total]
pub fn artifact_id(key: &ArtifactKey) -> Option<(Registry, String, String)> {
    let version = match key.registry {
        Registry::Cargo => Some(key.artifact.clone()),
        Registry::Npm => npm::tarball_version(&key.package, &key.artifact),
    }?;
    Some((key.registry, key.package.clone(), version))
}

/// The artifact part of a key for a package version: the inverse of
/// [`artifact_id`].
#[mvl::total]
pub fn artifact_name(id: &(Registry, String, String)) -> String {
    match id.0 {
        Registry::Cargo => id.2.clone(),
        Registry::Npm => npm::tarball_file(&id.1, &id.2),
    }
}

/// The full path of the metadata that gives `key` its hash: the crate's
/// sparse index file, or the package's packument.
#[mvl::total]
pub fn metadata_path(key: &ArtifactKey) -> String {
    let rest = match key.registry {
        Registry::Cargo => format!("/index{}", cargo::index_path(&key.package)),
        Registry::Npm => npm::packument_path(&key.package),
    };
    format!("/{}{rest}", key.registry.name())
}

/// The artifact's name as a developer reads it, for refusals and the log.
#[mvl::total]
pub fn describe(key: &ArtifactKey) -> String {
    format!(
        "{} {} from the {} registry",
        key.package,
        key.artifact,
        key.registry.name()
    )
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
            .strip_prefix(&format!("/{}", key.registry.name()))
            .unwrap_or(&path)
            .to_string();
        self.observe(key.registry, &rest, &body);
        self.lookup(key)
    }

    /// Record one reference directly: from a lockfile, for offline mode.
    #[mvl::total]
    pub fn insert(&self, key: ArtifactKey, native: NativeHash) {
        if let Ok(mut map) = self.0.lock() {
            map.insert(key, native);
        }
    }

    /// Every recorded reference, sorted, for writing out.
    #[mvl::total]
    pub fn entries(&self) -> Vec<(ArtifactKey, NativeHash)> {
        let mut out: Vec<_> = self
            .0
            .lock()
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        out.sort_by(|a, b| {
            let (a, b) = (&a.0, &b.0);
            (a.registry.name(), &a.package, &a.artifact).cmp(&(
                b.registry.name(),
                &b.package,
                &b.artifact,
            ))
        });
        out
    }

    /// References saved by [`References::save`], or none if the file is
    /// missing; lines that don't parse are skipped. The file lives in the
    /// state directory, never in the cache, so a restored CI cache can't bring
    /// references (and with them, permission to serve a blob) along.
    #[mvl::partial]
    pub fn load(path: &Path) -> io::Result<References> {
        let refs = References::default();
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(refs),
            Err(e) => return Err(e),
        };
        for line in text.lines() {
            let mut fields = line.split('\t');
            let (Some(registry), Some(package), Some(artifact), Some(hash)) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let (Some(registry), Some(native)) = (
                Registry::from_name(registry),
                NativeHash::from_description(hash),
            ) else {
                continue;
            };
            refs.insert(
                ArtifactKey {
                    registry,
                    package: package.to_string(),
                    artifact: artifact.to_string(),
                },
                native,
            );
        }
        Ok(refs)
    }

    /// Write every reference to `path` (user-only), replacing it atomically.
    #[mvl::partial]
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let mut text = String::new();
        for (key, native) in self.entries() {
            text.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                key.registry.name(),
                key.package,
                key.artifact,
                native.describe()
            ));
        }
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent directory"))?;
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        let temp = path.with_extension(format!("tmp-{}", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temp, path)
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
            Registry::Npm => {
                let package = npm::packument_name(rest);
                package.zip(
                    json::parse(body)
                        .ok()
                        .and_then(|doc| npm::tarball_integrities(&doc).ok()),
                )
            }
        };
        let Some((package, entries)) = entries else {
            return;
        };
        if let Ok(mut map) = self.0.lock() {
            // Metadata is the authority for its own package: a version it no
            // longer lists (held, recalled, unpublished) is no longer a
            // reference, so nothing cached for it is served.
            map.retain(|k, _| !(k.registry == registry && k.package == package));
            for (artifact, native) in entries {
                map.insert(
                    ArtifactKey {
                        registry,
                        package: package.clone(),
                        artifact,
                    },
                    native,
                );
            }
        }
    }
}
