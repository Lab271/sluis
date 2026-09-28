//! Lockfiles as `sluis prefetch` reads them (E2-S5): each locked registry
//! artifact with its native hash. Offline, these are the references layer 3
//! serves from (spec 001, Req 3: "the current metadata or lockfile"). Both
//! parsers are total: a hostile lockfile is an error, never a panic.

use crate::hash::{HashError, Sha256, Sha512};
use crate::json::{self, JsonError, Value};
use crate::model::{LockfileEntry, NativeHash};
use crate::references::ArtifactKey;
use crate::registry::Registry;

/// Why a lockfile couldn't be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    /// `package-lock.json` isn't JSON.
    Json(JsonError),
    /// A recorded hash isn't valid.
    Hash(HashError),
}

/// Every registry package in a `Cargo.lock`: the `[[package]]` tables that
/// carry a `checksum` (path and git dependencies have none). Only the flat
/// `key = "value"` lines cargo writes are read.
#[mvl::total]
pub fn cargo_lock(text: &str) -> Result<Vec<LockfileEntry>, LockError> {
    let mut entries = Vec::new();
    let mut current: Vec<(String, String)> = Vec::new();
    for line in text.lines().chain(std::iter::once("[[package]]")) {
        let line = line.trim();
        if line.starts_with('[') {
            if let Some(entry) = cargo_entry(&current)? {
                entries.push(entry);
            }
            current.clear();
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let value = value.trim();
            if let Some(unquoted) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
                current.push((key.trim().to_string(), unquoted.to_string()));
            }
        }
    }
    Ok(entries)
}

#[mvl::total]
fn cargo_entry(fields: &[(String, String)]) -> Result<Option<LockfileEntry>, LockError> {
    let field = |name: &str| {
        fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let (Some(name), Some(version), Some(checksum)) =
        (field("name"), field("version"), field("checksum"))
    else {
        return Ok(None);
    };
    let hash = Sha256::from_hex(checksum).map_err(LockError::Hash)?;
    Ok(Some(LockfileEntry {
        name: name.to_string(),
        version: version.to_string(),
        native_hash: Some(NativeHash::Cargo(hash)),
        source: field("source").unwrap_or("").to_string(),
    }))
}

/// Every package in a `package-lock.json` (lockfile version 2 or 3) with a
/// `resolved` tarball URL and an `integrity`. The package name comes from its
/// `node_modules/…` key, so nested and scoped packages are named correctly.
#[mvl::total]
pub fn package_lock(bytes: &[u8]) -> Result<Vec<LockfileEntry>, LockError> {
    let doc = json::parse(bytes).map_err(LockError::Json)?;
    let Some(Value::Object(packages)) = doc.get("packages") else {
        return Ok(Vec::new());
    };
    let mut entries = Vec::new();
    for (key, package) in packages {
        let Some(name) = key.rsplit_once("node_modules/").map(|(_, n)| n) else {
            continue;
        };
        let field = |f: &str| package.get(f).and_then(Value::as_str);
        let (Some(version), Some(resolved), Some(integrity)) =
            (field("version"), field("resolved"), field("integrity"))
        else {
            continue;
        };
        let hash = Sha512::from_integrity(integrity).map_err(LockError::Hash)?;
        entries.push(LockfileEntry {
            name: name.to_string(),
            version: version.to_string(),
            native_hash: Some(NativeHash::Npm(hash)),
            source: resolved.to_string(),
        });
    }
    Ok(entries)
}

/// The reference a lockfile entry gives: which artifact, and its hash.
#[mvl::total]
pub fn reference(registry: Registry, entry: &LockfileEntry) -> Option<(ArtifactKey, NativeHash)> {
    let native = entry.native_hash.clone()?;
    // The same key `references::artifact_key` builds from a request.
    let (package, artifact) = match registry {
        Registry::Cargo => (entry.name.to_ascii_lowercase(), entry.version.clone()),
        Registry::Npm => (
            entry.name.clone(),
            entry.source.rsplit('/').next()?.to_string(),
        ),
    };
    Some(((registry, package, artifact), native))
}
