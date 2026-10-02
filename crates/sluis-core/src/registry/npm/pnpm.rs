//! `pnpm-lock.yaml` (E4-S11): the packages it locks, from its `packages:`
//! section, for lockfile versions 5 to 9. Not a YAML parser: the lines pnpm
//! writes, read as pnpm writes them. A package's hash is its
//! `resolution.integrity`; a `tarball` outside the registry, a git
//! repository or a directory is a non-registry source.

use super::REGISTRY_PREFIX;
use crate::hash::Sha512;
use crate::lockfile::LockError;
use crate::model::{LockSource, LockfileEntry, NativeHash};

/// A package being read: its key's line, name, version and resolution.
type Pending = (usize, String, String, Vec<(String, String)>);

/// Every package in a `pnpm-lock.yaml`.
#[mvl::total]
pub fn pnpm_lock(text: &str) -> Result<Vec<LockfileEntry>, LockError> {
    let version5 = text
        .lines()
        .find_map(|l| l.strip_prefix("lockfileVersion:"))
        .map(|v| v.trim().trim_matches(['\'', '"']).starts_with('5'))
        .unwrap_or(false);
    let mut entries = Vec::new();
    let mut in_packages = false;
    let mut current: Option<Pending> = None;
    let mut in_resolution = false;
    for (index, line) in text.lines().enumerate() {
        let number = index.saturating_add(1);
        if [line.trim().is_empty(), line.trim_start().starts_with('#')].contains(&true) {
            continue;
        }
        let indent = line.len().saturating_sub(line.trim_start().len());
        if indent == 0 {
            if let Some(done) = current.take() {
                entries.push(entry(done)?);
            }
            in_packages = line.trim_end() == "packages:";
            continue;
        }
        if !in_packages {
            continue;
        }
        let content = line.trim();
        if indent == 2 {
            if let Some(done) = current.take() {
                entries.push(entry(done)?);
            }
            let key = content.strip_suffix(':').ok_or(LockError::Syntax {
                line: number,
                what: "a package key ends with `:`",
            })?;
            let (name, version) = name_version(key, version5).ok_or(LockError::Syntax {
                line: number,
                what: "a package key names no version",
            })?;
            current = Some((number, name, version, Vec::new()));
            in_resolution = false;
            continue;
        }
        let Some((_, _, _, resolution)) = current.as_mut() else {
            continue;
        };
        match (indent, content.split_once(':')) {
            (4, Some(("resolution", rest))) => {
                let rest = rest.trim();
                in_resolution = rest.is_empty();
                if let Some(map) = rest.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
                    for pair in map.split(',') {
                        if let Some((k, v)) = pair.split_once(':') {
                            resolution.push((k.trim().to_string(), unquote(v.trim())));
                        }
                    }
                }
            }
            (4, _) => in_resolution = false,
            (6, Some((k, v))) if in_resolution => {
                resolution.push((k.trim().to_string(), unquote(v.trim())));
            }
            _ => {}
        }
    }
    if let Some(done) = current.take() {
        entries.push(entry(done)?);
    }
    Ok(entries)
}

/// A package key's name and version: `/name@1.0.0(peer@2)` (6 to 8),
/// `name@1.0.0` or `'@scope/name@1.0.0'` (9), `/name/1.0.0_peer@2` (5).
#[mvl::total]
fn name_version(key: &str, version5: bool) -> Option<(String, String)> {
    let key = unquote(key);
    let key = key.strip_prefix('/').unwrap_or(&key);
    let key = key.split('(').next().unwrap_or(key);
    if version5 {
        let key = key.split('_').next().unwrap_or(key);
        let (name, version) = key.rsplit_once('/')?;
        return Some((name.to_string(), version.to_string()));
    }
    let at = key.get(1..)?.rfind('@')?.saturating_add(1);
    let (name, version) = (key.get(..at)?, key.get(at.saturating_add(1)..)?);
    (!name.is_empty() && !version.is_empty()).then(|| (name.to_string(), version.to_string()))
}

#[mvl::total]
fn unquote(text: &str) -> String {
    text.trim().trim_matches(['\'', '"']).to_string()
}

/// The entry for one package, from its resolution.
#[mvl::total]
fn entry((line, name, version, resolution): Pending) -> Result<LockfileEntry, LockError> {
    let get = |k: &str| {
        resolution
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
    };
    let integrity = get("integrity");
    let tarball = get("tarball");
    let elsewhere = match (get("repo"), get("directory"), &tarball) {
        (Some(repo), _, _) => Some(format!("git+{repo}#{}", get("commit").unwrap_or_default())),
        (None, Some(directory), _) => Some(format!("file:{directory}")),
        (None, None, Some(url)) if !url.starts_with(REGISTRY_PREFIX) => Some(url.clone()),
        _ => None,
    };
    let unresolved = [integrity.is_none(), elsewhere.is_none()];
    if let Some(source) = elsewhere
        .or_else(|| (!unresolved.contains(&false)).then(|| format!("unresolved (line {line})")))
    {
        return Ok(LockfileEntry {
            name,
            version,
            native_hash: None,
            hashes: Vec::new(),
            source: LockSource::NonRegistry { source },
            checksum_note: None,
        });
    }
    let native_hash = match integrity {
        Some(i) => Some(NativeHash::Npm(
            Sha512::from_integrity(&i).map_err(LockError::Hash)?,
        )),
        None => None,
    };
    Ok(LockfileEntry {
        name,
        version,
        native_hash,
        hashes: Vec::new(),
        source: LockSource::Registry {
            url: tarball.unwrap_or_else(|| REGISTRY_PREFIX.to_string()),
        },
        checksum_note: None,
    })
}
