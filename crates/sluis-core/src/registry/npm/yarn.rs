//! `yarn.lock` (E4-S11), both formats: v1 (`# yarn lockfile v1`, each entry
//! with its `resolved` URL and `integrity`) and berry (yarn 2 and later,
//! with `__metadata:`, each entry with a `resolution` and a checksum of
//! yarn's own). Read as yarn writes them, line by line.
//!
//! Berry's checksum is a hash of yarn's own archive, not the registry's
//! integrity, so a berry entry has no native hash: it is checked by name and
//! version only, and says so ([`LockfileEntry::checksum_note`]). The
//! project's own `workspace:` entries are not dependencies and are left out.

use super::REGISTRY_PREFIX;
use crate::hash::Sha512;
use crate::lockfile::LockError;
use crate::model::{LockSource, LockfileEntry, NativeHash};

/// yarn's own mirror of the npm registry, which v1 lockfiles name.
const YARN_REGISTRY: &str = "https://registry.yarnpkg.com/";

const BERRY_NOTE: &str = "yarn berry records a checksum of its own, not the registry's";

/// An entry being read: its header's line and first spec, and its fields.
type Pending = (usize, String, Vec<(String, String)>);

/// Every package in a `yarn.lock`, either format.
#[mvl::total]
pub fn yarn_lock(text: &str) -> Result<Vec<LockfileEntry>, LockError> {
    let berry = text.lines().any(|l| l.trim_end() == "__metadata:");
    let mut entries = Vec::new();
    let mut current: Option<Pending> = None;
    for (index, line) in text.lines().enumerate() {
        let number = index.saturating_add(1);
        if [line.trim().is_empty(), line.starts_with('#')].contains(&true) {
            continue;
        }
        if !line.starts_with(' ') {
            if let Some(done) = current.take() {
                entries.extend(entry(done, berry)?);
            }
            let header = line.trim_end().strip_suffix(':').ok_or(LockError::Syntax {
                line: number,
                what: "an entry header ends with `:`",
            })?;
            if header == "__metadata" {
                continue;
            }
            let first = header
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"');
            current = Some((number, first.to_string(), Vec::new()));
            continue;
        }
        // Only the entry's own fields, two spaces in; deeper lines are its
        // dependency lists.
        let direct = line.starts_with("  ") && !line.starts_with("   ");
        let Some((_, _, fields)) = current.as_mut() else {
            continue;
        };
        if direct {
            let content = line.trim();
            let split = if berry {
                content.split_once(':')
            } else {
                content.split_once(' ')
            };
            if let Some((key, value)) = split {
                fields.push((
                    key.trim().to_string(),
                    value.trim().trim_matches('"').to_string(),
                ));
            }
        }
    }
    if let Some(done) = current.take() {
        entries.extend(entry(done, berry)?);
    }
    Ok(entries)
}

/// The package name in a spec or resolution (`ms@^2.1.1`,
/// `@scope/name@npm:1.0.0`): up to the first `@` that isn't a scope's.
#[mvl::total]
fn name_of(spec: &str) -> Option<(String, String)> {
    let at = spec.get(1..)?.find('@')?.saturating_add(1);
    Some((
        spec.get(..at)?.to_string(),
        spec.get(at.saturating_add(1)..)?.to_string(),
    ))
}

/// The entry for one header, or none for a workspace of the project.
#[mvl::total]
fn entry((line, spec, fields): Pending, berry: bool) -> Result<Option<LockfileEntry>, LockError> {
    let get = |k: &str| {
        fields
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
    };
    let version = get("version").ok_or(LockError::Syntax {
        line,
        what: "an entry has no version",
    })?;
    if berry {
        let resolution = get("resolution").unwrap_or_else(|| spec.clone());
        let (name, reference) = name_of(&resolution).ok_or(LockError::Syntax {
            line,
            what: "a resolution names no package",
        })?;
        if reference.starts_with("workspace:") {
            return Ok(None);
        }
        let source = match reference.starts_with("npm:") {
            true => LockSource::Registry {
                url: YARN_REGISTRY.to_string(),
            },
            false => LockSource::NonRegistry {
                source: resolution.clone(),
            },
        };
        return Ok(Some(LockfileEntry {
            name,
            version,
            native_hash: None,
            hashes: Vec::new(),
            checksum_note: matches!(source, LockSource::Registry { .. })
                .then(|| BERRY_NOTE.to_string()),
            source,
        }));
    }
    let (name, _) = name_of(&spec).ok_or(LockError::Syntax {
        line,
        what: "an entry names no package",
    })?;
    let resolved = get("resolved").unwrap_or_default();
    // The `#sha1` fragment v1 adds to the URL.
    let url = resolved.split('#').next().unwrap_or("").to_string();
    let registry = [
        url.starts_with(YARN_REGISTRY),
        url.starts_with(REGISTRY_PREFIX),
    ]
    .contains(&true);
    if !registry {
        return Ok(Some(LockfileEntry {
            name,
            version,
            native_hash: None,
            hashes: Vec::new(),
            source: LockSource::NonRegistry {
                source: if resolved.is_empty() {
                    "unresolved".to_string()
                } else {
                    resolved
                },
            },
            checksum_note: None,
        }));
    }
    let native_hash = match get("integrity") {
        Some(i) => Some(NativeHash::Npm(
            Sha512::from_integrity(&i).map_err(LockError::Hash)?,
        )),
        None => None,
    };
    Ok(Some(LockfileEntry {
        name,
        version,
        native_hash,
        hashes: Vec::new(),
        source: LockSource::Registry { url },
        checksum_note: None,
    }))
}
