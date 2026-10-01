//! Finding and reading the lockfiles an audit covers (E2b-S5, E4-S11):
//! `Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml` and `yarn.lock`
//! under the given paths.

use crate::lockfile::LockError;
use std::fs;
use std::path::{Path, PathBuf};

use crate::lockfile::{cargo_lock, package_lock, pnpm_lock, yarn_lock};
use crate::model::LockfileEntry;
use crate::registry::Registry;

/// How many directory levels below a root are searched.
const MAX_DEPTH: usize = 8;

/// Directories that hold other people's lockfiles, or none of ours.
const SKIPPED: [&str; 3] = ["node_modules", "target", ".git"];

/// A lockfile and the registry it locks packages from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub path: PathBuf,
    pub registry: Registry,
}

#[mvl::total]
fn registry_of(file_name: &str) -> Option<Registry> {
    match file_name {
        "Cargo.lock" => Some(Registry::Cargo),
        "package-lock.json" | "pnpm-lock.yaml" | "yarn.lock" => Some(Registry::Npm),
        _ => None,
    }
}

/// Every lockfile at or under `roots`, sorted. A root that is a file must be a
/// lockfile; a root that is a directory is searched.
#[mvl::partial]
pub fn discover(roots: &[PathBuf]) -> Result<Vec<Found>, String> {
    let mut found = Vec::new();
    for root in roots {
        let meta = fs::metadata(root).map_err(|e| format!("{}: {e}", root.display()))?;
        if meta.is_file() {
            let name = root.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let registry = registry_of(name).ok_or_else(|| {
                format!(
                    "{}: not a lockfile (expected Cargo.lock, package-lock.json, pnpm-lock.yaml or yarn.lock)",
                    root.display()
                )
            })?;
            found.push(Found {
                path: root.clone(),
                registry,
            });
            continue;
        }
        let mut level = vec![root.clone()];
        for _ in 0..=MAX_DEPTH {
            let mut next = Vec::new();
            for dir in &level {
                let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                for entry in entries.flatten() {
                    let path = entry.path();
                    let name = entry.file_name().to_string_lossy().to_string();
                    let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
                    if is_dir {
                        if !SKIPPED.contains(&name.as_str()) {
                            next.push(path);
                        }
                    } else if let Some(registry) = registry_of(&name) {
                        found.push(Found { path, registry });
                    }
                }
            }
            level = next;
        }
    }
    found.sort_by(|a, b| a.path.cmp(&b.path));
    found.dedup();
    Ok(found)
}

/// Every package the lockfiles lock, tagged with its registry. A lockfile
/// that can't be read or parsed is an error naming it.
#[mvl::partial]
pub fn read(found: &[Found]) -> Result<Vec<(Registry, LockfileEntry)>, String> {
    let mut locked = Vec::new();
    for lockfile in found {
        let bytes = fs::read(&lockfile.path).map_err(|e| describe(&lockfile.path, e))?;
        let name = lockfile
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        let text = String::from_utf8_lossy(&bytes);
        let entries = match (lockfile.registry, name) {
            (Registry::Cargo, _) => cargo_lock(&text),
            (Registry::Npm, "pnpm-lock.yaml") => pnpm_lock(&text),
            (Registry::Npm, "yarn.lock") => yarn_lock(&text),
            (Registry::Npm, _) => package_lock(&bytes),
            // Discovery finds no Python lockfile yet: E5-S8 (#124).
            (Registry::Pypi, _) => Err(LockError::Syntax {
                line: 0,
                what: "Python lockfiles aren't audited yet",
            }),
        }
        .map_err(|e| describe(&lockfile.path, format!("{e:?}")))?;
        locked.extend(entries.into_iter().map(|e| (lockfile.registry, e)));
    }
    Ok(locked)
}

#[mvl::partial]
fn describe(path: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", path.display())
}
