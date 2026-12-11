//! Finding and reading the lockfiles an audit covers (E2b-S5, E4-S11):
//! `Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`,
//! `uv.lock`, `pylock.toml`, a hash-pinned `requirements.txt`, and `go.sum`
//! with the `replace` directives of its `go.mod`, under the given paths.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::lockfile::{
    cargo_lock, go_mod, go_sum, package_lock, pnpm_lock, pylock_toml, requirements_txt, uv_lock,
    yarn_lock,
};
use crate::model::{LockSource, LockfileEntry};
use crate::registry::Registry;

/// How many directory levels below a root are searched.
const MAX_DEPTH: usize = 8;

/// Directories that hold other people's lockfiles, or none of ours.
const SKIPPED: [&str; 5] = ["node_modules", "target", ".git", ".venv", "vendor"];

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
        "uv.lock" | "pylock.toml" | "requirements.txt" => Some(Registry::Pypi),
        "go.sum" | "go.mod" => Some(Registry::Go),
        name if ![name.starts_with("pylock."), name.ends_with(".toml")].contains(&false) => {
            Some(Registry::Pypi)
        }
        _ => None,
    }
}

/// Whether `path` is a requirements file that pins nothing by hash, so is
/// no lockfile: only a `requirements.txt` is asked (and read).
#[mvl::partial]
pub fn not_hash_pinned(name: &str, path: &Path) -> bool {
    match name {
        "requirements.txt" => !has_hashes(path),
        _ => false,
    }
}

/// Whether a requirements file pins by hash (`--hash=`).
#[mvl::partial]
fn has_hashes(path: &Path) -> bool {
    fs::read_to_string(path).is_ok_and(|text| text.contains("--hash="))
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
                    "{}: not a lockfile (expected Cargo.lock, package-lock.json, pnpm-lock.yaml, yarn.lock, uv.lock, pylock.toml, requirements.txt, go.sum or go.mod)",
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
                        // A requirements.txt without hashes pins nothing the
                        // audit can check: found only when hash-pinned (a
                        // file named on the command line is always read).
                        if not_hash_pinned(&name, &path) {
                            continue;
                        }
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

/// `found` without the lockfiles under a directory the policy skips (#445).
/// A skip is relative to the root the lockfile was found under, so
/// `tests/fixtures` leaves out `<root>/tests/fixtures/…` and nothing deeper
/// that merely has that name.
#[mvl::total]
pub fn without_skipped(
    found: Vec<Found>,
    roots: &[PathBuf],
    skips: &[crate::policy::AuditSkip],
) -> Vec<Found> {
    found
        .into_iter()
        .filter(|f| {
            !roots.iter().any(|root| {
                f.path.strip_prefix(root).is_ok_and(|below| {
                    skips
                        .iter()
                        .any(|skip| below.starts_with(Path::new(&skip.path)))
                })
            })
        })
        .collect()
}

/// What the lockfiles found leave out of the audit, as findings that don't
/// fail: a Go project with a `vendor/modules.txt` builds from the sources
/// in that directory, which sluis doesn't read.
#[mvl::partial]
pub fn notes(found: &[Found]) -> Vec<super::Finding> {
    let mut out = Vec::new();
    for lockfile in found.iter().filter(|f| f.registry == Registry::Go) {
        let vendored = lockfile
            .path
            .parent()
            .is_some_and(|dir| dir.join("vendor").join("modules.txt").is_file());
        if vendored {
            out.push(super::Finding {
            kind: None,
                rule: "not-checked",
                registry: Registry::Go,
                name: "vendor/".to_string(),
                version: "*".to_string(),
                fails: false,
                detail: format!(
                    "{} builds from vendor/, whose sources this audit doesn't read",
                    lockfile
                        .path
                        .parent()
                        .map_or_else(|| ".".to_string(), |d| d.display().to_string())
                ),
                advice: "the modules in go.sum are audited as locked; check what is vendored when it changes".to_string(),
            });
        }
    }
    out
}

/// Every package the lockfiles lock, tagged with its registry. A lockfile
/// that can't be read or parsed is an error naming it.
#[mvl::partial]
pub fn read(found: &[Found]) -> Result<Vec<(Registry, LockfileEntry)>, String> {
    read_where(found, false)
}

/// The lockfiles that lock each package, by registry name, package and
/// version (#450). A lockfile that can't be read is left out: [`read`] has
/// already reported it.
#[mvl::partial]
pub fn locations(found: &[Found]) -> BTreeMap<(String, String, String), Vec<PathBuf>> {
    let mut out: BTreeMap<(String, String, String), Vec<PathBuf>> = BTreeMap::new();
    for lockfile in found {
        for (registry, entry) in read(std::slice::from_ref(lockfile)).unwrap_or_default() {
            let paths = out
                .entry((registry.name().to_string(), entry.name, entry.version))
                .or_default();
            if !paths.contains(&lockfile.path) {
                paths.push(lockfile.path.clone());
            }
        }
    }
    out
}

/// The repository's own packages the lockfiles list (workspace members),
/// the ones [`read`] leaves out.
#[mvl::partial]
pub fn read_own(found: &[Found]) -> Result<Vec<(Registry, LockfileEntry)>, String> {
    read_where(found, true)
}

/// The lockfiles' packages that are (`own`) or are not the repository's own.
#[mvl::partial]
fn read_where(found: &[Found], own: bool) -> Result<Vec<(Registry, LockfileEntry)>, String> {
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
            (Registry::Pypi, "uv.lock") => uv_lock(&text),
            (Registry::Pypi, "requirements.txt") => requirements_txt(&text),
            (Registry::Pypi, _) => pylock_toml(&text),
            (Registry::Go, "go.mod") => go_mod(&text),
            (Registry::Go, _) => go_sum(&text),
        }
        .map_err(|e| describe(&lockfile.path, format!("{e:?}")))?;
        let crates = match name {
            "Cargo.lock" => own_crates(&lockfile.path),
            _ => Vec::new(),
        };
        locked.extend(
            entries
                .into_iter()
                .filter(|e| is_own(name, &crates, e) == own)
                .map(|e| (lockfile.registry, e)),
        );
    }
    Ok(locked)
}

/// Whether a locked package is the repository's own code, under the
/// lockfile's directory (#182): a cargo package with no source whose crate is
/// in `crates`, or an npm workspace package (`link`, a relative `resolved`
/// that stays inside). It is no dependency, so no source check applies; a
/// path or link out of the tree is still a non-registry source.
#[mvl::total]
fn is_own(file_name: &str, crates: &[String], entry: &LockfileEntry) -> bool {
    let LockSource::NonRegistry { source } = &entry.source else {
        return false;
    };
    match file_name {
        "Cargo.lock" => ![source == "path", crates.contains(&entry.name)].contains(&false),
        "package-lock.json" => in_tree(source),
        _ => false,
    }
}

/// Whether `resolved` is a relative path that doesn't leave its directory:
/// no scheme (`file:`, `git+…`, `https:`), not absolute, no `..`.
#[mvl::total]
fn in_tree(resolved: &str) -> bool {
    let escapes = resolved.split(['/', '\\']).any(|part| part == "..");
    ![
        !resolved.is_empty(),
        !resolved.contains(':'),
        !resolved.starts_with(['/', '\\']),
        !escapes,
    ]
    .contains(&false)
}

/// The `[package] name` of every `Cargo.toml` under the directory of the
/// `Cargo.lock` at `lockfile`. A manifest that can't be read is left out, so
/// its crate is checked as a non-registry source, never waved through.
#[mvl::partial]
fn own_crates(lockfile: &Path) -> Vec<String> {
    let mut names = Vec::new();
    // A bare `Cargo.lock` has an empty parent: the working directory.
    let root = match lockfile.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let mut level = vec![root.to_path_buf()];
    for _ in 0..=MAX_DEPTH {
        let mut next = Vec::new();
        for dir in &level {
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let file_name = entry.file_name().to_string_lossy().to_string();
                let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
                if is_dir {
                    if !SKIPPED.contains(&file_name.as_str()) {
                        next.push(entry.path());
                    }
                } else if file_name == "Cargo.toml" {
                    let manifest = fs::read_to_string(entry.path()).unwrap_or_default();
                    names.extend(package_name(&manifest));
                }
            }
        }
        level = next;
    }
    names
}

/// The `name` in a `Cargo.toml`'s `[package]` table, as a quoted string.
#[mvl::total]
pub fn package_name(manifest: &str) -> Option<String> {
    let mut in_package = false;
    for raw in manifest.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if ![in_package, key.trim() == "name"].contains(&false) {
            let value = value.trim();
            return ['"', '\'']
                .iter()
                .find_map(|q| value.strip_prefix(*q)?.strip_suffix(*q))
                .map(str::to_string);
        }
    }
    None
}

#[mvl::partial]
fn describe(path: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", path.display())
}
