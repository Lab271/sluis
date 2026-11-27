//! Python's lockfiles for the audit (E5-S8; ADR-0014): `uv.lock`,
//! `pylock.toml` (PEP 751) and a hash-pinned `requirements.txt`. The audit
//! judges by name, version and file hash, never by URL, so a lockfile
//! written through sluis (its fixed loopback index), a canonical one and a
//! hash-pinned export all read the same. Not TOML or requirements parsers:
//! the lines these tools write, read as they write them. A version pins
//! several files (an sdist and a wheel per platform), so an entry lists
//! every hash in [`LockfileEntry::hashes`] and has no single one.

use crate::hash::Sha256;
use crate::lockfile::LockError;
use crate::model::{LockSource, LockfileEntry, NativeHash};

/// The index a registry-source lock entry names that is pypi.org itself or
/// sluis's fixed loopback index (ADR-0014): the ones an audit can ask.
#[mvl::total]
pub fn is_public_index(url: &str) -> bool {
    let url = url.trim_end_matches('/');
    if matches!(
        url,
        "https://pypi.org/simple" | "https://pypi.python.org/simple"
    ) {
        return true;
    }
    let local = url
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| url.strip_prefix("http://localhost:"));
    local.is_some_and(|rest| {
        rest.split_once('/').is_some_and(|(port, path)| {
            ![port.parse::<u16>().is_ok(), path == "pypi/simple"].contains(&false)
        })
    })
}

/// `sha256:<hex>` as `uv.lock` writes a hash, or the bare hex of
/// `pylock.toml` and a requirement's `--hash=sha256:<hex>`.
#[mvl::total]
fn sha256(text: &str, line: usize) -> Result<NativeHash, LockError> {
    let hex = text.strip_prefix("sha256:").unwrap_or(text);
    Sha256::from_hex(hex)
        .map(NativeHash::Pypi)
        .map_err(LockError::Hash)
        .map_err(|e| match e {
            // A hash in another algorithm is not one sluis can check.
            LockError::Hash(_)
                if ![!text.starts_with("sha256:"), text.contains(':')].contains(&false) =>
            {
                LockError::Syntax {
                    line,
                    what: "a hash in an algorithm other than sha256",
                }
            }
            other => other,
        })
}

/// Every `key = "value"` value in `line`, in order: the fields of inline
/// tables such as `{ url = "…", hash = "sha256:…" }`.
#[mvl::total]
fn quoted_values(line: &str, key: &str) -> Vec<String> {
    let needle = format!("{key} = \"");
    line.split(needle.as_str())
        .skip(1)
        .filter_map(|rest| rest.split_once('"').map(|(value, _)| value.to_string()))
        .collect()
}

/// A package being read.
#[derive(Default)]
struct Pending {
    line: usize,
    name: String,
    version: String,
    source: Option<LockSource>,
    hashes: Vec<NativeHash>,
}

#[mvl::total]
fn finish(pending: Pending) -> Result<Option<LockfileEntry>, LockError> {
    if pending.name.is_empty() {
        return Ok(None);
    }
    // The project itself and its workspace members have no version to
    // check against an index, only a source to flag.
    let source = pending.source.unwrap_or(LockSource::NonRegistry {
        source: "path".to_string(),
    });
    Ok(Some(LockfileEntry {
        name: pending.name,
        version: pending.version,
        native_hash: None,
        hashes: pending.hashes,
        source,
        checksum_note: None,
    }))
}

/// A `source = { … }` of `uv.lock`: a registry, or something that isn't.
#[mvl::total]
fn uv_source(line: &str) -> LockSource {
    if let Some(url) = quoted_values(line, "registry").first() {
        return LockSource::Registry { url: url.clone() };
    }
    for kind in ["git", "url", "path", "directory", "editable", "virtual"] {
        if let Some(value) = quoted_values(line, kind).first() {
            return LockSource::NonRegistry {
                source: format!("{kind}+{value}"),
            };
        }
    }
    LockSource::NonRegistry {
        source: "unknown".to_string(),
    }
}

/// Every `[[package]]` in a `uv.lock`, in file order. The index it names is
/// a registry source; a git, URL, path, directory, editable or virtual
/// source is [`LockSource::NonRegistry`], never skipped. The hashes are
/// those of its `sdist` and `wheels`.
#[mvl::total]
pub fn uv_lock(text: &str) -> Result<Vec<LockfileEntry>, LockError> {
    let mut entries = Vec::new();
    let mut current = Pending::default();
    let mut in_package = false;
    for (index, line) in text.lines().enumerate() {
        let number = index.saturating_add(1);
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            entries.extend(finish(std::mem::take(&mut current))?);
            current.line = number;
            in_package = true;
            continue;
        }
        if ![trimmed.starts_with('['), !line.starts_with(' ')].contains(&false) {
            // `[package.metadata]` and the like: no files in there.
            in_package = false;
            continue;
        }
        if !in_package {
            continue;
        }
        if !line.starts_with(' ') {
            if let Some(name) = trimmed.strip_prefix("name = \"") {
                current.name = name.trim_end_matches('"').to_string();
            } else if let Some(version) = trimmed.strip_prefix("version = \"") {
                current.version = version.trim_end_matches('"').to_string();
            } else if trimmed.starts_with("source = ") {
                current.source = Some(uv_source(trimmed));
            }
        }
        for hash in quoted_values(trimmed, "hash") {
            current.hashes.push(sha256(&hash, number)?);
        }
    }
    entries.extend(finish(current)?);
    Ok(entries)
}

/// Every `[[packages]]` in a `pylock.toml` (PEP 751), in file order. A
/// package with a `vcs`, `directory` or `archive` is a non-registry source;
/// its hashes are those of its `sdist`, `wheels` and `archive`.
#[mvl::total]
pub fn pylock_toml(text: &str) -> Result<Vec<LockfileEntry>, LockError> {
    let mut entries = Vec::new();
    let mut current = Pending::default();
    let mut in_package = false;
    let mut index_url: Option<String> = None;
    for (line_index, line) in text.lines().enumerate() {
        let number = line_index.saturating_add(1);
        let trimmed = line.trim();
        if trimmed == "[[packages]]" {
            entries.extend(finish(std::mem::take(&mut current))?);
            current.line = number;
            index_url = None;
            in_package = true;
            continue;
        }
        if ![
            trimmed.starts_with('['),
            !trimmed.starts_with("[[packages."),
            !line.starts_with(' '),
        ]
        .contains(&false)
        {
            // A table of the package (`[packages.vcs]`) stays in it; another
            // top-level table ends it.
            if !trimmed.starts_with("[packages.") {
                in_package = false;
            }
        }
        if !in_package {
            continue;
        }
        if ![!line.starts_with(' '), !trimmed.starts_with('[')].contains(&false) {
            if let Some(name) = trimmed.strip_prefix("name = \"") {
                current.name = name.trim_end_matches('"').to_string();
            } else if let Some(version) = trimmed.strip_prefix("version = \"") {
                current.version = version.trim_end_matches('"').to_string();
            } else if let Some(index) = trimmed.strip_prefix("index = \"") {
                index_url = Some(index.trim_end_matches('"').to_string());
            }
        }
        for kind in ["vcs", "directory", "archive"] {
            let table = format!("[packages.{kind}]");
            if [
                trimmed == table,
                trimmed.starts_with(&format!("{kind} = {{")),
            ]
            .contains(&true)
            {
                current.source = Some(LockSource::NonRegistry {
                    source: kind.to_string(),
                });
            }
        }
        for hash in quoted_values(trimmed, "sha256") {
            current.hashes.push(sha256(&hash, number)?);
        }
        if current.source.is_none() {
            if let Some(url) = &index_url {
                current.source = Some(LockSource::Registry { url: url.clone() });
            }
        }
    }
    entries.extend(finish(current)?);
    // A package with no `index` was installed from files named by URL: a
    // registry's by their host, which an audit by hash and version doesn't
    // need; it is audited as the public index's.
    for entry in &mut entries {
        if matches!(&entry.source, LockSource::NonRegistry { source } if source == "path") {
            entry.source = LockSource::Registry {
                url: "https://pypi.org/simple".to_string(),
            };
        }
    }
    Ok(entries)
}

/// Every `name==version` of a hash-pinned `requirements.txt`, with its
/// `--hash=` options (on the line or continued with `\`). A requirement
/// that is not pinned to a version, or a URL, VCS or path requirement, is a
/// non-registry source, never skipped.
#[mvl::total]
pub fn requirements_txt(text: &str) -> Result<Vec<LockfileEntry>, LockError> {
    let mut entries = Vec::new();
    // Join continuation lines: a requirement and its hashes are one logical
    // line.
    let mut logical: Vec<(usize, String)> = Vec::new();
    let mut open = false;
    for (index, line) in text.lines().enumerate() {
        let number = index.saturating_add(1);
        let (content, continues) = match line.strip_suffix('\\') {
            Some(content) => (content, true),
            None => (line, false),
        };
        let content = content.split(" #").next().unwrap_or(content);
        match (open, logical.last_mut()) {
            (true, Some((_, joined))) => {
                joined.push(' ');
                joined.push_str(content.trim());
            }
            _ => logical.push((number, content.trim().to_string())),
        }
        open = continues;
    }
    for (number, line) in logical {
        if [
            line.is_empty(),
            line.starts_with('#'),
            ![line.starts_with('-'), !line.contains("==")].contains(&false),
        ]
        .contains(&true)
        {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(requirement) = parts.next() else {
            continue;
        };
        let mut hashes = Vec::new();
        for option in parts {
            if let Some(hash) = option.strip_prefix("--hash=") {
                hashes.push(sha256(hash, number)?);
            }
        }
        // `name[extra]==1.0 ; marker` or `name===1.0`.
        let requirement = requirement.trim_end_matches(';');
        let Some((name, version)) = requirement
            .split_once("===")
            .or_else(|| requirement.split_once("=="))
        else {
            entries.push(non_registry(requirement, "not pinned to a version"));
            continue;
        };
        if [name.contains("://"), name.contains('@')].contains(&true) {
            entries.push(non_registry(name, "url"));
            continue;
        }
        let name = name.split('[').next().unwrap_or(name);
        entries.push(LockfileEntry {
            name: name.to_string(),
            version: version.trim_end_matches(".*").to_string(),
            native_hash: None,
            hashes,
            source: LockSource::Registry {
                url: "https://pypi.org/simple".to_string(),
            },
            checksum_note: None,
        });
    }
    Ok(entries)
}

#[mvl::total]
fn non_registry(name: &str, source: &str) -> LockfileEntry {
    LockfileEntry {
        name: name.to_string(),
        version: String::new(),
        native_hash: None,
        hashes: Vec::new(),
        source: LockSource::NonRegistry {
            source: source.to_string(),
        },
        checksum_note: None,
    }
}
