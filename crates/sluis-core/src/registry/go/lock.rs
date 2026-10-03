//! Go's lockfiles for the audit (E6-S6; ADR-0015): `go.sum`, whose lines are
//! `<module> <version> h1:…` (a hash of the module's contents) and
//! `<module> <version>/go.mod h1:…`, with no URL; and `go.mod`, read only for
//! its `replace` directives, which send a module to a local path or another
//! module and so around every registry and sluis. Not parsers of Go: the
//! lines these tools write, read as they write them.

use crate::lockfile::LockError;
use crate::model::{GoDocument, GoSum, LockSource, LockfileEntry, NativeHash};
use crate::registry::go::{h1, valid_module, valid_version};
use std::collections::BTreeMap;

/// What a `go.sum` entry names as its source: nothing but the public proxy
/// can be asked, since `go.sum` records no URL.
pub const SOURCE: &str = "proxy.golang.org";

/// The versions a `go.sum` pins, each with the hash of its zip (`h1:…`) and
/// of its `go.mod` (`…/go.mod h1:…`) as the file has them: a version that
/// only has the second was never built, only read for its dependencies.
#[mvl::partial]
pub fn go_sum(text: &str) -> Result<Vec<LockfileEntry>, LockError> {
    let mut versions: BTreeMap<(String, String), Vec<NativeHash>> = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        let line_number = index.saturating_add(1);
        let syntax = |what: &'static str| LockError::Syntax {
            line: line_number,
            what,
        };
        if line.trim().is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(module), Some(version), Some(hash), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(syntax("not `<module> <version> <hash>`"));
        };
        let (version, document) = match version.strip_suffix("/go.mod") {
            Some(version) => (version, GoDocument::Mod),
            None => (version, GoDocument::Zip),
        };
        if [valid_module(module), valid_version(version)].contains(&false) {
            return Err(syntax("not a module path and version"));
        }
        let digest = h1::parse(hash).ok_or(syntax("not an `h1:` hash"))?;
        versions
            .entry((module.to_string(), version.to_string()))
            .or_default()
            .push(NativeHash::Go(GoSum { document, digest }));
    }
    Ok(versions
        .into_iter()
        .map(|((name, version), mut hashes)| {
            hashes.dedup();
            LockfileEntry {
                name,
                version,
                native_hash: None,
                hashes,
                source: LockSource::Registry {
                    url: SOURCE.to_string(),
                },
                checksum_note: None,
            }
        })
        .collect())
}

/// A word of a `go.mod` line, without the quotes Go allows around it.
#[mvl::total]
fn unquote(word: &str) -> &str {
    word.trim_matches(|c| c == '"' || c == '`')
}

/// What a `replace` sends a module to: a local path, or another module.
#[mvl::total]
fn replacement(new: &str, version: Option<&str>) -> String {
    let local = [
        ["./", "../", "/"].iter().any(|p| new.starts_with(p)),
        [".", ".."].contains(&new),
    ]
    .contains(&true);
    match (local, version) {
        (true, _) => format!("a local path, {new}"),
        (false, Some(version)) => format!("another module, {new} {version}"),
        (false, None) => format!("another module, {new}"),
    }
}

/// One `replace` directive's words (`old [version] => new [version]`).
#[mvl::total]
fn replace_entry(words: &str) -> Option<LockfileEntry> {
    let (old, new) = words.split_once("=>")?;
    let old: Vec<&str> = old.split_whitespace().map(unquote).collect();
    let new: Vec<&str> = new.split_whitespace().map(unquote).collect();
    let (module, version) = match old.as_slice() {
        [module] => (*module, "*"),
        [module, version] => (*module, *version),
        _ => return None,
    };
    let source = match new.as_slice() {
        [path] => replacement(path, None),
        [path, version] => replacement(path, Some(version)),
        _ => return None,
    };
    Some(LockfileEntry {
        name: module.to_string(),
        version: version.to_string(),
        native_hash: None,
        hashes: Vec::new(),
        source: LockSource::NonRegistry {
            source: format!("replaced by {source}"),
        },
        checksum_note: None,
    })
}

/// The `replace` directives of a `go.mod`, each as a locked entry from a
/// source that isn't the registry (so the audit flags it unless the policy
/// allows it).
#[mvl::partial]
pub fn go_mod(text: &str) -> Result<Vec<LockfileEntry>, LockError> {
    let mut entries = Vec::new();
    let mut in_block = false;
    for (index, raw) in text.lines().enumerate() {
        let line = raw.split("//").next().unwrap_or("").trim();
        let syntax = |what: &'static str| LockError::Syntax {
            line: index.saturating_add(1),
            what,
        };
        let words = if in_block {
            if line == ")" {
                in_block = false;
                continue;
            }
            line
        } else if let Some(rest) = line
            .strip_prefix("replace ")
            .or_else(|| line.strip_prefix("replace\t"))
        {
            let rest = rest.trim();
            if rest == "(" {
                in_block = true;
                continue;
            }
            rest
        } else {
            continue;
        };
        if words.is_empty() {
            continue;
        }
        entries.push(replace_entry(words).ok_or(syntax("not `old => new`"))?);
    }
    if in_block {
        return Err(LockError::Syntax {
            line: text.lines().count(),
            what: "an unclosed `replace (`",
        });
    }
    Ok(entries)
}
