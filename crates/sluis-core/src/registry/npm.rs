//! The npm adapter: packuments and tarballs, translated to and from the generic
//! model. Publish time from the full packument's `time` map, native hash from
//! `integrity`; tarball URLs are left unchanged (spike 002, finding 3), so
//! `replace-registry-host` keeps lockfiles portable and this adapter never
//! rewrites a tarball URL.

pub mod pnpm;
pub mod yarn;

use crate::facts::Facts;
use crate::filter::FilterError;
use crate::hash::{HashError, Sha512};
use crate::json::{self, Value};
use crate::lockfile::LockError;
use crate::model::{LockSource, LockfileEntry, NativeHash, RegistryFacts};
use crate::osv::version::Version;
use crate::time::parse_rfc3339;

/// The registry's short name.
pub const NAME: &str = "npm";

/// Where a downstream npm path (the part after `/npm`) is served from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// A packument: `/name` or, for a scoped package, `/@scope%2fname`
    /// (spike 002, finding 2). Forwarded upstream unchanged.
    Packument(String),
    /// A tarball: `/name/-/name-1.0.0.tgz`, or `/@scope/name/-/name-1.0.0.tgz`
    /// for a scoped package. Forwarded upstream unchanged.
    Tarball(String),
}

/// Map a downstream path (after `/npm`) to a [`Route`]. Only a strict
/// character set is accepted, so nothing like `..` reaches an upstream URL;
/// anything else (including `npm audit`'s `/-/npm/v1/...` path) is refused.
#[mvl::total]
pub fn route(rest: &str) -> Option<Route> {
    let path = rest.strip_prefix('/')?;
    // The only escape npm sends is a scope's slash. Any other `%` could name
    // the same package another way and slip past a record kept under its
    // plain name.
    let unescaped = path.replace("%2f", "/").replace("%2F", "/");
    let valid = !path.is_empty()
        && !unescaped.contains('%')
        && path.chars().all(is_path_char)
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "..");
    if !valid {
        return None;
    }
    if path.contains("/-/") {
        Some(Route::Tarball(format!("/{path}")))
    } else if !path.contains('/') {
        Some(Route::Packument(format!("/{path}")))
    } else {
        None
    }
}

#[mvl::total]
fn is_path_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | '%' | '/')
}

/// A version's native hash, from its packument entry's `dist.integrity`
/// (spike 002, finding 6): the SHA-512 the lockfile and npm itself verify
/// against. `Ok(None)` if the version or its integrity is absent; an error if
/// it's present but not a valid `sha512-` digest.
#[mvl::total]
pub fn version_integrity(
    packument: &Value,
    version: &str,
) -> Result<Option<NativeHash>, HashError> {
    let integrity = packument
        .get("versions")
        .and_then(|v| v.get(version))
        .and_then(|v| v.get("dist"))
        .and_then(|d| d.get("integrity"))
        .and_then(Value::as_str);
    integrity
        .map(|s| Sha512::from_integrity(s).map(NativeHash::Npm))
        .transpose()
}

/// Every version's native hash in a packument, keyed by its tarball's file
/// name (`ms-2.1.3.tgz`): what a tarball request names, and what layer 3
/// records as the references a tarball may be served from. Versions without
/// a tarball or integrity are skipped; a malformed integrity fails.
#[mvl::total]
pub fn tarball_integrities(packument: &Value) -> Result<Vec<(String, NativeHash)>, HashError> {
    let Some(Value::Object(versions)) = packument.get("versions") else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for (_, entry) in versions {
        let dist = entry.get("dist");
        let tarball = dist.and_then(|d| d.get("tarball")).and_then(Value::as_str);
        let integrity = dist
            .and_then(|d| d.get("integrity"))
            .and_then(Value::as_str);
        if let (Some(file), Some(integrity)) = (tarball.and_then(tarball_name_from_url), integrity)
        {
            out.push((
                file.to_string(),
                NativeHash::Npm(Sha512::from_integrity(integrity)?),
            ));
        }
    }
    Ok(out)
}

/// The package name (`ms`, `@scope/name`) and tarball file name of a
/// tarball path (after `/npm`), if it is one [`route`] accepts.
#[mvl::total]
pub fn tarball_target(rest: &str) -> Option<(String, String)> {
    let Some(Route::Tarball(path)) = route(rest) else {
        return None;
    };
    let (package, file) = path.strip_prefix('/')?.split_once("/-/")?;
    // A scope's slash may arrive escaped: one name for one package.
    let package = package.replace("%2f", "/").replace("%2F", "/");
    Some((package, file.to_string()))
}

/// The tarball file name npm gives a package's version: `ms-2.1.3.tgz`, and
/// for a scoped `@scope/name`, `name-1.0.0.tgz`.
#[mvl::total]
pub fn tarball_file(package: &str, version: &str) -> String {
    let base = package.rsplit('/').next().unwrap_or(package);
    format!("{base}-{version}.tgz")
}

/// The tarball file name at the end of a tarball URL, if it has one: a URL
/// ending in `/` names none.
#[mvl::total]
pub fn tarball_name_from_url(url: &str) -> Option<&str> {
    url.rsplit('/').next().filter(|file| !file.is_empty())
}

/// The version in a tarball file name: the inverse of [`tarball_file`].
#[mvl::total]
pub fn tarball_version(package: &str, file: &str) -> Option<String> {
    let base = package.rsplit('/').next().unwrap_or(package);
    file.strip_prefix(base)?
        .strip_prefix('-')?
        .strip_suffix(".tgz")
        .map(str::to_string)
}

/// The package name of a packument path (after `/npm`): `/@scope%2fname`
/// becomes `@scope/name`.
#[mvl::total]
pub fn packument_name(rest: &str) -> Option<String> {
    let Some(Route::Packument(path)) = route(rest) else {
        return None;
    };
    Some(
        path.strip_prefix('/')?
            .replace("%2f", "/")
            .replace("%2F", "/"),
    )
}

/// The downstream packument path for a package name: the inverse of
/// [`packument_name`], with a scope's slash encoded as npm sends it.
#[mvl::total]
pub fn packument_path(name: &str) -> String {
    format!("/{}", name.replace('/', "%2f"))
}

/// A version's publish time, as the raw RFC 3339 string from the full
/// packument's `time` map (spike 002, finding 5): only the full packument
/// carries it, never the abbreviated metadata.
#[mvl::total]
pub fn version_published_at(packument: &Value, version: &str) -> Option<String> {
    packument
        .get("time")?
        .get(version)?
        .as_str()
        .map(|s| s.to_string())
}

/// What the registry says about `version`, from the full packument: `dist.integrity`
/// and the `time` map entry. `Ok(None)` if the packument doesn't list the version:
/// it was unpublished. npm has no yank; a deprecated version is still there.
#[mvl::total]
pub fn version_facts(packument: &Value, version: &str) -> Result<Option<RegistryFacts>, HashError> {
    if packument
        .get("versions")
        .and_then(|v| v.get(version))
        .is_none()
    {
        return Ok(None);
    }
    Ok(Some(RegistryFacts {
        published_at: version_published_at(packument, version)
            .as_deref()
            .and_then(parse_rfc3339),
        native_hash: version_integrity(packument, version)?,
        hashes: Vec::new(),
        yanked: false,
    }))
}

/// Where npm tarballs are fetched from; a locked `resolved` anywhere else
/// bypasses the registry.
const REGISTRY_PREFIX: &str = "https://registry.npmjs.org/";

/// Every package in a `package-lock.json` (lockfile version 2 or 3). The
/// package name comes from its `node_modules/…` key, so nested and scoped
/// packages are named correctly. A `resolved` outside the registry (git,
/// `file:`, another tarball URL) or a `link` is [`LockSource::NonRegistry`],
/// never skipped; an entry with no `resolved` at all (a bundled dependency)
/// has no source to report and is left out.
#[mvl::total]
pub fn package_lock(bytes: &[u8]) -> Result<Vec<LockfileEntry>, LockError> {
    let doc = json::parse(bytes).map_err(LockError::Json)?;
    let Some(Value::Object(packages)) = doc.get("packages") else {
        return Ok(Vec::new());
    };
    let mut entries = Vec::new();
    for (key, package) in packages {
        let Some(key_name) = key.rsplit_once("node_modules/").map(|(_, n)| n) else {
            continue;
        };
        let field = |f: &str| package.get(f).and_then(Value::as_str);
        // An aliased entry is installed under the key but is the package in `name`.
        let name = field("name").unwrap_or(key_name);
        let version = field("version").unwrap_or("");
        let Some(resolved) = field("resolved") else {
            if matches!(package.get("inBundle"), Some(Value::Bool(true))) {
                continue;
            }
            entries.push(LockfileEntry {
                name: name.to_string(),
                version: version.to_string(),
                native_hash: None,
                hashes: Vec::new(),
                source: LockSource::NonRegistry {
                    source: "unresolved".to_string(),
                },
                checksum_note: None,
            });
            continue;
        };
        let is_link = matches!(package.get("link"), Some(Value::Bool(true)));
        if [is_link, !resolved.starts_with(REGISTRY_PREFIX)].contains(&true) {
            entries.push(LockfileEntry {
                name: name.to_string(),
                version: version.to_string(),
                native_hash: None,
                hashes: Vec::new(),
                source: LockSource::NonRegistry {
                    source: resolved.to_string(),
                },
                checksum_note: None,
            });
            continue;
        }
        let native_hash = match field("integrity") {
            Some(integrity) => Some(NativeHash::Npm(
                Sha512::from_integrity(integrity).map_err(LockError::Hash)?,
            )),
            None => None,
        };
        entries.push(LockfileEntry {
            name: name.to_string(),
            version: version.to_string(),
            native_hash,
            hashes: Vec::new(),
            source: LockSource::Registry {
                url: resolved.to_string(),
            },
            checksum_note: None,
        });
    }
    Ok(entries)
}

/// `(version, facts)` for every version in a packument.
#[mvl::total]
pub fn packument_facts(body: &[u8]) -> Vec<(String, Facts)> {
    let Ok(document) = json::parse(body) else {
        return Vec::new();
    };
    let Some(Value::Object(versions)) = document.get("versions") else {
        return Vec::new();
    };
    versions
        .iter()
        .map(|(version, entry)| {
            let published_at = version_published_at(&document, version)
                .as_deref()
                .and_then(parse_rfc3339);
            let licence = match entry.get("license") {
                Some(Value::String(s)) => Some(s.clone()),
                Some(other) => other
                    .get("type")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                None => None,
            };
            (
                version.clone(),
                Facts {
                    published_at,
                    licence,
                    yanked: None,
                },
            )
        })
        .collect()
}

/// `(version, message)` for every version a packument marks `deprecated`;
/// the message may be empty.
#[mvl::total]
pub fn deprecated_versions(body: &[u8]) -> Vec<(String, String)> {
    let Ok(document) = json::parse(body) else {
        return Vec::new();
    };
    let Some(Value::Object(versions)) = document.get("versions") else {
        return Vec::new();
    };
    versions
        .iter()
        .filter_map(|(version, entry)| {
            let message = entry.get("deprecated").and_then(Value::as_str)?;
            Some((version.clone(), message.to_string()))
        })
        .collect()
}

/// An npm packument without the `held` versions: they leave `versions` and
/// `time`, and a dist-tag that pointed at one moves to the highest release
/// left (or goes, if none is).
#[mvl::total]
pub fn filter_packument(body: &[u8], held: &[String]) -> Result<Vec<u8>, FilterError> {
    let document = json::parse(body).map_err(FilterError::from)?;
    let Value::Object(fields) = document else {
        return Err(FilterError::Unparsable(
            "the packument is not a JSON object".to_string(),
        ));
    };
    let is_held = |version: &str| held.iter().any(|h| h == version);
    let remaining: Vec<String> = match fields.iter().find(|(k, _)| k == "versions") {
        Some((_, Value::Object(versions))) => versions
            .iter()
            .map(|(v, _)| v.clone())
            .filter(|v| !is_held(v))
            .collect(),
        _ => Vec::new(),
    };
    let fixed = fields
        .into_iter()
        .map(|(key, value)| match (key.as_str(), value) {
            ("versions" | "time", Value::Object(entries)) => (
                key,
                Value::Object(entries.into_iter().filter(|(v, _)| !is_held(v)).collect()),
            ),
            ("dist-tags", Value::Object(tags)) => (
                key,
                Value::Object(
                    tags.into_iter()
                        .filter_map(|(tag, target)| retarget(tag, target, &is_held, &remaining))
                        .collect(),
                ),
            ),
            (_, value) => (key, value),
        })
        .collect();
    Ok(Value::Object(fixed).to_json().into_bytes())
}

/// A dist-tag after held versions are gone: unchanged, moved to the highest
/// version that remains at or below the one it pointed at (so a tag never
/// jumps to a newer line than it was on), or dropped.
#[mvl::total]
fn retarget(
    tag: String,
    target: Value,
    is_held: &impl Fn(&str) -> bool,
    remaining: &[String],
) -> Option<(String, Value)> {
    let Some(held) = target.as_str().filter(|t| is_held(t)) else {
        return Some((tag, target));
    };
    highest_below(remaining, held).map(|v| (tag, Value::String(v)))
}

/// The highest version by semver at or below `limit`, preferring releases to
/// pre-releases; none if every remaining version is newer.
#[mvl::total]
fn highest_below(versions: &[String], limit: &str) -> Option<String> {
    let ceiling = Version::parse(limit)?;
    let best = |pre: bool| {
        versions
            .iter()
            .filter_map(|v| {
                let parsed = Version::parse(v)?;
                (v.contains('-') == pre && parsed <= ceiling).then(|| (parsed, v.clone()))
            })
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, v)| v)
    };
    best(false).or_else(|| best(true))
}

/// Whether two names are the same package: npm names are exact.
#[mvl::total]
pub fn same_name(a: &str, b: &str) -> bool {
    a == b
}

/// The scope of a scoped name, `@scope` for `@scope/name`.
#[mvl::total]
pub fn scope(name: &str) -> Option<&str> {
    name.split_once('/')
        .map(|(scope, _)| scope)
        .filter(|scope| scope.starts_with('@'))
}

/// Whether `name` is in an internal `namespace`, which for npm is a scope.
#[mvl::total]
pub fn in_namespace(namespace: &str, name: &str) -> bool {
    scope(name) == Some(namespace)
}

/// Whether `namespace` can be an internal namespace: a scope, `@` and a
/// name, no `/`.
#[mvl::total]
pub fn valid_namespace(namespace: &str) -> bool {
    ![
        namespace.starts_with('@'),
        namespace.len() > 1,
        !namespace.contains('/'),
    ]
    .contains(&false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[mvl::total]
    fn routes_packuments_and_tarballs() {
        assert_eq!(route("/ms"), Some(Route::Packument("/ms".to_string())));
        assert_eq!(
            route("/@isaacs%2fstring-locale-compare"),
            Some(Route::Packument(
                "/@isaacs%2fstring-locale-compare".to_string()
            ))
        );
        assert_eq!(
            route("/ms/-/ms-2.1.3.tgz"),
            Some(Route::Tarball("/ms/-/ms-2.1.3.tgz".to_string()))
        );
        assert_eq!(
            route("/@isaacs/string-locale-compare/-/string-locale-compare-1.0.0.tgz"),
            Some(Route::Tarball(
                "/@isaacs/string-locale-compare/-/string-locale-compare-1.0.0.tgz".to_string()
            ))
        );
    }

    #[test]
    #[mvl::total]
    fn refuses_paths_outside_the_strict_character_set() {
        assert_eq!(route("/../../etc/passwd"), None);
        assert_eq!(route("/ms/../secret"), None);
        assert_eq!(route(""), None);
        assert_eq!(route("/"), None);
        assert_eq!(route("/-/npm/v1/security/advisories/bulk"), None);
        assert_eq!(route("/ms;rm -rf"), None);
    }

    #[test]
    #[mvl::total]
    fn reads_integrity_and_publish_time_from_a_packument() {
        let doc = crate::json::parse(
            br#"{"time":{"1.3.0":"2015-02-24T16:54:33.291Z"},"versions":{"1.3.0":{"dist":{"integrity":"sha512-abc"}}}}"#,
        );
        let packument = doc.unwrap_or(Value::Null);
        assert_eq!(
            version_integrity(&packument, "1.3.0"),
            Err(HashError::BadBase64("abc".to_string())),
            "a truncated digest is refused, not recorded"
        );
        assert_eq!(
            version_published_at(&packument, "1.3.0"),
            Some("2015-02-24T16:54:33.291Z".to_string())
        );
        assert_eq!(version_integrity(&packument, "9.9.9"), Ok(None));
    }
}
