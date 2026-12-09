//! The cargo adapter (ADR-0010): the sparse index and crate downloads,
//! mapped to and from upstream paths (spike 001). Publish time from
//! `pubtime` (spike 003) and native hash from `cksum` (spike 001, finding 7)
//! arrive with the gate's delay rule and audit (E3, E4); E1-S4 is the
//! straight-through path a package manager needs: `config.json`, the index,
//! and downloads.

use crate::facts::Facts;
use crate::filter::FilterError;
use crate::hash::{HashError, Sha256};
use crate::json::{self, JsonError, Value};
use crate::lockfile::LockError;
use crate::model::{LockSource, LockfileEntry, NativeHash, RegistryFacts};
use crate::protocol::LayerAddr;
use crate::time::parse_rfc3339;

/// Why a sparse index file couldn't yield a version's native hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexError {
    /// A line of the index file isn't valid JSON.
    Json(JsonError),
    /// The version's `cksum` isn't a valid SHA-256.
    Hash(HashError),
}

/// A version's native hash, from its line in a sparse index file: one JSON
/// object per line, each with `vers` and `cksum` (spike 001, finding 7).
/// `Ok(None)` if the version isn't listed or has no `cksum`. Any line that
/// isn't JSON fails the whole file: sluis never guesses around a corrupt
/// index.
#[mvl::total]
pub fn version_cksum(index_file: &[u8], version: &str) -> Result<Option<NativeHash>, IndexError> {
    Ok(index_cksums(index_file)?
        .into_iter()
        .find(|(v, _)| v == version)
        .map(|(_, h)| h))
}

/// What the registry says about `version`, from its line in a sparse index
/// file: `cksum`, `pubtime` (spike 003) and `yanked`. `Ok(None)` if the
/// version isn't listed: it is gone from the registry.
#[mvl::total]
pub fn version_facts(
    index_file: &[u8],
    version: &str,
) -> Result<Option<RegistryFacts>, IndexError> {
    for line in index_file.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let entry = json::parse(line).map_err(IndexError::Json)?;
        if entry.get("vers").and_then(Value::as_str) != Some(version) {
            continue;
        }
        let native_hash = match entry.get("cksum").and_then(Value::as_str) {
            Some(cksum) => Some(NativeHash::Cargo(
                Sha256::from_hex(cksum).map_err(IndexError::Hash)?,
            )),
            None => None,
        };
        return Ok(Some(RegistryFacts {
            published_at: entry
                .get("pubtime")
                .and_then(Value::as_str)
                .and_then(parse_rfc3339),
            native_hash,
            hashes: Vec::new(),
            yanked: matches!(entry.get("yanked"), Some(Value::Bool(true))),
        }));
    }
    Ok(None)
}

/// Every version's native hash in a sparse index file, in file order: what
/// layer 3 records as the references a crate download may be served from.
/// Lines without `vers` or `cksum` are skipped; a non-JSON line or a bad
/// `cksum` fails the whole file.
#[mvl::total]
pub fn index_cksums(index_file: &[u8]) -> Result<Vec<(String, NativeHash)>, IndexError> {
    let mut out = Vec::new();
    for line in index_file.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let entry = json::parse(line).map_err(IndexError::Json)?;
        let vers = entry.get("vers").and_then(Value::as_str);
        let cksum = entry.get("cksum").and_then(Value::as_str);
        if let (Some(vers), Some(cksum)) = (vers, cksum) {
            let hash = Sha256::from_hex(cksum).map_err(IndexError::Hash)?;
            out.push((vers.to_string(), NativeHash::Cargo(hash)));
        }
    }
    Ok(out)
}

/// The crate name a sparse index path (after `/index`) ends in: the inverse
/// of [`index_path`], up to case.
#[mvl::total]
pub fn index_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// A crate's sparse index path (after `/index`), per cargo's layout: `/1/a`,
/// `/2/ab`, `/3/a/abc`, `/ab/cd/abcd…`, lower case.
#[mvl::total]
pub fn index_path(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    match lower.len() {
        1 => format!("/1/{lower}"),
        2 => format!("/2/{lower}"),
        3 => format!("/3/{}/{lower}", lower.get(..1).unwrap_or("")),
        _ => format!(
            "/{}/{}/{lower}",
            lower.get(..2).unwrap_or(""),
            lower.get(2..4).unwrap_or("")
        ),
    }
}

/// The crate name and version of a download path (after `/cargo`), if it is
/// one [`route`] accepts.
#[mvl::total]
pub fn download_target(rest: &str) -> Option<(String, String)> {
    if !matches!(route(rest), Some(Route::Download(_))) {
        return None;
    }
    let mut segments = rest.strip_prefix("/dl/")?.split('/');
    Some((segments.next()?.to_string(), segments.next()?.to_string()))
}

/// The registry's short name.
pub const NAME: &str = "cargo";

/// crates.io's index host: the default origin for `Registry::Cargo`.
pub const INDEX_HOST: &str = "index.crates.io";

/// crates.io's download host: crate files are served from here, not from
/// [`INDEX_HOST`] (spike 001, finding 2).
pub const DOWNLOAD_HOST: &str = "static.crates.io";

/// Where a cargo path (the part of the downstream path after `/cargo`) is
/// served from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// The sparse registry's `config.json`: answered locally by the
    /// downstream layer, never forwarded upstream.
    Config,
    /// A sparse index file, at this path on [`INDEX_HOST`].
    Index(String),
    /// A crate download, at this path on [`DOWNLOAD_HOST`].
    Download(String),
}

/// Map a downstream path (after `/cargo`) to a [`Route`]. Only a strict
/// character set is accepted for index and crate names, so nothing like
/// `..`, `%2e` or a query string reaches an upstream URL (spike 001).
#[mvl::total]
pub fn route(rest: &str) -> Option<Route> {
    if rest == "/index/config.json" {
        return Some(Route::Config);
    }
    if let Some(index) = rest.strip_prefix("/index/") {
        let valid = !index.is_empty()
            && index.chars().all(is_index_path_char)
            && index.split('/').all(|segment| !segment.is_empty());
        return valid.then(|| Route::Index(format!("/{index}")));
    }
    if let Some(download) = rest.strip_prefix("/dl/") {
        let segments: Vec<&str> = download.split('/').collect();
        if let [name, version, "download"] = segments.as_slice() {
            let valid = !name.is_empty()
                && !version.is_empty()
                && name.chars().all(is_name_char)
                && version.chars().all(is_version_char)
                && !version.starts_with('.');
            if valid {
                return Some(Route::Download(format!(
                    "/crates/{name}/{name}-{version}.crate"
                )));
            }
        }
    }
    None
}

#[mvl::total]
fn is_index_path_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' || c == '/'
}

#[mvl::total]
fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

#[mvl::total]
fn is_version_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '+'
}

/// The local `config.json`: `dl` points back at this downstream's own
/// `/cargo/dl`, which [`route`] maps to crate downloads; no `api` field,
/// since publishing is out of scope (issue #9).
#[mvl::total]
pub fn config_json(downstream: &LayerAddr, auth_required: bool) -> String {
    // `auth-required` makes cargo send its registry token on every index and
    // download request (verified on cargo 1.98, E2-S6), though not on this
    // `config.json` request itself.
    let auth = if auth_required {
        r#","auth-required":true"#
    } else {
        ""
    };
    format!(
        r#"{{"dl":"http://{}:{}/cargo/dl"{auth}}}"#,
        downstream.host, downstream.port
    )
}

/// Every `[[package]]` in a `Cargo.lock` (v3 or v4), in file order. A source
/// that is not a registry (`git+…`, or none: a path or workspace package) is
/// [`LockSource::NonRegistry`], never skipped. Only the flat `key = "value"`
/// lines and multi-line arrays cargo writes are read; anything else is a
/// [`LockError::Syntax`] with its line.
#[mvl::total]
pub fn cargo_lock(text: &str) -> Result<Vec<LockfileEntry>, LockError> {
    let mut entries = Vec::new();
    let mut current: Option<Vec<(String, String)>> = None;
    let mut in_array = false;
    for (index, raw) in text.lines().enumerate() {
        let line_no = index.saturating_add(1);
        let line = raw.trim();
        if in_array {
            in_array = !line.starts_with(']');
            continue;
        }
        if [line.is_empty(), line.starts_with('#')].contains(&true) {
            continue;
        }
        if line.starts_with('[') {
            if let Some(fields) = current.take() {
                entries.push(cargo_entry(&fields, line_no)?);
            }
            match line {
                "[[package]]" => current = Some(Vec::new()),
                l if [l.starts_with("[["), !l.ends_with(']')].contains(&true) => {
                    return Err(LockError::Syntax {
                        line: line_no,
                        what: "malformed table header",
                    });
                }
                _ => {}
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(LockError::Syntax {
                line: line_no,
                what: "expected `key = value`",
            });
        };
        let value = value.trim();
        if value.starts_with('[') {
            in_array = !value.ends_with(']');
        } else if let Some(fields) = current.as_mut() {
            if let Some(unquoted) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
                fields.push((key.trim().to_string(), unquoted.to_string()));
            } else if !value.starts_with(|c: char| c.is_ascii_digit()) {
                return Err(LockError::Syntax {
                    line: line_no,
                    what: "unterminated or unquoted string",
                });
            }
        }
    }
    if let Some(fields) = current.take() {
        entries.push(cargo_entry(&fields, text.lines().count())?);
    }
    Ok(entries)
}

/// One package's fields as a [`LockfileEntry`]; `line` is where its table
/// ended, for the error when `name` or `version` is missing.
#[mvl::total]
fn cargo_entry(fields: &[(String, String)], line: usize) -> Result<LockfileEntry, LockError> {
    let field = |name: &str| {
        fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let (Some(name), Some(version)) = (field("name"), field("version")) else {
        return Err(LockError::Syntax {
            line,
            what: "package without name or version",
        });
    };
    let source = field("source").unwrap_or("");
    if [
        source.starts_with("registry+"),
        source.starts_with("sparse+"),
    ]
    .contains(&true)
    {
        let native_hash = match field("checksum") {
            Some(checksum) => Some(NativeHash::Cargo(
                Sha256::from_hex(checksum).map_err(LockError::Hash)?,
            )),
            None => None,
        };
        return Ok(LockfileEntry {
            name: name.to_string(),
            version: version.to_string(),
            native_hash,
            hashes: Vec::new(),
            source: LockSource::Registry {
                url: source.to_string(),
            },
            checksum_note: None,
        });
    }
    Ok(LockfileEntry {
        name: name.to_string(),
        version: version.to_string(),
        native_hash: None,
        hashes: Vec::new(),
        // A package with no source is a path or workspace member.
        source: LockSource::NonRegistry {
            source: if source.is_empty() { "path" } else { source }.to_string(),
        },
        checksum_note: None,
    })
}

/// `(version, facts)` for every version in a sparse index file. The
/// artifact part of a cargo key is the version.
#[mvl::total]
pub fn index_facts(body: &[u8]) -> Vec<(String, Facts)> {
    body.split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .filter_map(|line| json::parse(line).ok())
        .filter_map(|entry| {
            let version = entry.get("vers").and_then(Value::as_str)?.to_string();
            let published_at = entry
                .get("pubtime")
                .and_then(Value::as_str)
                .and_then(parse_rfc3339);
            Some((
                version,
                Facts {
                    published_at,
                    licence: None,
                    yanked: None,
                },
            ))
        })
        .collect()
}

/// The versions a sparse index file marks yanked.
#[mvl::total]
pub fn yanked_versions(body: &[u8]) -> Vec<String> {
    body.split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .filter_map(|line| json::parse(line).ok())
        .filter(|entry| entry.get("yanked") == Some(&Value::Bool(true)))
        .filter_map(|entry| Some(entry.get("vers").and_then(Value::as_str)?.to_string()))
        .collect()
}

/// A cargo sparse index file without the lines of `held` versions. Every
/// other line is kept byte for byte.
#[mvl::total]
pub fn filter_index(body: &[u8], held: &[String]) -> Result<Vec<u8>, FilterError> {
    let text = std::str::from_utf8(body)
        .map_err(|_| FilterError::Unparsable("the index file is not UTF-8".to_string()))?;
    let mut kept: Vec<&str> = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let entry = json::parse(line.as_bytes()).map_err(FilterError::from)?;
        let vers = entry.get("vers").and_then(Value::as_str);
        match vers {
            Some(version) if held.iter().any(|h| h == version) => {}
            _ => kept.push(line),
        }
    }
    let mut out = kept.join("\n");
    if !kept.is_empty() {
        out.push('\n');
    }
    Ok(out.into_bytes())
}

/// A crate name as crates.io compares it: lower case, `_` taken as `-`.
#[mvl::total]
fn fold(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c == '_' {
                '-'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

/// Whether two names are the same crate: crates.io ignores case and treats
/// `-` and `_` as one.
#[mvl::total]
pub fn same_name(a: &str, b: &str) -> bool {
    fold(a) == fold(b)
}

/// Whether `name` is in an internal `namespace`: a name prefix, compared
/// the way crate names are.
#[mvl::total]
pub fn in_namespace(namespace: &str, name: &str) -> bool {
    fold(name).starts_with(&fold(namespace))
}

/// Whether `namespace` can be an internal namespace: a name prefix, no `/`.
#[mvl::total]
pub fn valid_namespace(namespace: &str) -> bool {
    !namespace.contains('/')
}

/// A crate name as a path segment names it: letters, digits, `-` and `_`,
/// lower-cased; none if it can't be one.
#[mvl::total]
pub fn crate_name(name: &str) -> Option<String> {
    let valid = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    (valid && !name.is_empty()).then(|| name.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[mvl::total]
    fn routes_config_index_and_download() {
        assert_eq!(route("/index/config.json"), Some(Route::Config));
        assert_eq!(
            route("/index/it/oa/itoa"),
            Some(Route::Index("/it/oa/itoa".to_string()))
        );
        assert_eq!(
            route("/dl/itoa/1.0.0/download"),
            Some(Route::Download("/crates/itoa/itoa-1.0.0.crate".to_string()))
        );
    }

    #[test]
    #[mvl::total]
    fn refuses_paths_outside_the_strict_character_set() {
        assert_eq!(route("/index/../../etc/passwd"), None);
        assert_eq!(route("/index/"), None);
        assert_eq!(route("/dl/itoa/../1.0.0/download"), None);
        assert_eq!(route("/dl/itoa/1.0.0/publish"), None);
        assert_eq!(route("/nonsense"), None);
    }

    #[test]
    #[mvl::total]
    fn config_json_has_no_api_field() {
        let addr = LayerAddr {
            host: "127.0.0.1".to_string(),
            port: 7271,
        };
        let json = config_json(&addr, false);
        assert_eq!(json, r#"{"dl":"http://127.0.0.1:7271/cargo/dl"}"#);
        assert!(!json.contains("api"));
        assert_eq!(
            config_json(&addr, true),
            r#"{"dl":"http://127.0.0.1:7271/cargo/dl","auth-required":true}"#
        );
    }
}
