//! The cargo adapter (ADR-0010): the sparse index and crate downloads,
//! mapped to and from upstream paths (spike 001). Publish time from
//! `pubtime` (spike 003) and native hash from `cksum` (spike 001, finding 7)
//! arrive with the gate's delay rule and audit (E3, E4); E1-S4 is the
//! straight-through path a package manager needs: `config.json`, the index,
//! and downloads.

use crate::hash::{HashError, Sha256};
use crate::json::{self, JsonError, Value};
use crate::model::NativeHash;
use crate::protocol::LayerAddr;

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
    let mut found: Option<Value> = None;
    for line in index_file.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let entry = json::parse(line).map_err(IndexError::Json)?;
        if found.is_none() && entry.get("vers").and_then(Value::as_str) == Some(version) {
            found = Some(entry);
        }
    }
    found
        .as_ref()
        .and_then(|entry| entry.get("cksum"))
        .and_then(Value::as_str)
        .map(|c| {
            Sha256::from_hex(c)
                .map(NativeHash::Cargo)
                .map_err(IndexError::Hash)
        })
        .transpose()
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
pub fn config_json(downstream: &LayerAddr) -> String {
    format!(
        r#"{{"dl":"http://{}:{}/cargo/dl"}}"#,
        downstream.host, downstream.port
    )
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
        let json = config_json(&LayerAddr {
            host: "127.0.0.1".to_string(),
            port: 7271,
        });
        assert_eq!(json, r#"{"dl":"http://127.0.0.1:7271/cargo/dl"}"#);
        assert!(!json.contains("api"));
    }
}
