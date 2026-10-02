//! The PyPI adapter (ADR-0010, ADR-0014): the simple API's PEP 691 JSON
//! project pages and the distribution files they list (spike 004). Unlike
//! cargo and npm, the client has no way to send file downloads back to sluis,
//! so the file URLs in a page are rewritten, here to URLs relative to the
//! page (`../../files/packages/…`): the client resolves them against
//! `/pypi/simple/<name>/` and fetches through sluis, and no layer needs to
//! know its own address.

pub mod lock;
pub mod version;

use crate::facts::Facts;
use crate::filter::FilterError;
use crate::hash::{HashError, Sha256};
use crate::json::{self, Value};
use crate::model::{InstallCode, NativeHash, RegistryFacts};
use crate::time::parse_rfc3339;

/// The registry's short name.
pub const NAME: &str = "pypi";

/// pypi.org: the default origin for project pages.
pub const INDEX_HOST: &str = "pypi.org";

/// Where pypi.org's pages say the files are.
pub const FILES_HOST: &str = "files.pythonhosted.org";

/// The PEP 691 JSON media type: the only representation sluis asks for and
/// serves (spike 004, finding 2).
pub const PAGE_TYPE: &str = "application/vnd.pypi.simple.v1+json";

/// Where a PyPI path (the part of the downstream path after `/pypi`) is
/// served from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// A project page, at this path on [`INDEX_HOST`] (`/simple/<name>/`,
    /// the name normalised so PyPI never answers with a redirect).
    Page(String),
    /// A distribution file, at this path on [`FILES_HOST`]
    /// (`/packages/<aa>/<bb>/<rest of the hash>/<file>`).
    File(String),
    /// A distribution file of an index that serves its own files, at this
    /// path on that index's origin (`/files/~/<path>`): an internal index,
    /// or any index that is not pypi.org.
    OriginFile(String),
}

/// A project name as PEP 503 compares it: lower case, every run of `-`, `_`
/// and `.` one `-`. None if it isn't a valid name (PEP 508: letters and
/// digits at both ends, `-_.` between).
#[mvl::total]
pub fn normalize(name: &str) -> Option<String> {
    let ends_ok = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    let valid = ![
        ends_ok(name.chars().next()),
        ends_ok(name.chars().last()),
        name.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')),
    ]
    .contains(&false);
    if !valid {
        return None;
    }
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            if !out.ends_with('-') {
                out.push('-');
            }
        } else {
            out.push(c.to_ascii_lowercase());
        }
    }
    Some(out)
}

/// Whether two names are the same project.
#[mvl::total]
pub fn same_name(a: &str, b: &str) -> bool {
    match (normalize(a), normalize(b)) {
        (Some(a), Some(b)) => a == b,
        _ => a == b,
    }
}

/// Whether `name` is in an internal `namespace`: a name prefix, compared
/// normalised.
#[mvl::total]
pub fn in_namespace(namespace: &str, name: &str) -> bool {
    match (normalize(namespace), normalize(name)) {
        (Some(namespace), Some(name)) => name.starts_with(&namespace),
        _ => false,
    }
}

/// Whether `namespace` can be an internal namespace: a valid name.
#[mvl::total]
pub fn valid_namespace(namespace: &str) -> bool {
    normalize(namespace).is_some()
}

/// Map a downstream path (after `/pypi`) to a [`Route`]. Pages must end in
/// `/`: the file URLs in them are relative to it. Nothing but the strict
/// shapes below reaches an upstream URL: no query, no escape, no `..`.
#[mvl::total]
pub fn route(rest: &str) -> Option<Route> {
    if [rest.contains('?'), rest.contains('%'), rest.contains("..")].contains(&true) {
        return None;
    }
    if let Some(name) = rest
        .strip_prefix("/simple/")
        .and_then(|r| r.strip_suffix('/'))
    {
        return normalize(name).map(|n| Route::Page(page_path(&n)));
    }
    let (package, file) = file_target(rest)?;
    file_version(&package, &file)?;
    match origin_file_path(rest) {
        Some(path) => Some(Route::OriginFile(path)),
        None => rest
            .strip_prefix("/files")
            .map(|p| Route::File(p.to_string())),
    }
}

/// The path on an index's own origin that `/files/~/<path>` names: strict
/// segments only (letters, digits and `._+~@=!-`), no empty one and no `.`
/// or `..`, so nothing like a query, an escape or a climb reaches an
/// upstream URL.
#[mvl::total]
fn origin_file_path(rest: &str) -> Option<String> {
    let tail = rest.strip_prefix("/files/~/")?;
    let segment_ok = |s: &str| {
        ![
            !s.is_empty(),
            s != ".",
            s != "..",
            s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._+~@=!-".contains(c)),
        ]
        .contains(&false)
    };
    tail.split('/').all(segment_ok).then(|| format!("/{tail}"))
}

/// The page path (after `/pypi`) for a project: `/simple/<normalised>/`.
#[mvl::total]
pub fn page_path(package: &str) -> String {
    format!("/simple/{}/", normalize(package).unwrap_or_default())
}

/// The project a page path (after `/pypi`) is about, normalised.
#[mvl::total]
pub fn page_name(rest: &str) -> Option<String> {
    match route(rest)? {
        Route::Page(path) => path
            .strip_prefix("/simple/")
            .and_then(|p| p.strip_suffix('/'))
            .map(str::to_string),
        Route::File(_) | Route::OriginFile(_) => None,
    }
}

/// The project (normalised) and file name a file path (after `/pypi`) names:
/// `/files/packages/<2 hex>/<2 hex>/<60 hex>/<file>`, the layout of
/// files.pythonhosted.org.
#[mvl::total]
pub fn file_target(rest: &str) -> Option<(String, String)> {
    if let Some(path) = origin_file_path(rest) {
        // An index's own layout: the file is the last segment.
        let file = path.rsplit('/').next()?;
        let (name, _) = split_file_name(file)?;
        return Some((normalize(name)?, file.to_string()));
    }
    let segments: Vec<&str> = rest.strip_prefix("/files/packages/")?.split('/').collect();
    let [a, b, c, file] = segments.as_slice() else {
        return None;
    };
    let hex = |s: &str, len: usize| s.len() == len && s.chars().all(|c| c.is_ascii_hexdigit());
    let file_ok = !file.is_empty()
        && file
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '!'));
    if ![hex(a, 2), hex(b, 2), hex(c, 60), file_ok].contains(&false) {
        let (name, _) = split_file_name(file)?;
        return Some((normalize(name)?, (*file).to_string()));
    }
    None
}

/// A file's project name and version as its file name gives them: a
/// distribution's, or for a PEP 658 metadata file (`<distribution>.metadata`)
/// the distribution's it describes.
#[mvl::total]
fn split_file_name(file: &str) -> Option<(&str, &str)> {
    split_distribution(file.strip_suffix(".metadata").unwrap_or(file))
}

/// A distribution's name and version as its file name gives them: a wheel
/// (`{name}-{version}(-{build})?-{python}-{abi}-{platform}.whl`, PEP 427)
/// or an sdist (`{name}-{version}.tar.gz` or `.zip`). Other kinds (eggs,
/// `.tar.bz2`) aren't served.
#[mvl::total]
fn split_distribution(file: &str) -> Option<(&str, &str)> {
    if let Some(stem) = file.strip_suffix(".whl") {
        let parts: Vec<&str> = stem.split('-').collect();
        return match parts.as_slice() {
            [name, version, _, _, _] | [name, version, _, _, _, _] => Some((name, version)),
            _ => None,
        };
    }
    let stem = file
        .strip_suffix(".tar.gz")
        .or_else(|| file.strip_suffix(".zip"))?;
    stem.rsplit_once('-')
}

/// The version of `package`'s file `file`: none if the file name doesn't
/// parse or names another project.
#[mvl::total]
pub fn file_version(package: &str, file: &str) -> Option<String> {
    let (name, version) = split_file_name(file)?;
    let version_ok = !version.is_empty()
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '!' | '+' | '_'));
    (version_ok && same_name(name, package)).then(|| version.to_string())
}

/// The `files` of a parsed page, each with the file name it lists.
#[mvl::total]
fn files(page: &Value) -> Vec<(&str, &Value)> {
    match page.get("files") {
        Some(Value::Array(files)) => files
            .iter()
            .filter_map(|f| Some((f.get("filename").and_then(Value::as_str)?, f)))
            .collect(),
        _ => Vec::new(),
    }
}

/// `(file name, SHA-256)` for every file a page lists, and for its PEP 658
/// metadata file (`<file>.metadata`, hashed by `core-metadata`, or the older
/// `data-dist-info-metadata`) where it has one: what layer 3 and the gate
/// record as the references a file may be served from. Files without a
/// SHA-256 are skipped; a malformed one fails.
#[mvl::total]
pub fn page_hashes(page: &Value) -> Result<Vec<(String, NativeHash)>, HashError> {
    let mut out = Vec::new();
    for (file, entry) in files(page) {
        let sha256 = entry
            .get("hashes")
            .and_then(|h| h.get("sha256"))
            .and_then(Value::as_str);
        if let Some(hex) = sha256 {
            out.push((file.to_string(), NativeHash::Pypi(Sha256::from_hex(hex)?)));
        }
        let metadata = ["core-metadata", "data-dist-info-metadata"]
            .iter()
            .find_map(|key| entry.get(key)?.get("sha256")?.as_str());
        if let Some(hex) = metadata {
            out.push((
                format!("{file}.metadata"),
                NativeHash::Pypi(Sha256::from_hex(hex)?),
            ));
        }
    }
    Ok(out)
}

/// `(version, facts)` for every version a page lists, published at the
/// earliest `upload-time` among its files (always present: spike 004,
/// finding 5), and yanked if every one of its files is, with the first
/// reason given (finding 9; PEP 592 yanks a release, not a file).
#[mvl::total]
pub fn page_facts(body: &[u8]) -> Vec<(String, Facts)> {
    let Ok(page) = json::parse(body) else {
        return Vec::new();
    };
    let package = page.get("name").and_then(Value::as_str).unwrap_or("");
    // Per version: its facts, and whether every file so far is yanked.
    let mut out: Vec<(String, Facts, bool)> = Vec::new();
    for (file, entry) in files(&page) {
        let Some(version) = file_version(package, file) else {
            continue;
        };
        let uploaded = entry
            .get("upload-time")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339);
        let yanked = match entry.get("yanked") {
            Some(Value::String(why)) => Some(why.clone()),
            Some(Value::Bool(true)) => Some(String::new()),
            _ => None,
        };
        match out.iter_mut().find(|(v, _, _)| *v == version) {
            Some((_, facts, all_yanked)) => {
                facts.published_at = match (facts.published_at, uploaded) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                *all_yanked = *all_yanked && yanked.is_some();
                // Keep the first reason given; a bare `true` gives none.
                if facts.yanked.as_deref().is_none_or(str::is_empty) {
                    facts.yanked = yanked.or(facts.yanked.take());
                }
            }
            None => out.push((
                version,
                Facts {
                    published_at: uploaded,
                    licence: None,
                    yanked: yanked.clone(),
                },
                yanked.is_some(),
            )),
        }
    }
    out.into_iter()
        .map(|(version, mut facts, all_yanked)| {
            if !all_yanked {
                facts.yanked = None;
            }
            (version, facts)
        })
        .collect()
}

/// Whether the file name `file` of `package` is version `version`, however
/// either spells it (`2.3` and `2.3.0`).
#[mvl::total]
fn is_version(package: &str, file: &str, version: &str) -> bool {
    let Some(listed) = file_version(package, file) else {
        return false;
    };
    match (
        version::Version::parse(&listed),
        version::Version::parse(version),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => listed == version,
    }
}

/// What the index says about `version`, from a project page: when its first
/// file was uploaded, whether every file is yanked, and the SHA-256 of each
/// of its files (a lock pins one per wheel and sdist). `Ok(None)` if the
/// page lists no file of it.
#[mvl::total]
pub fn version_facts(page: &Value, version: &str) -> Result<Option<RegistryFacts>, HashError> {
    let package = page.get("name").and_then(Value::as_str).unwrap_or("");
    let mut hashes = Vec::new();
    let mut published_at: Option<i64> = None;
    let mut yanked = true;
    let mut listed = false;
    for (file, entry) in files(page) {
        if !is_version(package, file, version) {
            continue;
        }
        listed = true;
        let uploaded = entry
            .get("upload-time")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339);
        published_at = match (published_at, uploaded) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        yanked = yanked
            && matches!(
                entry.get("yanked"),
                Some(Value::String(_) | Value::Bool(true))
            );
        if let Some(hex) = entry
            .get("hashes")
            .and_then(|h| h.get("sha256"))
            .and_then(Value::as_str)
        {
            hashes.push(NativeHash::Pypi(Sha256::from_hex(hex)?));
        }
    }
    Ok(listed.then_some(RegistryFacts {
        published_at,
        native_hash: None,
        yanked,
        hashes,
    }))
}

/// One file of a project page as sluis serves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageFile {
    pub file: String,
    /// Where to ask for it (after `/pypi`): `/files/packages/…`.
    pub path: String,
    pub sha256: NativeHash,
    /// Its PEP 658 metadata file's hash, if the page names one.
    pub metadata: Option<NativeHash>,
}

/// The files of `version` on a page as sluis serves it (relative file URLs,
/// `../../files/…`): what a prefetch asks for.
#[mvl::total]
pub fn page_files(body: &[u8], package: &str, version: &str) -> Vec<PageFile> {
    let Ok(page) = json::parse(body) else {
        return Vec::new();
    };
    files(&page)
        .into_iter()
        .filter(|(file, _)| is_version(package, file, version))
        .filter_map(|(file, entry)| {
            let url = entry.get("url").and_then(Value::as_str)?;
            let path = url.strip_prefix("../..")?.to_string();
            let hash = |hashes: &Value| {
                hashes
                    .get("sha256")
                    .and_then(Value::as_str)
                    .and_then(|hex| Sha256::from_hex(hex).ok())
                    .map(NativeHash::Pypi)
            };
            let sha256 = hash(entry.get("hashes")?)?;
            let metadata = ["core-metadata", "data-dist-info-metadata"]
                .iter()
                .find_map(|key| entry.get(key).and_then(hash));
            Some(PageFile {
                file: file.to_string(),
                path,
                sha256,
                metadata,
            })
        })
        .collect()
}

/// Whether a wheel is for a machine with operating system `os` and CPU
/// `arch` (Rust's `std::env::consts` names), whatever Python version it
/// is: a pure wheel (`any`), or one whose platform tag names them. An
/// operating system or CPU it doesn't know fits everything, so a prefetch
/// fetches too much, never too little.
#[mvl::total]
pub fn wheel_fits_host(file: &str, os: &str, arch: &str) -> bool {
    let platforms = file
        .strip_suffix(".whl")
        .and_then(|stem| stem.rsplit('-').next())
        .unwrap_or("");
    if platforms == "any" {
        return true;
    }
    platforms.split('.').any(|tag| platform_fits(tag, os, arch))
}

#[mvl::total]
fn platform_fits(tag: &str, os: &str, arch: &str) -> bool {
    let ends = |suffixes: &[&str]| suffixes.iter().any(|suffix| tag.ends_with(suffix));
    match (os, arch) {
        ("macos", "aarch64") => {
            ![tag.starts_with("macosx"), ends(&["arm64", "universal2"])].contains(&false)
        }
        ("macos", "x86_64") => ![
            tag.starts_with("macosx"),
            ends(&["x86_64", "universal2", "intel"]),
        ]
        .contains(&false),
        ("linux", "aarch64" | "x86_64") => {
            let linux = ["manylinux", "musllinux", "linux"]
                .iter()
                .any(|prefix| tag.starts_with(prefix));
            ![linux, tag.ends_with(arch)].contains(&false)
        }
        ("windows", "x86_64") => tag == "win_amd64",
        ("windows", "aarch64") => tag == "win_arm64",
        _ => true,
    }
}

/// The project's PEP 792 status (`active`, `archived`, `quarantined`,
/// `deprecated`), if the page gives one.
#[mvl::total]
pub fn project_status(body: &[u8]) -> Option<String> {
    json::parse(body)
        .ok()?
        .get("project-status")?
        .get("status")?
        .as_str()
        .map(str::to_string)
}

/// A page with only its wheels: under `sdists = "refuse"`, so a resolver
/// picks a wheel instead of an sdist it would be refused.
#[mvl::total]
pub fn wheels_only(body: &[u8]) -> Result<Vec<u8>, FilterError> {
    let page = json::parse(body)?;
    let Value::Object(fields) = page else {
        return Err(FilterError::Unparsable(
            "the page is not a JSON object".to_string(),
        ));
    };
    let wheel = |entry: &Value| {
        entry
            .get("filename")
            .and_then(Value::as_str)
            .is_some_and(|f| f.ends_with(".whl"))
    };
    let fixed = fields
        .into_iter()
        .map(|(key, value)| match (key.as_str(), value) {
            ("files", Value::Array(entries)) => (
                key,
                Value::Array(entries.into_iter().filter(wheel).collect()),
            ),
            (_, value) => (key, value),
        })
        .collect();
    Ok(Value::Object(fixed).to_json().into_bytes())
}

/// A page as sluis serves it: every file URL relative to the page, files
/// that aren't on [`FILES_HOST`] or aren't a wheel or sdist dropped, and the
/// key that would send the client elsewhere removed: `provenance`
/// (pypi.org/integrity). `core-metadata` stays: the client fetches the
/// metadata file next to the distribution, through sluis. A page that doesn't parse
/// is refused.
#[mvl::total]
pub fn rewrite_page(body: &[u8], page_url: Option<&str>) -> Result<Vec<u8>, FilterError> {
    let page = json::parse(body)?;
    let Value::Object(fields) = page else {
        return Err(FilterError::Unparsable(
            "the page is not a JSON object".to_string(),
        ));
    };
    let package = fields
        .iter()
        .find(|(k, _)| k == "name")
        .and_then(|(_, v)| v.as_str())
        .unwrap_or("")
        .to_string();
    let prefix = format!("https://{FILES_HOST}/");
    let fixed = fields
        .into_iter()
        .map(|(key, value)| match (key.as_str(), value) {
            ("files", Value::Array(entries)) => (
                key,
                Value::Array(
                    entries
                        .into_iter()
                        .filter_map(|entry| served_file(entry, &package, &prefix, page_url))
                        .collect(),
                ),
            ),
            (_, value) => (key, value),
        })
        .collect();
    Ok(Value::Object(fixed).to_json().into_bytes())
}

/// The path on the page's own origin that a file `url` names: absolute on
/// that origin, an absolute path, or relative to the page, without a
/// fragment (`#sha256=…`). None for another host, a query, or a path that
/// climbs out of the root.
#[mvl::total]
fn same_origin_path(url: &str, page_url: &str) -> Option<String> {
    let scheme_end = page_url.find("://")?.checked_add(3)?;
    let path_start = page_url
        .get(scheme_end..)?
        .find('/')?
        .checked_add(scheme_end)?;
    let origin = page_url.get(..path_start)?;
    let page_path = page_url.get(path_start..)?;
    let reference = url.split('#').next()?;
    if reference.contains('?') {
        return None;
    }
    let joined = if let Some(rest) = reference.strip_prefix(origin) {
        // `http://host` is not `http://host.evil`.
        if !rest.starts_with('/') {
            return None;
        }
        rest.to_string()
    } else if [reference.contains("://"), reference.starts_with("//")].contains(&true) {
        return None;
    } else if reference.starts_with('/') {
        reference.to_string()
    } else {
        let dir = page_path.rsplit_once('/').map_or("", |(dir, _)| dir);
        format!("{dir}/{reference}")
    };
    let mut path: Vec<&str> = Vec::new();
    for segment in joined.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                path.pop()?;
            }
            other => path.push(other),
        }
    }
    Some(format!("/{}", path.join("/")))
}

/// One file entry as served, or none if sluis can't serve the file.
#[mvl::total]
fn served_file(entry: Value, package: &str, prefix: &str, page_url: Option<&str>) -> Option<Value> {
    let Value::Object(fields) = entry else {
        return None;
    };
    let file = fields
        .iter()
        .find(|(k, _)| k == "filename")
        .and_then(|(_, v)| v.as_str())?
        .to_string();
    let url = fields
        .iter()
        .find(|(k, _)| k == "url")
        .and_then(|(_, v)| v.as_str())?;
    // On pypi.org's files host, or on the page's own origin (absolute, or
    // relative to the page): an index that serves its own files.
    let tail = match url.strip_prefix(prefix) {
        Some(path) => format!("/{path}"),
        None => format!("/~{}", same_origin_path(url, page_url?)?),
    };
    let relative = format!("../../files{tail}");
    let (_, named) = file_target(&format!("/files{tail}"))?;
    let ok = ![named == file, file_version(package, &file).is_some()].contains(&false);
    if !ok {
        return None;
    }
    let dropped = ["provenance"];
    Some(Value::Object(
        fields
            .into_iter()
            .filter(|(k, _)| !dropped.contains(&k.as_str()))
            .map(|(k, v)| match k.as_str() {
                "url" => (k, Value::String(relative.clone())),
                _ => (k, v),
            })
            .collect(),
    ))
}

/// A page without the files of `held` versions, and without them in
/// `versions`. Every other file is kept as it was.
#[mvl::total]
pub fn filter_page(body: &[u8], held: &[String]) -> Result<Vec<u8>, FilterError> {
    let page = json::parse(body)?;
    let Value::Object(fields) = page else {
        return Err(FilterError::Unparsable(
            "the page is not a JSON object".to_string(),
        ));
    };
    let package = fields
        .iter()
        .find(|(k, _)| k == "name")
        .and_then(|(_, v)| v.as_str())
        .unwrap_or("")
        .to_string();
    let is_held = |version: &str| held.iter().any(|h| h == version);
    let fixed = fields
        .into_iter()
        .map(|(key, value)| match (key.as_str(), value) {
            ("files", Value::Array(entries)) => (
                key,
                Value::Array(
                    entries
                        .into_iter()
                        .filter(|entry| {
                            // A file whose version can't be read is dropped,
                            // never guessed to be released.
                            entry
                                .get("filename")
                                .and_then(Value::as_str)
                                .and_then(|f| file_version(&package, f))
                                .is_some_and(|v| !is_held(&v))
                        })
                        .collect(),
                ),
            ),
            ("versions", Value::Array(versions)) => (
                key,
                Value::Array(
                    versions
                        .into_iter()
                        .filter(|v| v.as_str().is_none_or(|v| !is_held(v)))
                        .collect(),
                ),
            ),
            (_, value) => (key, value),
        })
        .collect();
    Ok(Value::Object(fixed).to_json().into_bytes())
}

/// The code a file runs on install, from its name and, for a wheel, its zip
/// directory: an sdist builds; a top-level `.pth` file in a wheel runs at
/// every interpreter start (spike 004, finding 6). The zip's entries are
/// what an installer unpacks, so they, not `RECORD`, are what counts. A
/// metadata file runs nothing; a wheel that isn't a readable zip is
/// reported as such, so it is never taken for harmless.
#[mvl::total]
pub fn install_code(file: &str, bytes: &[u8]) -> InstallCode {
    if file.ends_with(".metadata") {
        return InstallCode::default();
    }
    if !file.ends_with(".whl") {
        return InstallCode {
            build: true,
            startup: Vec::new(),
        };
    }
    let startup = match crate::zip::Archive::open(std::io::Cursor::new(bytes)) {
        Ok(archive) => archive
            .entries()
            .iter()
            .map(|e| e.name.clone())
            .filter(|name| ![name.contains('/'), !name.ends_with(".pth")].contains(&true))
            .collect(),
        Err(_) => vec!["(the wheel's zip directory can't be read)".to_string()],
    };
    InstallCode {
        build: false,
        startup,
    }
}
