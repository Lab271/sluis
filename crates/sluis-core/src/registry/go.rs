//! The Go adapter (ADR-0010, ADR-0015): the module proxy protocol, GOPROXY.
//! A module version is three documents, `<version>.info` (the version and
//! its time), `<version>.mod` (its `go.mod`) and `<version>.zip` (its
//! source), next to a project's `@v/list` and `@latest`. Module paths and
//! versions are escaped in URLs: an uppercase letter is `!` and its
//! lowercase letter. `go.sum` records hashes of contents and no URL, so
//! nothing is rewritten.

pub mod h1;
pub mod index;
pub mod lock;
pub mod sumdb;

/// The registry's short name.
pub const NAME: &str = "go";

/// proxy.golang.org: the default origin.
pub const PROXY_HOST: &str = "proxy.golang.org";

/// Where a Go path (the part of the downstream path after `/go`) is served
/// from. Module paths and versions are in their plain, unescaped form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// `/<module>/@v/list`: the versions, one per line.
    List(String),
    /// `/<module>/@latest`: the latest version, as an `.info` document.
    Latest(String),
    /// `/<module>/@v/<version>.info`.
    Info(String, String),
    /// `/<module>/@v/<version>.mod`.
    Mod(String, String),
    /// `/<module>/@v/<version>.zip`.
    Zip(String, String),
    /// `/sumdb/sum.golang.org/…`: the checksum database, served through the
    /// proxy so Go never goes around it.
    Sumdb(sumdb::Route),
}

/// A path or version as it appears in a URL: an uppercase letter becomes
/// `!` and its lowercase letter.
#[mvl::total]
pub fn escape(plain: &str) -> String {
    let mut out = String::with_capacity(plain.len());
    for c in plain.chars() {
        if c.is_ascii_uppercase() {
            out.push('!');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// The inverse of [`escape`]. None for an uppercase letter left bare, or a
/// `!` not followed by a lowercase letter: another spelling of the same
/// module would otherwise name it twice.
#[mvl::total]
pub fn unescape(escaped: &str) -> Option<String> {
    let mut out = String::with_capacity(escaped.len());
    let mut bang = false;
    for c in escaped.chars() {
        if bang {
            if !c.is_ascii_lowercase() {
                return None;
            }
            out.push(c.to_ascii_uppercase());
            bang = false;
        } else if c == '!' {
            bang = true;
        } else if c.is_ascii_uppercase() {
            return None;
        } else {
            out.push(c);
        }
    }
    (!bang).then_some(out)
}

/// Whether `module` can be a module path: `/`-separated elements of letters,
/// digits and `-._~`, none empty, `.` or `..`, none starting or ending with
/// `.`. Stricter than `go` is not the point: nothing like an escape, a query
/// or a climb reaches an upstream URL.
#[mvl::total]
pub fn valid_module(module: &str) -> bool {
    let element_ok = |e: &str| {
        ![
            !e.is_empty(),
            !e.starts_with('.'),
            !e.ends_with('.'),
            e.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._~".contains(c)),
        ]
        .contains(&false)
    };
    !module.is_empty() && module.split('/').all(element_ok)
}

/// Whether `version` can be a module version: a `v` and then letters,
/// digits and `.+-` (`v1.2.3`, `v1.2.3-pre.1`, `v1.2.3+incompatible`,
/// `v0.0.0-20200101000000-abcdefabcdef`).
#[mvl::total]
pub fn valid_version(version: &str) -> bool {
    version.strip_prefix('v').is_some_and(|rest| {
        ![
            !rest.is_empty(),
            rest.len() < 100,
            rest.chars()
                .all(|c| c.is_ascii_alphanumeric() || ".+-".contains(c)),
        ]
        .contains(&false)
    })
}

/// Map a downstream path (after `/go`) to a [`Route`]. Anything else is
/// None.
#[mvl::total]
pub fn route(rest: &str) -> Option<Route> {
    // The go command percent-encodes the `!` of an escaped capital
    // (`%21burnt%21sushi`); that is the only escape it sends.
    let decoded = rest.replace("%21", "!");
    let rest = decoded.as_str();
    if let Some(sumdb) = sumdb::parse_path(rest) {
        return Some(Route::Sumdb(sumdb));
    }
    let path = rest.strip_prefix('/')?;
    if let Some(escaped) = path.strip_suffix("/@latest") {
        let module = unescape(escaped).filter(|m| valid_module(m))?;
        return Some(Route::Latest(module));
    }
    let (escaped_module, document) = path.split_once("/@v/")?;
    let module = unescape(escaped_module).filter(|m| valid_module(m))?;
    if document == "list" {
        return Some(Route::List(module));
    }
    let (escaped_version, kind) = document.rsplit_once('.')?;
    let version = unescape(escaped_version).filter(|v| valid_version(v))?;
    match kind {
        "info" => Some(Route::Info(module, version)),
        "mod" => Some(Route::Mod(module, version)),
        "zip" => Some(Route::Zip(module, version)),
        _ => None,
    }
}

/// The upstream path (after the origin) for a route: the canonical,
/// escaped form, rebuilt from the parsed parts rather than copied.
#[mvl::total]
pub fn upstream_path(route: &Route) -> String {
    match route {
        Route::List(module) => format!("/{}/@v/list", escape(module)),
        Route::Latest(module) => format!("/{}/@latest", escape(module)),
        Route::Info(module, version) => {
            format!("/{}/@v/{}.info", escape(module), escape(version))
        }
        Route::Mod(module, version) => format!("/{}/@v/{}.mod", escape(module), escape(version)),
        Route::Zip(module, version) => format!("/{}/@v/{}.zip", escape(module), escape(version)),
        Route::Sumdb(route) => sumdb::origin_path(route),
    }
}

/// The module a path (after `/go`) is about, if it names one.
#[mvl::total]
pub fn module_name(rest: &str) -> Option<String> {
    match route(rest)? {
        Route::List(module)
        | Route::Latest(module)
        | Route::Info(module, _)
        | Route::Mod(module, _)
        | Route::Zip(module, _) => Some(module),
        Route::Sumdb(_) => None,
    }
}

/// The module and artifact (`<version>.mod` or `<version>.zip`) a path
/// names, if it is one of the two that are verified (the `.info` document
/// is metadata).
#[mvl::total]
pub fn artifact_target(rest: &str) -> Option<(String, String)> {
    match route(rest)? {
        Route::Mod(module, version) => Some((module, format!("{version}.mod"))),
        Route::Zip(module, version) => Some((module, format!("{version}.zip"))),
        Route::List(_) | Route::Latest(_) | Route::Info(_, _) | Route::Sumdb(_) => None,
    }
}

/// The version of an artifact name (`v1.2.3.zip` or `v1.2.3.mod`).
#[mvl::total]
pub fn artifact_version(artifact: &str) -> Option<String> {
    artifact
        .strip_suffix(".zip")
        .or_else(|| artifact.strip_suffix(".mod"))
        .filter(|v| valid_version(v))
        .map(str::to_string)
}

/// Whether two module paths are the same module: Go compares them exactly.
#[mvl::total]
pub fn same_name(a: &str, b: &str) -> bool {
    a == b
}

/// Whether `module` is in an internal `namespace`: the namespace itself, or
/// a path below it (`corp.example` holds `corp.example/tools/x` and not
/// `corp.example.evil/x`).
#[mvl::total]
pub fn in_namespace(namespace: &str, module: &str) -> bool {
    let bare = namespace.trim_end_matches('/');
    [module == bare, module.starts_with(&format!("{bare}/"))].contains(&true)
}

/// Whether `namespace` can be an internal namespace: a valid module path
/// prefix.
#[mvl::total]
pub fn valid_namespace(namespace: &str) -> bool {
    valid_module(namespace.trim_end_matches('/'))
}

/// The versions a `list` document names, one per line (anything after the
/// first field of a line is not part of the version).
#[mvl::total]
fn list_versions(list: &str) -> Vec<(&str, &str)> {
    list.lines()
        .filter_map(|line| {
            let line = line.trim();
            let (version, rest) = line.split_once(' ').unwrap_or((line, ""));
            valid_version(version).then_some((version, rest.trim()))
        })
        .collect()
}

/// A `list` with the time each version was first served, in unix seconds,
/// after it: the document layer 1 gives layer 2, which strips the times
/// again ([`filter_list`]). `published` says when a version was first served,
/// if it is known; a version without a time is listed bare.
#[mvl::total]
pub fn augment_list(list: &str, published: impl Fn(&str) -> Option<i64>) -> String {
    let mut out = String::new();
    for (version, _) in list_versions(list) {
        match published(version) {
            Some(at) => out.push_str(&format!("{version} {at}\n")),
            None => out.push_str(&format!("{version}\n")),
        }
    }
    out
}

/// Each version of an augmented `list` and when it was first served.
#[mvl::total]
pub fn list_times(list: &[u8]) -> Vec<(String, Option<i64>)> {
    let Ok(text) = std::str::from_utf8(list) else {
        return Vec::new();
    };
    list_versions(text)
        .into_iter()
        .map(|(version, time)| (version.to_string(), time.parse::<i64>().ok()))
        .collect()
}

/// An augmented `list` as go reads it: the times gone, and the `held`
/// versions left out.
#[mvl::total]
pub fn filter_list(list: &[u8], held: &[String]) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(list) else {
        return Vec::new();
    };
    let mut out = String::new();
    for (version, _) in list_versions(text) {
        if !held.iter().any(|h| h == version) {
            out.push_str(version);
            out.push('\n');
        }
    }
    out.into_bytes()
}

/// What `@latest` resolves to among `versions`: the highest release, or if
/// there is none the highest pre-release (a pseudo-version is one). Go's own
/// rule, for the versions a `list` names.
#[mvl::total]
pub fn latest_of(versions: &[String]) -> Option<String> {
    use crate::osv::version::Version;
    let mut best: Option<(bool, Version, &String)> = None;
    for version in versions {
        let Some(parsed) = Version::parse(version) else {
            continue;
        };
        let release = !version.contains('-');
        let better = match &best {
            None => true,
            Some((best_release, best_version, _)) => {
                (release, &parsed) > (*best_release, best_version)
            }
        };
        if better {
            best = Some((release, parsed, version));
        }
    }
    best.map(|(_, _, version)| version.clone())
}

/// The `h1:` hash of a Go artifact's bytes, as the artifact is named (`<version>.zip` or
/// `<version>.mod`), for a module no database publishes a hash for (ADR-0017). None for
/// another kind of artifact, or a zip that doesn't read.
#[mvl::total]
pub fn native_of(artifact: &str, bytes: &[u8]) -> Option<crate::model::NativeHash> {
    use crate::model::{GoDocument, GoSum, NativeHash};
    let (document, digest) = if artifact.ends_with(".zip") {
        (GoDocument::Zip, h1::of_zip(bytes)?)
    } else if artifact.ends_with(".mod") {
        (GoDocument::Mod, h1::of_mod(bytes))
    } else {
        return None;
    };
    Some(NativeHash::Go(GoSum { document, digest }))
}
