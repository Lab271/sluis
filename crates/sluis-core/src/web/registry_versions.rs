//! The source registry's version list for one package (#422, ADR-0033).
//!
//! The dashboard has no HTTP client. [`Lister`] asks layer 1, in process,
//! for the package's metadata document as a layer 2 would, so TLS, the
//! allow-list, the mirror and the metadata revalidation all apply, and keeps
//! the answer for [`CACHE_SECS`]. Only a package the book already has a
//! record of can be asked about, so the screen cannot be used to probe the
//! registry for arbitrary names.

use crate::http::request::RequestHead;
use crate::registry::{Registry, cargo, go, npm, pypi};
use crate::upstream::Upstream;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// How long one package's list is kept before the registry is asked again.
pub const CACHE_SECS: i64 = 60;

/// The most versions one list returns.
pub const MAX_VERSIONS: usize = 500;

/// One version the registry lists, and what it says against it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub version: String,
    /// Why the registry yanked or deprecated it; `Some("")` if it gives no
    /// reason. `None` for a plain version.
    pub flag: Option<String>,
}

type Cache = HashMap<(Registry, String), (i64, Result<Vec<Listed>, String>)>;

/// Layer 1, asked for a package's version list.
#[derive(Clone)]
pub struct Lister {
    upstream: Upstream,
    cache: Arc<Mutex<Cache>>,
}

impl Lister {
    #[mvl::partial]
    pub fn new(upstream: Upstream) -> Lister {
        Lister {
            upstream,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// The versions `registry` lists for `package`, or why it could not be
    /// asked. A failure is kept for the same short while as a list, so a
    /// registry that is down is not hammered by reloads.
    #[mvl::partial]
    #[mvl::effect(Net)]
    pub fn list(&self, registry: Registry, package: &str, now: i64) -> Result<Vec<Listed>, String> {
        let key = (registry, package.to_string());
        let kept = self
            .cache
            .lock()
            .ok()
            .and_then(|cache| cache.get(&key).cloned())
            .filter(|(at, _)| now.saturating_sub(*at) < CACHE_SECS);
        if let Some((_, answer)) = kept {
            return answer;
        }
        let answer = self.ask(registry, package);
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(key, (now, answer.clone()));
        }
        answer
    }

    #[mvl::partial]
    #[mvl::effect(Net)]
    fn ask(&self, registry: Registry, package: &str) -> Result<Vec<Listed>, String> {
        let path = metadata_path(registry, package)
            .ok_or_else(|| "not a package name the registry accepts".to_string())?;
        let mut request = RequestHead::get(&path);
        request.headers.push((
            crate::protocol::PROTOCOL_HEADER.to_string(),
            crate::protocol::PROTOCOL_VERSION.to_string(),
        ));
        let response = self.upstream.handle(request);
        if response.status != 200 {
            return Err(format!("the registry answered {}", response.status));
        }
        Ok(parse(registry, &response.body))
    }
}

/// The layer 1 path of a package's metadata document, if `package` is a name
/// that can be put in one.
#[mvl::total]
pub fn metadata_path(registry: Registry, package: &str) -> Option<String> {
    let plain = !package.is_empty()
        && package.len() < 215
        && package
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/@+~".contains(c))
        && !package.contains("..");
    plain.then(|| match registry {
        Registry::Cargo => format!("/cargo/index{}", cargo::index_path(package)),
        Registry::Npm => format!("/npm{}", npm::packument_path(package)),
        Registry::Pypi => format!("/pypi{}", pypi::page_path(package)),
        Registry::Go => format!("/go/{}/@v/list", go::escape(package)),
    })
}

/// The versions in a metadata document, newest listed last as the registry
/// gives them, at most [`MAX_VERSIONS`], with its yank or deprecation.
#[mvl::total]
pub fn parse(registry: Registry, body: &[u8]) -> Vec<Listed> {
    let flagged = |facts: Vec<(String, crate::facts::Facts)>| {
        facts
            .into_iter()
            .map(|(version, f)| Listed {
                version,
                flag: f.yanked,
            })
            .collect::<Vec<_>>()
    };
    let mut out = match registry {
        Registry::Cargo => {
            let yanked = cargo::yanked_versions(body);
            cargo::index_facts(body)
                .into_iter()
                .map(|(version, _)| Listed {
                    flag: yanked.contains(&version).then(String::new),
                    version,
                })
                .collect()
        }
        Registry::Pypi => flagged(pypi::page_facts(body)),
        Registry::Npm => {
            let deprecated = npm::deprecated_versions(body);
            npm::packument_facts(body)
                .into_iter()
                .map(|(version, _)| Listed {
                    flag: deprecated
                        .iter()
                        .find(|(v, _)| *v == version)
                        .map(|(_, reason)| reason.clone()),
                    version,
                })
                .collect()
        }
        Registry::Go => go::list_times(body)
            .into_iter()
            .map(|(version, _)| Listed {
                version,
                flag: None,
            })
            .collect(),
    };
    out.truncate(MAX_VERSIONS);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[mvl::partial]
    fn paths_per_registry() {
        let p = |r, n| metadata_path(r, n);
        assert_eq!(
            p(Registry::Cargo, "serde").as_deref(),
            Some("/cargo/index/se/rd/serde")
        );
        assert_eq!(p(Registry::Npm, "@a/b").as_deref(), Some("/npm/@a%2fb"));
        assert_eq!(
            p(Registry::Pypi, "Foo_Bar").as_deref(),
            Some("/pypi/simple/foo-bar/")
        );
        assert_eq!(
            p(Registry::Go, "github.com/BurntSushi/toml").as_deref(),
            Some("/go/github.com/!burnt!sushi/toml/@v/list")
        );
        assert_eq!(p(Registry::Npm, "a/../b"), None);
        assert_eq!(p(Registry::Cargo, ""), None);
        assert_eq!(p(Registry::Cargo, "a b"), None);
        assert_eq!(p(Registry::Cargo, "a?b"), None);
    }

    #[test]
    #[mvl::partial]
    fn cargo_yank_flag() {
        let body = b"{\"name\":\"x\",\"vers\":\"1.0.0\",\"cksum\":\"00\",\"yanked\":false}\n\
{\"name\":\"x\",\"vers\":\"1.0.1\",\"cksum\":\"00\",\"yanked\":true}\n";
        let got = parse(Registry::Cargo, body);
        assert_eq!(got.len(), 2);
        assert_eq!(got.first().and_then(|l| l.flag.clone()), None);
        assert!(got.get(1).is_some_and(|l| l.flag.is_some()));
    }

    #[test]
    #[mvl::partial]
    fn npm_deprecated_flag() {
        let body = br#"{"versions":{"1.0.0":{},"1.0.1":{"deprecated":"use 2"}}}"#;
        let got = parse(Registry::Npm, body);
        assert_eq!(got.len(), 2);
        let flag = |v: &str| {
            got.iter()
                .find(|l| l.version == v)
                .and_then(|l| l.flag.clone())
        };
        assert_eq!(flag("1.0.0"), None);
        assert_eq!(flag("1.0.1").as_deref(), Some("use 2"));
    }

    #[test]
    #[mvl::partial]
    fn go_list() {
        let got = parse(Registry::Go, b"v1.0.0\nv1.1.0\n");
        assert_eq!(
            got.iter().map(|l| l.version.as_str()).collect::<Vec<_>>(),
            ["v1.0.0", "v1.1.0"]
        );
    }

    #[test]
    #[mvl::partial]
    fn junk_is_empty() {
        for r in Registry::ALL {
            assert!(parse(r, b"\xff not a document").is_empty());
        }
    }
}
