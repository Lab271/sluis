//! Metadata served downward is built from the released set (spec 002, Req 1;
//! E3-S5): a version held in quarantine, recalled or blocked doesn't appear
//! in the index file or packument, so the package manager resolves the
//! previous version. The ETag is computed over what is served, so it changes
//! when the set does.
//!
//! The adapters' filters (`cargo::filter_index`, `npm::filter_packument`)
//! refuse metadata they can't parse rather than guess: a
//! version that should be hidden must never slip through unread.

use crate::hash::Sha256;
use crate::json::JsonError;
use crate::policy::{Permit, Policy};
use crate::registry::Registry;
use crate::registry::cargo;
use crate::registry::npm;
use crate::registry::pypi;

/// Why metadata couldn't be filtered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterError {
    /// Not JSON, or not the shape a registry's metadata has.
    Unparsable(String),
}

impl From<JsonError> for FilterError {
    #[mvl::total]
    fn from(error: JsonError) -> FilterError {
        FilterError::Unparsable(format!("{error:?}"))
    }
}

/// `body` without the `held` versions, by `registry`'s metadata format.
#[mvl::total]
pub fn released(registry: Registry, body: &[u8], held: &[String]) -> Result<Vec<u8>, FilterError> {
    match registry {
        Registry::Cargo => cargo::filter_index(body, held),
        Registry::Npm => npm::filter_packument(body, held),
        Registry::Pypi => pypi::filter_page(body, held),
        // Leaving held versions out of `list` and `@latest` is E6-S4; until
        // then a held version is never listed by guessing.
        Registry::Go => Err(FilterError::Unparsable(
            "held versions of a Go module are left out of its list with E6-S4".to_string(),
        )),
    }
}

/// The metadata body the gate serves: without the `held` versions, and for
/// PyPI with its file URLs pointing back through sluis (ADR-0014), held
/// versions or not, and without sdists when the policy refuses them.
#[mvl::total]
pub fn served(
    registry: Registry,
    body: &[u8],
    held: &[String],
    policy: &Policy,
    page_url: Option<&str>,
) -> Result<Vec<u8>, FilterError> {
    match registry {
        Registry::Pypi => {
            let page = pypi::filter_page(body, held)?;
            let page = match policy.sdists {
                Permit::Refuse => pypi::wheels_only(&page)?,
                Permit::Allow => page,
            };
            pypi::rewrite_page(&page, page_url)
        }
        Registry::Cargo | Registry::Npm | Registry::Go => {
            if held.is_empty() {
                Ok(body.to_vec())
            } else {
                released(registry, body, held)
            }
        }
    }
}

/// A strong ETag for a body: `"sluis-"` and the start of its SHA-256.
#[mvl::total]
pub fn etag_for(body: &[u8]) -> String {
    let digest = Sha256::of(body);
    format!("\"sluis-{}\"", digest.hex().get(..32).unwrap_or(""))
}
