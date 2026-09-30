//! Lockfiles as `sluis prefetch` and `sluis audit` read them (E2-S5, E2b-S1):
//! each locked package with its native hash and where it comes from. Offline,
//! the registry ones are the references layer 3 serves from (spec 001, Req 3:
//! "the current metadata or lockfile"). The readers live in the registry
//! adapters (ADR-0010) and are total: a hostile lockfile is an error, never
//! a panic.

use crate::hash::HashError;
use crate::json::JsonError;
use crate::model::{LockSource, LockfileEntry, NativeHash};
use crate::references::ArtifactKey;
use crate::registry::{Registry, npm};

pub use crate::registry::cargo::cargo_lock;
pub use crate::registry::npm::package_lock;
pub use crate::registry::npm::pnpm::pnpm_lock;
pub use crate::registry::npm::yarn::yarn_lock;

/// Why a lockfile couldn't be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    /// `package-lock.json` isn't JSON.
    Json(JsonError),
    /// `Cargo.lock` isn't the TOML subset cargo writes: the 1-based line.
    Syntax { line: usize, what: &'static str },
    /// A recorded hash isn't valid.
    Hash(HashError),
}

/// The reference a lockfile entry gives: which artifact, and its hash.
#[mvl::total]
pub fn reference(registry: Registry, entry: &LockfileEntry) -> Option<(ArtifactKey, NativeHash)> {
    let LockSource::Registry { url } = &entry.source else {
        return None;
    };
    let native = entry.native_hash.clone()?;
    // The same key `references::artifact_key` builds from a request.
    let (package, artifact) = match registry {
        Registry::Cargo => (entry.name.to_ascii_lowercase(), entry.version.clone()),
        Registry::Npm => (
            entry.name.clone(),
            npm::tarball_name_from_url(url)?.to_string(),
        ),
    };
    Some((
        ArtifactKey {
            registry,
            package,
            artifact,
        },
        native,
    ))
}
