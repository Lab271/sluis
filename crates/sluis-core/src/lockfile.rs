//! Lockfiles as `sluis prefetch` and `sluis audit` read them (E2-S5, E2b-S1):
//! each locked package with its native hash and where it comes from. Offline,
//! the registry ones are the references layer 3 serves from (spec 001, Req 3:
//! "the current metadata or lockfile"). The readers live in the registry
//! adapters (ADR-0010) and are total: a hostile lockfile is an error, never
//! a panic.

use crate::hash::HashError;
use crate::json::JsonError;
use crate::model::{LockSource, LockfileEntry, NativeHash};
use crate::references::{ArtifactKey, artifact_key};
use crate::registry::{Registry, npm};

pub use crate::registry::cargo::cargo_lock;
pub use crate::registry::go::lock::{go_mod, go_sum};
pub use crate::registry::npm::package_lock;
pub use crate::registry::npm::pnpm::pnpm_lock;
pub use crate::registry::npm::yarn::yarn_lock;
pub use crate::registry::pypi::lock::{pylock_toml, requirements_txt, uv_lock};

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

/// The registry path (after `/cargo` or `/npm`) that downloads a lockfile
/// entry: what a package manager asks sluis for. `None` for an entry that
/// doesn't come from the registry.
#[mvl::total]
pub fn artifact_path(registry: Registry, entry: &LockfileEntry) -> Option<String> {
    let LockSource::Registry { url } = &entry.source else {
        return None;
    };
    match registry {
        Registry::Cargo => Some(format!("/dl/{}/{}/download", entry.name, entry.version)),
        Registry::Npm => Some(format!(
            "/{}/-/{}",
            entry.name,
            npm::tarball_name_from_url(url)?
        )),
        // No Python lockfile is read yet: E5-S9 (#125).
        Registry::Pypi => None,
        // `go.sum` is read with E6-S6.
        Registry::Go => None,
    }
}

/// The reference a lockfile entry gives: which artifact, and its hash.
#[mvl::total]
pub fn reference(registry: Registry, entry: &LockfileEntry) -> Option<(ArtifactKey, NativeHash)> {
    let native = entry.native_hash.clone()?;
    let key = artifact_key(registry, &artifact_path(registry, entry)?)?;
    Some((key, native))
}
