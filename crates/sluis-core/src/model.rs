//! The generic artifact model (ADR-0010).
//!
//! What every layer above the protocol works with: artifact identity (registry,
//! name, version, sluis's own SHA-256), native hashes, publish time and
//! first-seen time, facts, release state and IFC labels, and lockfile entries.
//! Registry adapters translate between this model and each native protocol.

use crate::hash::{Sha256, Sha512};
use crate::registry::Registry;

/// A single artifact version's identity: which registry it came from, and
/// its package name and version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactId {
    pub registry: Registry,
    pub name: String,
    pub version: String,
}

/// An artifact as sluis records it (spec 001, Req 14): its identity, sluis's
/// own SHA-256 of its bytes (the store key), and the registry's native hash
/// it was verified against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactRecord {
    pub id: ArtifactId,
    pub sluis_sha256: Sha256,
    pub native: NativeHash,
}

/// A registry's native hash, typed per ecosystem (ADR-0010: enum dispatch, no
/// `dyn`). Adapters read it from metadata; verification and the lockfile
/// audit use it, while the store key uses the sluis hash. Go's `h1:`, which is
/// computed over a module zip's contents, joins with E6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeHash {
    /// cargo's `cksum` from the sparse index: SHA-256 of the `.crate` file.
    Cargo(Sha256),
    /// npm's `dist.integrity` from the packument: SHA-512 of the tarball.
    Npm(Sha512),
    /// PyPI's `hashes.sha256` from the Simple API (PEP 691): SHA-256 of the
    /// wheel or sdist.
    Pypi(Sha256),
}

impl NativeHash {
    /// Whether `bytes` are the artifact this hash was published for.
    #[mvl::total]
    pub fn verify(&self, bytes: &[u8]) -> bool {
        match self {
            NativeHash::Cargo(expected) | NativeHash::Pypi(expected) => {
                Sha256::of(bytes) == *expected
            }
            NativeHash::Npm(expected) => Sha512::of(bytes) == *expected,
        }
    }

    /// The inverse of [`NativeHash::describe`], for records sluis writes
    /// itself. `None` for anything else.
    #[mvl::total]
    pub fn from_description(s: &str) -> Option<NativeHash> {
        if let Some(hex) = s.strip_prefix("cksum ") {
            Sha256::from_hex(hex).ok().map(NativeHash::Cargo)
        } else if let Some(hex) = s.strip_prefix("sha256:") {
            Sha256::from_hex(hex).ok().map(NativeHash::Pypi)
        } else {
            Sha512::from_integrity(s).ok().map(NativeHash::Npm)
        }
    }

    /// The hash as its ecosystem writes it, for messages: `cksum <hex>`,
    /// `sha512-<base64>`, `sha256:<hex>`.
    #[mvl::total]
    pub fn describe(&self) -> String {
        match self {
            NativeHash::Cargo(d) => format!("cksum {}", d.hex()),
            NativeHash::Npm(d) => d.integrity(),
            NativeHash::Pypi(d) => format!("sha256:{}", d.hex()),
        }
    }
}

/// When an artifact was published upstream, and when the gate first saw it
/// (ADR-0003's delay rule compares the two).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timestamps {
    pub published_at: Option<i64>,
    pub first_seen_at: Option<i64>,
}

/// The release state a version is in (ADR-0003).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseState {
    Quarantined,
    Released,
    Recalled,
    Blocked,
}

/// The IFC labels a version carries as it moves through the layers (ADR-0004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IfcLabel {
    Tainted,
    Verified,
    Released,
}

/// Code an artifact runs when it is installed or loaded, as far as sluis can
/// tell from its name and its archive's directory (E5-S6; spec 002 Req 12).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallCode {
    /// It builds from source on install, running its build backend (a
    /// Python sdist).
    pub build: bool,
    /// Files that run at interpreter start once installed (a wheel's
    /// top-level `.pth` files: the LiteLLM case).
    pub startup: Vec<String>,
}

impl InstallCode {
    /// The fact as the record states it; none if there is no such code.
    #[mvl::total]
    pub fn describe(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.build {
            parts.push(
                "builds from source on install (an sdist runs its build backend)".to_string(),
            );
        }
        if !self.startup.is_empty() {
            parts.push(format!(
                "runs at interpreter start: {}",
                self.startup.join(", ")
            ));
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }
}

/// What a registry says about one published version: the facts the audit
/// checks a lockfile against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryFacts {
    /// Unix seconds; `None` where the registry doesn't say.
    pub published_at: Option<i64>,
    /// The registry's own hash of the artifact, if it gives one.
    pub native_hash: Option<NativeHash>,
    /// The registry has withdrawn the version (cargo: yanked).
    pub yanked: bool,
    /// Every artifact hash the registry publishes for the version, when it
    /// publishes several (PyPI); empty for cargo and npm.
    pub hashes: Vec<NativeHash>,
}

/// Where a locked package comes from. Anything that isn't the registry
/// bypasses every registry and therefore sluis (cargo `git+` and path
/// sources; npm `git`, `file:` and off-registry tarball URLs), so it is
/// flagged rather than skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockSource {
    /// Recorded against the registry: the URL it is fetched from (npm's
    /// `resolved`) or the registry's own URL (cargo's `source`).
    Registry { url: String },
    /// Fetched from somewhere else: the source as the lockfile records it.
    NonRegistry { source: String },
}

/// A single entry in a lockfile, as parsed by an adapter for the audit
/// (`Cargo.lock`, `package-lock.json`, …): name, version, native hash and
/// where the adapter found it recorded. A non-registry entry has no hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockfileEntry {
    pub name: String,
    pub version: String,
    pub native_hash: Option<NativeHash>,
    /// Every artifact hash the lockfile pins for this version, when it pins
    /// several (PyPI: one per wheel and sdist); then `native_hash` is none.
    /// Empty for cargo and npm, which pin one.
    pub hashes: Vec<NativeHash>,
    pub source: LockSource,
    /// Why there is no registry hash when that is how the format works (yarn
    /// berry records a checksum of its own): the entry is then checked by
    /// name and version only, and the report says so.
    pub checksum_note: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[mvl::total]
    fn artifact_id_carries_registry_name_and_version() {
        let id = ArtifactId {
            registry: Registry::Npm,
            name: "left-pad".to_string(),
            version: "1.3.0".to_string(),
        };
        assert_eq!(id.registry, Registry::Npm);
        assert_eq!(id.name, "left-pad");
    }

    #[test]
    #[mvl::total]
    fn the_same_sha256_is_distinct_per_ecosystem() {
        let digest = Sha256::of(b"x");
        assert_ne!(NativeHash::Cargo(digest.clone()), NativeHash::Pypi(digest));
    }
}
