//! The generic artifact model (ADR-0010).
//!
//! What every layer above the protocol works with: artifact identity (registry,
//! name, version, sluis's own SHA-256), native hashes, publish time and
//! first-seen time, facts, release state and IFC labels, and lockfile entries.
//! Registry adapters translate between this model and each native protocol.

use crate::registry::Registry;

/// A single artifact version's identity, per spec 001, Req 14: which
/// registry it came from, its package name and version, and sluis's own
/// SHA-256 of its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactId {
    pub registry: Registry,
    pub name: String,
    pub version: String,
}

/// A native hash, alongside the sluis hash: cargo's `cksum` (SHA-256), npm's
/// `integrity` (SHA-512), PyPI's file SHA-256, or Go's `h1:` hash. Adapters
/// verify artifacts against this; the store key uses the sluis hash instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeHash {
    /// cargo's `cksum`.
    Sha256Hex(String),
    /// npm's `integrity`, e.g. `sha512-<base64>`.
    Integrity(String),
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

/// A single entry in a lockfile, as parsed by an adapter for the audit
/// (`Cargo.lock`, `package-lock.json`, …): name, version, native hash and
/// where the adapter found it recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockfileEntry {
    pub name: String,
    pub version: String,
    pub native_hash: Option<NativeHash>,
    pub source: String,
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
    fn native_hash_variants_are_distinct() {
        let a = NativeHash::Integrity("sha512-abc".to_string());
        let b = NativeHash::Sha256Hex("abc".to_string());
        assert_ne!(a, b);
    }
}
