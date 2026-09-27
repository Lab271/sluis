//! The generic artifact model (ADR-0010).
//!
//! What every layer above the protocol works with: artifact identity (registry,
//! name, version, sluis's own SHA-256), native hashes, publish time and
//! first-seen time, facts, release state and IFC labels, and lockfile entries.
//! Registry adapters translate between this model and each native protocol.
