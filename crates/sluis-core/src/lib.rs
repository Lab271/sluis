//! sluis-core: the generic artifact model, the registry adapters, and the
//! three layers of sluis (ADR-0003, ADR-0010).
//!
//! Module layout follows Rust 2018 style: a `name.rs` file next to a `name/`
//! directory, never `mod.rs` (enforced by `clippy::mod_module_files`).

#![forbid(unsafe_code)]

pub mod audit;
pub mod clamd;
pub mod clock;
pub mod dirs;
pub mod enroll;
pub mod enrolled;
pub mod explain;
pub mod facts;
pub mod filter;
pub mod forwarded;
pub mod fsutil;
pub mod gitmirror;
pub mod guard;
pub mod hash;
pub mod http;
pub mod identity;
pub mod inflate;
pub mod json;
pub mod keys;
pub mod lockfile;
pub mod logs;
pub mod mcp;
pub mod metrics;
pub mod mirror;
pub mod model;
pub mod objstore;
pub mod oplog;
pub mod osv;
pub mod policy;
pub mod protocol;
pub mod ratelimit;
pub mod record;
pub mod references;
pub mod refusal;
pub mod registry;
pub mod review;
pub mod serverconfig;
pub mod setup;
pub mod snapshot;
pub mod store;
pub mod time;
pub mod toml;
pub mod typosquat;
pub mod verified;
pub mod x509;
pub mod zip;

#[cfg(feature = "gate")]
pub mod book;
#[cfg(feature = "gate")]
pub mod control;
#[cfg(feature = "downstream")]
pub mod downstream;
#[cfg(feature = "gate")]
pub mod enroller;
#[cfg(feature = "gate")]
pub mod gate;
#[cfg(all(feature = "gate", feature = "upstream"))]
pub mod renewal;
#[cfg(feature = "gate")]
pub mod rescan;
#[cfg(feature = "gate")]
pub mod reverify;
#[cfg(any(feature = "downstream", feature = "gate"))]
pub mod servedlog;
#[cfg(feature = "gate")]
pub mod sso;
#[cfg(feature = "upstream")]
pub mod upstream;
#[cfg(feature = "gate")]
pub mod web;

/// The version of sluis. Kept equal to `version` in Cargo.toml: both change in
/// one release commit, and `tests/unit/version.rs` fails if they drift.
/// (A literal, because `env!` is outside rust-limit's macro allowlist.)
pub const VERSION: &str = "0.73.1";
