//! Unit tests: fast and offline, against the public API of sluis-core.
//! One module per area next to this file (`tests/unit/<area>.rs`); cargo
//! discovers `tests/unit/main.rs` as the test target `unit`. No `mod.rs`.

mod artifacts;
mod audit_metadata;
mod audit_ranges;
mod baseline;
mod book;
mod control;
mod crash;
mod dirs;
mod filter;
mod gate_views;
mod go;
mod goindex;
mod golock;
mod guard;
mod gzip_metadata;
mod hash;
mod health;
mod http;
mod identity;
mod inflate;
mod json;
mod layers;
mod lockfile;
mod lockfiles_more;
mod logs;
mod mcdc;
mod metadata_ttl;
mod osv;
mod osv_version;
mod policy;
mod policy_edit;
mod pool;
mod protocol_version;
mod pypi;
mod record;
mod references;
mod refusal;
mod registry;
mod rescan;
mod review;
mod serverconfig;
mod setup;
mod snapshot;
mod store;
mod sumdb;
#[path = "sumdb_log.rs"]
mod sumdb_log;
mod time;
mod tmp;
mod typosquat;
mod uplink;
mod upstream;
mod version;
mod zip;
