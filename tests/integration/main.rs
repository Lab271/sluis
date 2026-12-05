//! Integration tests: the real `sluis` binary, and from E1-S4 on real package
//! managers against the real registries (ADR-0005). One module per area next
//! to this file; cargo discovers `tests/integration/main.rs` as the test target
//! `integration`. No `mod.rs`.

mod admin;
mod adversarial;
mod audit;
mod audit_server;
mod baseline;
mod cache;
mod cargo;
mod clamav;
mod cli;
mod config_reload;
mod dev;
mod enrolling;
mod facts;
mod gate;
mod gates;
mod gitmirror;
mod go;
mod guard;
mod harness;
mod init_tls;
mod internal_upstream;
mod killswitch;
mod listeners;
mod mcp;
mod mtls;
mod mtls_tools;
mod no_cache;
mod npm;
mod offline;
mod preflight;
mod protocol;
mod pypi;
mod quarantine;
mod recall;
mod record;
mod retention;
mod sbom;
mod setup;
mod snapshot;
mod split;
mod sso;
#[path = "../unit/sumdb_log.rs"]
mod sumdb_log;
mod upstream_server;
mod web;
