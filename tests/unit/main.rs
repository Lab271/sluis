//! Unit tests: fast and offline, against the public API of sluis-core.
//! One module per area next to this file (`tests/unit/<area>.rs`); cargo
//! discovers `tests/unit/main.rs` as the test target `unit`. No `mod.rs`.

mod guard;
mod hash;
mod http;
mod layers;
mod lockfile;
mod mcdc;
mod refusal;
mod registry;
mod setup;
mod store;
mod version;
