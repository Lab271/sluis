//! The registry section (ADR-0010): one pure adapter per registry.
//!
//! Every registry-specific detail lives in `registry/<name>.rs` (and
//! `registry/<name>/`). The set of registries is closed, so dispatch is a
//! `match` over [`Registry`] rather than a trait object: adding a variant makes
//! every operation that doesn't handle it fail to compile.

pub mod cargo;
pub mod npm;

/// Every registry sluis speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Registry {
    /// crates.io and other cargo sparse registries.
    Cargo,
    /// registry.npmjs.org and other npm registries.
    Npm,
}

impl Registry {
    /// All registries, in a stable order.
    pub const ALL: [Registry; 2] = [Registry::Cargo, Registry::Npm];

    /// The registry a downstream path belongs to, and the rest of the path:
    /// `/cargo/index/it/oa/itoa` gives `(Cargo, "/index/it/oa/itoa")`.
    #[mvl::total]
    pub fn from_path(path: &str) -> Option<(Registry, &str)> {
        Registry::ALL.into_iter().find_map(|r| {
            let rest = path.strip_prefix('/')?.strip_prefix(r.name())?;
            (rest.is_empty() || rest.starts_with('/')).then_some((r, rest))
        })
    }

    /// The registry with this short name.
    #[mvl::total]
    pub fn from_name(name: &str) -> Option<Registry> {
        Registry::ALL.into_iter().find(|r| r.name() == name)
    }

    /// The registry's short name, as used in paths (`/cargo`, `/npm`) and logs.
    #[mvl::total]
    pub fn name(self) -> &'static str {
        match self {
            Registry::Cargo => cargo::NAME,
            Registry::Npm => npm::NAME,
        }
    }
}
