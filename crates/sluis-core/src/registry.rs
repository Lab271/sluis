//! The registry section (ADR-0010): one pure adapter per registry.
//!
//! Every registry-specific detail lives in `registry/<name>.rs` (and
//! `registry/<name>/`). The set of registries is closed, so dispatch is a
//! `match` over [`Registry`] rather than a trait object: adding a variant makes
//! every operation that doesn't handle it fail to compile.

pub mod cargo;
pub mod go;
pub mod npm;
pub mod pypi;

/// Every registry sluis speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Registry {
    /// crates.io and other cargo sparse registries.
    Cargo,
    /// registry.npmjs.org and other npm registries.
    Npm,
    /// pypi.org's simple API and other PEP 691 indexes.
    Pypi,
    /// proxy.golang.org and other module proxies (GOPROXY).
    Go,
}

impl Registry {
    /// All registries, in a stable order.
    pub const ALL: [Registry; 4] = [Registry::Cargo, Registry::Npm, Registry::Pypi, Registry::Go];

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
            Registry::Pypi => pypi::NAME,
            Registry::Go => go::NAME,
        }
    }

    /// The registry's type in a package URL: its name, but for Go, whose
    /// purl type is `golang`.
    #[mvl::total]
    pub fn purl_type(self) -> &'static str {
        match self {
            Registry::Go => "golang",
            Registry::Cargo | Registry::Npm | Registry::Pypi => self.name(),
        }
    }

    /// The registry a package URL type names.
    #[mvl::total]
    pub fn from_purl_type(purl_type: &str) -> Option<Registry> {
        Registry::ALL
            .iter()
            .find(|r| r.purl_type() == purl_type)
            .copied()
    }

    /// Whether two names are the same package in this registry.
    #[mvl::total]
    pub fn same_package(self, a: &str, b: &str) -> bool {
        match self {
            Registry::Cargo => cargo::same_name(a, b),
            Registry::Npm => npm::same_name(a, b),
            Registry::Pypi => pypi::same_name(a, b),
            Registry::Go => go::same_name(a, b),
        }
    }

    /// A name's scope, for registries that have them (npm's `@scope`).
    #[mvl::total]
    pub fn scope_of(self, name: &str) -> Option<&str> {
        match self {
            Registry::Cargo | Registry::Pypi | Registry::Go => None,
            Registry::Npm => npm::scope(name),
        }
    }

    /// Whether `name` is in an internal `namespace` (spec 002, Req 20).
    #[mvl::total]
    pub fn namespace_holds(self, namespace: &str, name: &str) -> bool {
        match self {
            Registry::Cargo => cargo::in_namespace(namespace, name),
            Registry::Npm => npm::in_namespace(namespace, name),
            Registry::Pypi => pypi::in_namespace(namespace, name),
            Registry::Go => go::in_namespace(namespace, name),
        }
    }

    /// Whether `namespace` is a well-formed internal namespace.
    #[mvl::total]
    pub fn namespace_is_valid(self, namespace: &str) -> bool {
        match self {
            Registry::Cargo => cargo::valid_namespace(namespace),
            Registry::Npm => npm::valid_namespace(namespace),
            Registry::Pypi => pypi::valid_namespace(namespace),
            Registry::Go => go::valid_namespace(namespace),
        }
    }

    /// The registries' short names for a message: `` `cargo`, `npm`, `pypi`
    /// or `go` ``.
    #[mvl::total]
    pub fn names() -> String {
        let quoted: Vec<String> = Registry::ALL
            .iter()
            .map(|r| format!("`{}`", r.name()))
            .collect();
        match quoted.split_last() {
            Some((last, [])) => last.clone(),
            Some((last, rest)) => format!("{} or {last}", rest.join(", ")),
            None => String::new(),
        }
    }
}
