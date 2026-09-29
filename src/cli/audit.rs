//! `sluis audit` (E2b). Only `update-db` so far (E2b-S3): download OSV's bulk
//! advisory data, which `sluis audit --offline` reads instead of asking
//! api.osv.dev, so a project's dependency list never leaves the machine. The
//! audit itself arrives with E2b-S5.

use sluis_core::osv::{bulk_endpoint, db};
use sluis_core::registry::Registry;
use std::io::Write;

/// Run `sluis audit …` and return the exit code.
#[mvl::partial]
#[mvl::effect(Console)]
pub fn command(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("update-db") => update_db(args.get(1..).unwrap_or(&[])),
        _ => fail("usage: sluis audit update-db [cargo|npm]"),
    }
}

/// Which registries `update-db` fetches: the named one, or all.
#[mvl::total]
fn registries(args: &[String]) -> Result<Vec<Registry>, String> {
    match args {
        [] => Ok(Registry::ALL.to_vec()),
        [name] => Registry::from_name(name)
            .map(|r| vec![r])
            .ok_or_else(|| format!("unknown registry `{name}`; expected cargo or npm")),
        _ => Err("update-db takes at most one registry".to_string()),
    }
}

#[mvl::partial]
#[mvl::effect(Console)]
fn update_db(args: &[String]) -> i32 {
    let registries = match registries(args) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let Some(root) = db::default_root() else {
        return fail("cannot find a cache directory: set HOME or XDG_CACHE_HOME");
    };
    for registry in registries {
        match db::update(&root, registry, &bulk_endpoint()) {
            Ok(report) => println!(
                "sluis audit: {} advisories for {} ({} MB) in {}",
                report.advisories,
                registry.name(),
                report.bytes / 1_000_000,
                db::ecosystem_dir(&root, registry).display()
            ),
            Err(e) => return fail(&format!("update-db {}: {e:?}", registry.name())),
        }
    }
    0
}

#[mvl::partial]
#[mvl::effect(Console)]
fn fail(message: &str) -> i32 {
    let mut stderr = std::io::stderr();
    if writeln!(stderr, "sluis: {message}").is_err() {
        return 2;
    }
    2
}
