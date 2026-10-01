//! `sluis prefetch` (E2-S5, spec 001 Req 4): warm the cache from a project's
//! lockfiles while online, so the project builds offline afterwards.
//!
//! A client of a running `sluis dev`: every locked artifact (and, for cargo,
//! its index file, which cargo reads even with a lockfile) is requested
//! through layer 3, so it takes the same verify-and-store path as a real
//! build. Each lockfile hash is then recorded as a reference in the state
//! directory, which is what `sluis dev --offline` serves from.

use super::layers::{references_path, token_path};
use sluis_core::fsutil::read_if_present;
use sluis_core::guard;
use sluis_core::http::Limits;
use sluis_core::http::client::fetch_plain;
use sluis_core::lockfile::{self, LockError};
use sluis_core::model::LockfileEntry;
use sluis_core::references::{References, artifact_key, metadata_path};
use sluis_core::registry::Registry;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Options for `sluis prefetch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The port `sluis dev` listens on.
    pub port: u16,
    /// The project directory holding the lockfiles.
    pub dir: PathBuf,
}

/// Parse `sluis prefetch` arguments: `[--port N] [DIR]`.
#[mvl::total]
pub fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut options = Options {
        port: 7271,
        dir: PathBuf::from("."),
    };
    let mut awaiting_port = false;
    let mut dir_given = false;
    for arg in args {
        if awaiting_port {
            options.port = arg.parse().map_err(|_| format!("invalid port: {arg}"))?;
            awaiting_port = false;
        } else if arg == "--port" {
            awaiting_port = true;
        } else if arg.starts_with('-') {
            return Err(format!("unknown argument for prefetch: {arg}"));
        } else if dir_given {
            return Err(format!(
                "prefetch takes one project directory; got another: {arg}"
            ));
        } else {
            options.dir = PathBuf::from(arg);
            dir_given = true;
        }
    }
    if awaiting_port {
        return Err("--port needs a value".to_string());
    }
    Ok(options)
}

/// Run `sluis prefetch`. Returns the process exit code: 0 when every locked
/// artifact is cached, 1 otherwise.
#[mvl::partial]
#[mvl::effect(Console, Fs, Net, Env)]
pub fn command(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let options = match parse_options(args) {
        Ok(o) => o,
        Err(e) => return fail(&mut stderr, &e, 2),
    };
    match run(&options) {
        Ok(failures) if failures.is_empty() => 0,
        Ok(failures) => {
            for failure in &failures {
                match writeln!(stderr, "sluis prefetch: {failure}") {
                    Ok(()) | Err(_) => {}
                }
            }
            1
        }
        Err(e) => fail(&mut stderr, &e, 1),
    }
}

/// Prefetch every locked artifact; returns the ones that failed.
#[mvl::partial]
#[mvl::effect(Console, Fs, Net, Env)]
fn run(options: &Options) -> Result<Vec<String>, String> {
    let locked = read_lockfiles(&options.dir)?;
    if locked.is_empty() {
        return Err(format!(
            "no Cargo.lock or package-lock.json with registry packages in {}",
            options.dir.display()
        ));
    }
    let token_file = token_path()?;
    let token = guard::read_token(&token_file)
        .map_err(|e| format!("cannot read {}: {e}", token_file.display()))?
        .ok_or_else(|| {
            format!(
                "no sluis token at {}; start `sluis dev` or run `sluis setup` first",
                token_file.display()
            )
        })?;
    let path = references_path()?;
    let references =
        References::load(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut failures = Vec::new();
    let mut cached = 0usize;
    for (registry, entry) in &locked {
        match prefetch_one(options.port, &token, *registry, entry) {
            Ok(()) => {
                if let Some((key, native)) = lockfile::reference(*registry, entry) {
                    references.insert(key, native);
                }
                cached = cached.saturating_add(1);
            }
            Err(e) => failures.push(format!(
                "{} {} ({}): {e}",
                entry.name,
                entry.version,
                registry.name()
            )),
        }
    }
    references
        .save(&path)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    println!(
        "sluis prefetch: {cached} of {} locked artifacts cached; references in {}",
        locked.len(),
        path.display()
    );
    Ok(failures)
}

/// Every registry package with a recorded hash in `dir`'s `Cargo.lock` and
/// `package-lock.json`: the ones there is something to prefetch and verify.
#[mvl::partial]
#[mvl::effect(Fs)]
fn read_lockfiles(dir: &Path) -> Result<Vec<(Registry, LockfileEntry)>, String> {
    let mut locked = Vec::new();
    let describe = |file: &str, e: LockError| format!("{file}: {e:?}");
    if let Some(text) = read_lockfile(&dir.join("Cargo.lock"))? {
        let entries = lockfile::cargo_lock(&String::from_utf8_lossy(&text))
            .map_err(|e| describe("Cargo.lock", e))?;
        locked.extend(prefetchable(entries).map(|e| (Registry::Cargo, e)));
    }
    if let Some(bytes) = read_lockfile(&dir.join("package-lock.json"))? {
        let entries =
            lockfile::package_lock(&bytes).map_err(|e| describe("package-lock.json", e))?;
        locked.extend(prefetchable(entries).map(|e| (Registry::Npm, e)));
    }
    Ok(locked)
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn read_lockfile(path: &Path) -> Result<Option<Vec<u8>>, String> {
    read_if_present(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

#[mvl::total]
fn prefetchable(entries: Vec<LockfileEntry>) -> impl Iterator<Item = LockfileEntry> {
    entries.into_iter().filter(|e| e.native_hash.is_some())
}

/// Fetch one locked artifact through `sluis dev` (and, for cargo, the index
/// file cargo will ask for offline), checking it against the lockfile's hash.
#[mvl::partial]
#[mvl::effect(Net)]
fn prefetch_one(
    port: u16,
    token: &str,
    registry: Registry,
    entry: &LockfileEntry,
) -> Result<(), String> {
    let rest = lockfile::artifact_path(registry, entry).ok_or_else(|| {
        format!(
            "{} has no registry tarball to fetch in the lockfile",
            entry.name
        )
    })?;
    match registry {
        Registry::Cargo => {
            // The index file cargo will ask for offline.
            let key = artifact_key(registry, &rest).ok_or_else(|| {
                format!("{} {} is not a cargo artifact", entry.name, entry.version)
            })?;
            get(
                port,
                token,
                &format!("/{}{}", registry.name(), metadata_path(&key)),
            )?;
        }
        // npm ci reads nothing but the lockfile and the tarballs; no Python
        // lockfile is prefetched yet (E5-S9, #125).
        Registry::Npm | Registry::Pypi => {}
    }
    let artifact_path = format!("/{}{rest}", registry.name());
    let body = get(port, token, &artifact_path)?;
    match &entry.native_hash {
        Some(native) if native.verify(&body) => Ok(()),
        _ => Err("sluis served bytes that don't match the lockfile's hash".to_string()),
    }
}

/// GET `path` from `sluis dev`, as a package manager would: patient, and
/// only a 200 counts.
#[mvl::partial]
#[mvl::effect(Net)]
fn get(port: u16, token: &str, path: &str) -> Result<Vec<u8>, String> {
    let patient = Limits::standard().in_front().in_front().in_front();
    let auth = [("Authorization".to_string(), token.to_string())];
    let response = fetch_plain("127.0.0.1", port, path, &auth, &patient).map_err(|e| {
        format!("sluis dev isn't answering on 127.0.0.1:{port} ({e:?}); start it with `sluis dev`")
    })?;
    if response.status == 200 {
        Ok(response.body)
    } else {
        Err(format!(
            "{path} -> {}: {}",
            response.status,
            String::from_utf8_lossy(&response.body).trim()
        ))
    }
}

#[mvl::total]
#[mvl::effect(Console)]
fn fail(stderr: &mut impl Write, message: &str, code: i32) -> i32 {
    match writeln!(stderr, "sluis prefetch: {message}") {
        Ok(()) | Err(_) => {}
    }
    code
}
