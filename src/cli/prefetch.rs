//! `sluis prefetch` (E2-S5, spec 001 Req 4): warm the cache from a project's
//! lockfiles while online, so the project builds offline afterwards.
//!
//! A client of a running `sluis dev`: every locked artifact (and, for cargo,
//! its index file, which cargo reads even with a lockfile) is requested
//! through layer 3, so it takes the same verify-and-store path as a real
//! build. Each lockfile hash is then recorded as a reference in the state
//! directory, which is what `sluis dev --offline` serves from. Python
//! lockfiles pin files by hash, not by name, so a locked version is fetched
//! by its project page: the wheels this machine installs, with their
//! metadata files.

use super::layers::{references_path, token_path};
use sluis_core::audit::lockfiles::{discover, not_hash_pinned, read};
use sluis_core::guard;
use sluis_core::http::Limits;
use sluis_core::http::client::fetch_plain;
use sluis_core::lockfile;
use sluis_core::model::{GoDocument, LockfileEntry, NativeHash};
use sluis_core::references::{ArtifactKey, References, artifact_key, metadata_path};
use sluis_core::registry::Registry;
use sluis_core::registry::go;
use sluis_core::registry::pypi::{self, PageFile};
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
            "no lockfile with registry packages (Cargo.lock, package-lock.json, go.sum, …) in {}",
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
        let fetched = match registry {
            Registry::Pypi => prefetch_python(options.port, &token, entry, &references),
            Registry::Go => prefetch_go(options.port, &token, entry, &references),
            Registry::Cargo | Registry::Npm => prefetch_one(options.port, &token, *registry, entry)
                .map(|()| {
                    if let Some((key, native)) = lockfile::reference(*registry, entry) {
                        references.insert(key, native);
                    }
                }),
        };
        match fetched {
            Ok(()) => cached = cached.saturating_add(1),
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

/// The lockfiles prefetch reads in a project directory, as the audit reads
/// them (E2-S5, E5-S9): `Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`,
/// `yarn.lock`, `uv.lock`, `pylock.toml`, a hash-pinned `requirements.txt` and
/// `go.sum`.
pub(super) const LOCKFILES: [&str; 8] = [
    "Cargo.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "uv.lock",
    "pylock.toml",
    "requirements.txt",
    "go.sum",
];

/// Every registry package with a recorded hash in `dir`'s lockfiles: the ones
/// there is something to prefetch and verify.
#[mvl::partial]
#[mvl::effect(Fs)]
fn read_lockfiles(dir: &Path) -> Result<Vec<(Registry, LockfileEntry)>, String> {
    let roots: Vec<PathBuf> = LOCKFILES
        .iter()
        .map(|name| (*name, dir.join(name)))
        .filter(|(name, path)| path.is_file() && !not_hash_pinned(name, path))
        .map(|(_, path)| path)
        .collect();
    let found = discover(&roots)?;
    let locked = read(&found)?;
    Ok(locked
        .into_iter()
        .filter(|(_, entry)| prefetchable(entry))
        .collect())
}

/// Whether there is a hash to fetch and verify against: one, or for PyPI
/// one per file.
#[mvl::total]
fn prefetchable(entry: &LockfileEntry) -> bool {
    [entry.native_hash.is_some(), !entry.hashes.is_empty()].contains(&true)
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
        // npm ci reads nothing but the lockfile and the tarballs; Python is
        // fetched by its page (`prefetch_python`).
        Registry::Npm | Registry::Pypi | Registry::Go => {}
    }
    let artifact_path = format!("/{}{rest}", registry.name());
    let body = get(port, token, &artifact_path)?;
    match &entry.native_hash {
        Some(native) if native.verify(&body) => Ok(()),
        _ => Err("sluis served bytes that don't match the lockfile's hash".to_string()),
    }
}

/// Fetch one locked Go module version through `sluis dev`: its `.info`, and
/// the zip and `go.mod` whose hashes `go.sum` pins, each checked against that
/// hash (computed over the contents, as go does), and recorded as the
/// reference offline mode serves it from. The checksum database's record of
/// the version is read by sluis itself on the way, and kept with the rest of
/// what `sluis dev` fetched.
#[mvl::partial]
#[mvl::effect(Net)]
fn prefetch_go(
    port: u16,
    token: &str,
    entry: &LockfileEntry,
    references: &References,
) -> Result<(), String> {
    let base = format!(
        "/{}/{}/@v/{}",
        Registry::Go.name(),
        go::escape(&entry.name),
        go::escape(&entry.version)
    );
    get(port, token, &format!("{base}.info"))?;
    for locked in &entry.hashes {
        let NativeHash::Go(sum) = locked else {
            continue;
        };
        let suffix = match sum.document {
            GoDocument::Zip => "zip",
            GoDocument::Mod => "mod",
        };
        let body = get(port, token, &format!("{base}.{suffix}"))?;
        if !locked.verify(&body) {
            return Err(format!(
                "sluis served a {suffix} that doesn't match go.sum's {}",
                locked.describe()
            ));
        }
        references.insert(
            ArtifactKey {
                registry: Registry::Go,
                package: entry.name.clone(),
                artifact: format!("{}.{suffix}", entry.version),
            },
            locked.clone(),
        );
    }
    Ok(())
}

/// Fetch the files of one locked Python version that this machine installs,
/// through `sluis dev`: its project page (which `uv` and `pip` read offline
/// too), each wheel for this operating system and CPU (any Python version),
/// or the sdist if there is none, and their PEP 658 metadata files. A
/// lockfile pins files by hash (a `requirements.txt` has no file names), so
/// the page says which file each hash is; each is checked against it, and
/// recorded as the reference offline mode serves it from.
#[mvl::partial]
#[mvl::effect(Net)]
fn prefetch_python(
    port: u16,
    token: &str,
    entry: &LockfileEntry,
    references: &References,
) -> Result<(), String> {
    let package = pypi::normalize(&entry.name)
        .ok_or_else(|| format!("{} is not a PyPI project name", entry.name))?;
    let page = get(port, token, &format!("/pypi{}", pypi::page_path(&package)))?;
    let pinned: Vec<PageFile> = pypi::page_files(&page, &package, &entry.version)
        .into_iter()
        .filter(|f| entry.hashes.is_empty() || entry.hashes.contains(&f.sha256))
        .collect();
    if pinned.is_empty() {
        return Err("the index lists no file of it with a hash the lockfile pins".to_string());
    }
    let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
    let wheels: Vec<&PageFile> = pinned
        .iter()
        .filter(|f| f.file.ends_with(".whl") && pypi::wheel_fits_host(&f.file, os, arch))
        .collect();
    let wanted: Vec<&PageFile> = if wheels.is_empty() {
        pinned
            .iter()
            .filter(|f| !f.file.ends_with(".whl"))
            .collect()
    } else {
        wheels
    };
    if wanted.is_empty() {
        return Err(format!("it has no wheel for {os}/{arch} and no sdist"));
    }
    for file in wanted {
        let key = |artifact: String| ArtifactKey {
            registry: Registry::Pypi,
            package: package.clone(),
            artifact,
        };
        let body = get(port, token, &format!("/pypi{}", file.path))?;
        if !file.sha256.verify(&body) {
            return Err(format!(
                "sluis served {} with other bytes than the lockfile pins",
                file.file
            ));
        }
        references.insert(key(file.file.clone()), file.sha256.clone());
        if let Some(metadata) = &file.metadata {
            let body = get(port, token, &format!("/pypi{}.metadata", file.path))?;
            if !metadata.verify(&body) {
                return Err(format!(
                    "sluis served {}.metadata with other bytes than its page names",
                    file.file
                ));
            }
            references.insert(key(format!("{}.metadata", file.file)), metadata.clone());
        }
    }
    Ok(())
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
