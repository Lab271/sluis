//! OSV's bulk data on disk, for auditing without sending the dependency list
//! to anyone (E2b-S3, offline mode).
//!
//! Per ecosystem, `<root>/<ecosystem>/` holds `all.zip` (OSV's download), an
//! `index` (`package<TAB>advisory id`, built once by `update-db`, so an audit
//! reads only the advisories that name its packages) and a `manifest` with
//! the SHA-256 of both. An audit checks them against the manifest before
//! trusting them, and refuses data older than [`MAX_AGE`]; `update-db` checks every entry's CRC-32 when it builds
//! the index. Missing or mismatched data is an error, never "no advisories".

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::version::{affects, fixes as names_as_fix};
use super::{
    Advisory, Client, Endpoint, Finding, OsvError, advisory_from, build_findings, ecosystem,
};
use crate::dirs;
use crate::hash::Sha256;
use crate::http::Limits;
use crate::json::{self, Value};
use crate::model::{LockSource, LockfileEntry};
use crate::policy::Severity;
use crate::registry::Registry;
use crate::registry::pypi;
use crate::toml;
use crate::zip::Archive;
use std::time::Duration;

/// `$XDG_CACHE_HOME/sluis/osv`: where `sluis audit update-db` keeps the data.
#[mvl::total]
pub fn default_root() -> Option<PathBuf> {
    dirs::store_dir().map(|p| p.join("osv"))
}

/// Data older than this is refused: an audit against it could miss what was
/// published since.
const MAX_AGE: Duration = Duration::from_secs(30 * 24 * 3600);

/// One ecosystem's directory under `root`.
#[mvl::total]
pub fn ecosystem_dir(root: &Path, registry: Registry) -> PathBuf {
    root.join(ecosystem(registry))
}

#[mvl::partial]
fn db_error(what: &str, e: impl std::fmt::Debug) -> OsvError {
    OsvError::Database(format!("{what}: {e:?}"))
}

/// What `update-db` fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub advisories: usize,
    pub bytes: usize,
    /// The packages whose advisories differ from the data this replaced;
    /// `None` when there was no data before (everything is new).
    pub changed: Option<Vec<String>>,
}

/// Download `registry`'s `all.zip` from `endpoint`, check every entry, build
/// its index and manifest, and replace the data under `root`. The old data is
/// kept if anything fails. The archive is held in memory while it downloads
/// (the client has no streaming download); everything after reads it from disk.
#[mvl::partial]
pub fn update(root: &Path, registry: Registry, endpoint: &Endpoint) -> Result<Report, OsvError> {
    let limits = Limits {
        max_body_bytes: 1024 * 1024 * 1024,
        io_timeout: Duration::from_secs(60),
        total_timeout: Duration::from_secs(30 * 60),
        ..Limits::standard()
    };
    let client = Client::new(endpoint, limits)?;
    let path = format!("/{}/all.zip", ecosystem(registry));
    let response = client.get_response(&path)?;
    let last_modified = response.header("last-modified").unwrap_or("").to_string();
    install(root, registry, &response.body, &last_modified)
}

/// How long the refresh waits after a pass in which an update failed: 10
/// minutes, doubling for each further failed pass in a row, never more than
/// the refresh `interval` itself (#448). `failed_passes` counts this pass.
#[mvl::total]
pub fn retry_delay(failed_passes: u32, interval: Duration) -> Duration {
    const FIRST: Duration = Duration::from_secs(600);
    let doublings = failed_passes.saturating_sub(1).min(20);
    FIRST.saturating_mul(1 << doublings).min(interval)
}

/// Install `archive` (an OSV `all.zip`) as `registry`'s data under `root`:
/// check every entry, build the index and manifest, and replace the old
/// data, which is kept if anything fails. [`update`] after its download;
/// also how data fetched elsewhere is brought to an air-gapped server.
#[mvl::partial]
pub fn install(
    root: &Path,
    registry: Registry,
    archive: &[u8],
    last_modified: &str,
) -> Result<Report, OsvError> {
    let dir = ecosystem_dir(root, registry);
    // Unique per call: a server's refresh and a manual install may run at once
    // on one root, and neither may clear the other's half-written staging.
    static INSTALLS: AtomicU64 = AtomicU64::new(0);
    let tag = format!(
        "{}-{}",
        std::process::id(),
        INSTALLS.fetch_add(1, Ordering::Relaxed)
    );
    let staging = dir.with_extension(format!("new-{tag}"));
    fs::remove_dir_all(&staging).ok();
    fs::create_dir_all(&staging).map_err(|e| db_error("create", e))?;
    fs::write(staging.join("all.zip"), archive).map_err(|e| db_error("write", e))?;
    let advisories = build_index(&staging, registry)?;
    let index = fs::read(staging.join("index")).map_err(|e| db_error("read index", e))?;
    let changed = fs::read(dir.join("index"))
        .ok()
        .map(|old| changed_packages(&old, &index));
    let manifest = format!(
        "sha256 = \"{}\"\nindex_sha256 = \"{}\"\nadvisories = {advisories}\nlast_modified = \"{}\"\n",
        Sha256::of(archive).hex(),
        Sha256::of(&index).hex(),
        last_modified.replace(['"', '\\', '\n', '\r'], "")
    );
    fs::write(staging.join("manifest"), manifest).map_err(|e| db_error("write", e))?;
    // Move the old data aside first, so a failed swap can put it back.
    let old = dir.with_extension(format!("old-{tag}"));
    fs::remove_dir_all(&old).ok();
    let had_old = fs::rename(&dir, &old).is_ok();
    if let Err(e) = fs::rename(&staging, &dir) {
        if had_old {
            fs::rename(&old, &dir).ok();
        }
        return Err(db_error("replace", e));
    }
    fs::remove_dir_all(&old).ok();
    Ok(Report {
        advisories,
        bytes: archive.len(),
        changed,
    })
}

/// The packages whose advisory IDs differ between two indexes
/// (`package<TAB>id` lines): what a rescan must look at (E4-S7).
#[mvl::total]
pub fn changed_packages(old: &[u8], new: &[u8]) -> Vec<String> {
    let read = |bytes: &[u8]| {
        let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for line in String::from_utf8_lossy(bytes).lines() {
            if let Some((name, id)) = line.split_once('\t') {
                map.entry(name.to_string())
                    .or_default()
                    .push(id.to_string());
            }
        }
        for ids in map.values_mut() {
            ids.sort();
        }
        map
    };
    let (old, new) = (read(old), read(new));
    let mut names: Vec<String> = old
        .keys()
        .chain(new.keys())
        .filter(|name| old.get(*name) != new.get(*name))
        .cloned()
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The data's age, from its manifest: when `update-db` last replaced it.
#[mvl::partial]
pub fn fetched_at(root: &Path, registry: Registry) -> Option<std::time::SystemTime> {
    fs::metadata(ecosystem_dir(root, registry).join("manifest"))
        .and_then(|m| m.modified())
        .ok()
}

/// What a package's advisories say about one version of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bearing {
    /// The advisories that affect it.
    pub affecting: Vec<Advisory>,
    /// The advisories that name it as their fix.
    pub fixed: Vec<Advisory>,
}

/// One ecosystem's open data, and the manifest time it was opened at.
type OpenDb = (
    Registry,
    std::time::SystemTime,
    std::sync::Arc<std::sync::Mutex<Db>>,
);

/// The offline data as the gate reads it at fetch time (E4-S5): each
/// ecosystem's archive opened and checked once, and again only when
/// `update-db` (or the server's own refresh) replaced it, so a request pays
/// an index lookup, not a hash of the whole archive.
pub struct Advisories {
    root: PathBuf,
    open: std::sync::Mutex<Vec<OpenDb>>,
}

impl std::fmt::Debug for Advisories {
    #[mvl::total]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Advisories({})", self.root.display())
    }
}

impl Advisories {
    /// The data under `root`, opened on first use.
    #[mvl::total]
    pub fn at(root: PathBuf) -> Advisories {
        Advisories {
            root,
            open: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// When `registry`'s data was last replaced (its manifest's time): it
    /// differs whenever what [`Advisories::affecting`] answers may.
    #[mvl::partial]
    pub fn stamp(&self, registry: Registry) -> Option<std::time::SystemTime> {
        fetched_at(&self.root, registry)
    }

    /// Where the data is.
    #[mvl::total]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Whether `registry`'s data opens and matches its manifest: a fresh
    /// manifest alone doesn't say the archive and index are still there
    /// (#225). Opened once per manifest, so asking again is cheap.
    #[mvl::partial]
    pub fn check(&self, registry: Registry) -> Result<(), OsvError> {
        self.db(registry).map(|_| ())
    }

    /// `registry`'s data as the startup banner shows it, from the files
    /// alone (nothing is hashed): its age in days, or what's wrong with it.
    #[mvl::partial]
    pub fn describe(&self, registry: Registry) -> Result<u64, String> {
        let dir = ecosystem_dir(&self.root, registry);
        let stamp = fetched_at(&self.root, registry).ok_or_else(|| "missing".to_string())?;
        let absent: Vec<&str> = ["all.zip", "index"]
            .into_iter()
            .filter(|f| !dir.join(f).is_file())
            .collect();
        if !absent.is_empty() {
            return Err(format!("incomplete (no {})", absent.join(", ")));
        }
        let days = stamp.elapsed().map_or(0, |age| age.as_secs() / 86_400);
        if days > MAX_AGE.as_secs() / 86_400 {
            return Err(format!("stale ({days}d)"));
        }
        Ok(days)
    }

    /// How many distinct advisories `registry`'s index names, for the
    /// statistics page; an error when there is no index.
    #[mvl::partial]
    pub fn count(&self, registry: Registry) -> Result<u64, String> {
        let path = ecosystem_dir(&self.root, registry).join("index");
        let text = fs::read_to_string(&path).map_err(|e| e.to_string())?;
        let ids: std::collections::HashSet<&str> = text
            .lines()
            .filter_map(|line| line.split_once('\t').map(|(_, id)| id))
            .collect();
        Ok(ids.len() as u64)
    }

    /// Every advisory (withdrawn ones left out) that affects each of
    /// `versions` of `name`, in order; an error when there is no trusted,
    /// current data for the registry, never an empty answer for it.
    #[mvl::partial]
    pub fn affecting(
        &self,
        registry: Registry,
        name: &str,
        versions: &[String],
    ) -> Result<Vec<Vec<Advisory>>, OsvError> {
        Ok(self
            .bearing_on(registry, name, versions)?
            .into_iter()
            .map(|bearing| bearing.affecting)
            .collect())
    }

    /// For each of `versions` of `name`, in order: the advisories that affect
    /// it, and those that name it as their fix (#190). Withdrawn ones are left
    /// out of both. One read of the package's advisories serves both.
    #[mvl::partial]
    pub fn bearing_on(
        &self,
        registry: Registry,
        name: &str,
        versions: &[String],
    ) -> Result<Vec<Bearing>, OsvError> {
        let db = self.db(registry)?;
        let db = db
            .lock()
            .map_err(|_| OsvError::Database("the advisory data's lock is poisoned".to_string()))?;
        let docs: Vec<Value> = db
            .candidates(&index_key(registry, name))
            .iter()
            .map(|id| db.document(id))
            .collect::<Result<_, _>>()?;
        let eco = ecosystem(registry);
        let mut out = Vec::new();
        for version in versions {
            let mut bearing = Bearing::default();
            for doc in &docs {
                let (affected, fixed) = (
                    affects(doc, eco, name, version),
                    names_as_fix(doc, eco, name, version),
                );
                if !(affected || fixed) {
                    continue;
                }
                let advisory = advisory_from(doc)?;
                if advisory.withdrawn {
                    continue;
                }
                if fixed {
                    bearing.fixed.push(advisory.clone());
                }
                if affected {
                    bearing.affecting.push(advisory);
                }
            }
            out.push(bearing);
        }
        Ok(out)
    }

    /// The open database for `registry`: opened (and checked) again when its
    /// manifest changed, refused when it is too old.
    #[mvl::partial]
    fn db(&self, registry: Registry) -> Result<std::sync::Arc<std::sync::Mutex<Db>>, OsvError> {
        let dir = ecosystem_dir(&self.root, registry);
        let stamp = fetched_at(&self.root, registry).ok_or_else(|| {
            OsvError::NoDatabase(format!(
                "no {} advisory data in {}; run `sluis audit update-db`",
                ecosystem(registry),
                dir.display()
            ))
        })?;
        if stamp.elapsed().is_ok_and(|age| age > MAX_AGE) {
            return Err(OsvError::Database(format!(
                "{} is over {} days old; run `sluis audit update-db`",
                dir.display(),
                MAX_AGE.as_secs() / 86_400
            )));
        }
        let mut open = self
            .open
            .lock()
            .map_err(|_| OsvError::Database("the advisory data's lock is poisoned".to_string()))?;
        if let Some((_, _, db)) = open.iter().find(|(r, s, _)| *r == registry && *s == stamp) {
            return Ok(std::sync::Arc::clone(db));
        }
        let db = std::sync::Arc::new(std::sync::Mutex::new(Db::open(&dir, registry)?));
        open.retain(|(r, _, _)| *r != registry);
        open.push((registry, stamp, std::sync::Arc::clone(&db)));
        Ok(db)
    }
}

/// Read every advisory in `dir/all.zip` (checking its CRC-32) and write
/// `dir/index`: one `package<TAB>id` line per package an advisory names in
/// this ecosystem. Returns the number of advisories.
#[mvl::partial]
pub fn build_index(dir: &Path, registry: Registry) -> Result<usize, OsvError> {
    let file = File::open(dir.join("all.zip")).map_err(|e| db_error("open all.zip", e))?;
    let mut archive = Archive::open(file).map_err(|e| db_error("all.zip", e))?;
    let entries = archive.entries().to_vec();
    let mut lines = String::new();
    let mut advisories = 0usize;
    for entry in entries.iter().filter(|e| e.name.ends_with(".json")) {
        let bytes = archive.read(entry).map_err(|e| db_error(&entry.name, e))?;
        let doc = json::parse(&bytes).map_err(|e| db_error(&entry.name, e))?;
        let advisory = advisory_from(&doc)?;
        advisories = advisories.saturating_add(1);
        for name in package_names(&doc, ecosystem(registry)) {
            lines.push_str(&format!(
                "{}\t{}\n",
                index_key(registry, &name),
                advisory.id
            ));
        }
    }
    fs::write(dir.join("index"), lines).map_err(|e| db_error("write index", e))?;
    Ok(advisories)
}

/// A package's name as the index keys it: as written, except PyPI's,
/// normalised (PEP 503), since OSV keeps the spelling a project published
/// (`Zope.Interface`) and sluis asks with the normalised one.
#[mvl::total]
fn index_key(registry: Registry, name: &str) -> String {
    match registry {
        Registry::Pypi => pypi::normalize(name).unwrap_or_else(|| name.to_string()),
        Registry::Cargo | Registry::Npm | Registry::Go => name.to_string(),
    }
}

/// The packages of `ecosystem` an OSV document lists as affected; names that
/// would break the index format are left out.
#[mvl::total]
fn package_names(doc: &Value, ecosystem: &str) -> Vec<String> {
    let Some(Value::Array(affected)) = doc.get("affected") else {
        return Vec::new();
    };
    let mut names: Vec<String> = affected
        .iter()
        .filter_map(|a| {
            let package = a.get("package")?;
            (package.get("ecosystem")?.as_str()? == ecosystem)
                .then(|| package.get("name")?.as_str().map(str::to_string))?
        })
        .filter(|n| !n.contains(['\t', '\n', '\r']))
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Every registry package in `locked` with a non-ignored advisory in the
/// bulk data under `root`. Every ecosystem present in `locked` needs its
/// data: without it the audit fails ([`OsvError::NoDatabase`]) rather than
/// pass.
#[mvl::partial]
pub fn audit(
    root: &Path,
    locked: &[(Registry, LockfileEntry)],
    threshold: Option<Severity>,
) -> Result<Vec<Finding>, OsvError> {
    let mut ids: Vec<Vec<String>> = vec![Vec::new(); locked.len()];
    let mut advisories: BTreeMap<String, Advisory> = BTreeMap::new();
    for registry in Registry::ALL {
        let asked: Vec<usize> = locked
            .iter()
            .enumerate()
            .filter(|(_, (r, e))| *r == registry && matches!(e.source, LockSource::Registry { .. }))
            .map(|(i, _)| i)
            .collect();
        if asked.is_empty() {
            continue;
        }
        let db = Db::open(&ecosystem_dir(root, registry), registry)?;
        for index in asked {
            let Some(((_, entry), found)) = locked.get(index).zip(ids.get_mut(index)) else {
                continue;
            };
            for id in db.candidates(&entry.name) {
                let doc = db.document(id)?;
                if affects(&doc, ecosystem(registry), &entry.name, &entry.version) {
                    found.push(id.clone());
                    advisories.insert(id.clone(), advisory_from(&doc)?);
                }
            }
        }
    }
    Ok(build_findings(locked, ids, &advisories, threshold))
}

/// The advisories that name each locked registry version as its fix, from
/// the data under `root` (#190), the same way the gate finds them. A locked
/// version none names is left out.
#[mvl::partial]
pub fn fixes(
    root: &Path,
    locked: &[(Registry, LockfileEntry)],
) -> Result<crate::audit::metadata::Fixes, OsvError> {
    let data = Advisories::at(root.to_path_buf());
    let mut out = crate::audit::metadata::Fixes::new();
    for (registry, entry) in locked {
        if !matches!(entry.source, LockSource::Registry { .. }) {
            continue;
        }
        let found = data
            .bearing_on(*registry, &entry.name, std::slice::from_ref(&entry.version))?
            .pop()
            .map(|b| b.fixed)
            .unwrap_or_default();
        if !found.is_empty() {
            out.insert(
                (registry.name(), entry.name.clone(), entry.version.clone()),
                found,
            );
        }
    }
    Ok(out)
}

/// One ecosystem's verified data, open for reading.
struct Db {
    archive: std::cell::RefCell<Archive<File>>,
    by_name: BTreeMap<String, crate::zip::Entry>,
    index: BTreeMap<String, Vec<String>>,
}

impl Db {
    #[mvl::partial]
    fn open(dir: &Path, registry: Registry) -> Result<Db, OsvError> {
        let missing = || {
            OsvError::NoDatabase(format!(
                "no {} advisory data in {}; run `sluis audit update-db`",
                ecosystem(registry),
                dir.display()
            ))
        };
        let manifest = fs::read_to_string(dir.join("manifest")).map_err(|_| missing())?;
        let field = |name: &str| -> Result<String, OsvError> {
            toml::read(&manifest)
                .ok()
                .and_then(|tables| tables.into_iter().next())
                .and_then(|t| {
                    t.fields
                        .into_iter()
                        .find_map(|f| match (f.key.as_str() == name, f.value) {
                            (true, toml::Value::Str(hex)) => Some(hex),
                            _ => None,
                        })
                })
                .ok_or_else(|| {
                    OsvError::Database(format!("{}: unreadable manifest", dir.display()))
                })
        };
        let expected = field("sha256")?;
        let expected_index = field("index_sha256")?;
        let age = fs::metadata(dir.join("manifest"))
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok());
        if age.is_some_and(|a| a > MAX_AGE) {
            return Err(OsvError::Database(format!(
                "{} is over {} days old; run `sluis audit update-db`",
                dir.display(),
                MAX_AGE.as_secs() / 86_400
            )));
        }
        let zip_path = dir.join("all.zip");
        let file = File::open(&zip_path).map_err(|_| missing())?;
        let actual = Sha256::of_reader(&file).map_err(|e| db_error("read all.zip", e))?;
        if actual.hex() != expected {
            return Err(OsvError::Database(format!(
                "{} doesn't match its manifest; run `sluis audit update-db`",
                zip_path.display()
            )));
        }
        let archive = Archive::open(file).map_err(|e| db_error("all.zip", e))?;
        let by_name = archive
            .entries()
            .iter()
            .map(|e| (e.name.clone(), e.clone()))
            .collect();
        let mut index: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let text = fs::read_to_string(dir.join("index")).map_err(|_| missing())?;
        if Sha256::of(text.as_bytes()).hex() != expected_index {
            return Err(OsvError::Database(format!(
                "{}/index doesn't match its manifest; run `sluis audit update-db`",
                dir.display()
            )));
        }
        for line in text.lines() {
            if let Some((name, id)) = line.split_once('\t') {
                index
                    .entry(name.to_string())
                    .or_default()
                    .push(id.to_string());
            }
        }
        Ok(Db {
            archive: std::cell::RefCell::new(archive),
            by_name,
            index,
        })
    }

    /// The advisories that name `package`.
    #[mvl::total]
    fn candidates(&self, package: &str) -> &[String] {
        self.index.get(package).map(Vec::as_slice).unwrap_or(&[])
    }

    /// The advisory `id`, read from the archive (checking its CRC-32).
    #[mvl::partial]
    fn document(&self, id: &str) -> Result<Value, OsvError> {
        let name = format!("{id}.json");
        let entry = self
            .by_name
            .get(&name)
            .ok_or_else(|| OsvError::Database(format!("{name} is indexed but not in all.zip")))?;
        let bytes = self
            .archive
            .borrow_mut()
            .read(entry)
            .map_err(|e| db_error(&name, e))?;
        json::parse(&bytes).map_err(|e| db_error(&name, e))
    }
}
