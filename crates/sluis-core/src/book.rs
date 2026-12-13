//! The book of artifact records (ADR-0012; E3-S5, E3-S6): every artifact's
//! signed sidecar on disk, and an in-memory index built from them at startup.
//! The filesystem is the truth; the index is a cache of it.
//!
//! Sidecars sit next to their blob, `store/sha256/<aa>/<hash>.cdx.json`. An
//! artifact whose bytes were refused (and not kept) has its record under
//! `store/quarantine/`, named for its identity. Every change writes a new
//! file (temp file, fsync, rename), signed again, and appends one event to
//! the `decisions` log table (ADR-0023); a crash leaves the old sidecar or the new one, never a
//! partial one. One process writes sidecars, and an in-memory lock per
//! artifact serialises changes to one artifact.
//!
//! A sidecar that fails verification at startup is an integrity incident,
//! and its artifact stays held: it is never served on the strength of a
//! record nobody can vouch for.

use crate::clock::now_unix;
use crate::fsutil::{create_private_dir, is_temp_name, remove_if_present, write_atomic};
use crate::hash::Sha256;
use crate::json::Value;
use crate::keys::ServerKey;
use crate::logs::Log;
use crate::mirror::Mirror;
use crate::model::NativeHash;
use crate::osv::db::Advisories;
use crate::policy::Policy;
use crate::record::{BY_ADMIN, ReadError, Record, State, artifact_url};
use crate::registry::Registry;
use crate::verified::ReleasePermit;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// An artifact: registry, package, version, and the file name where a
/// version has several artifacts (PyPI; see [`Record::file`]).
pub type Id = (Registry, String, String, Option<String>);

/// What the book knows of one artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// A record whose signature verified.
    Trusted(Box<Record>),
    /// A sidecar exists but can't be trusted (unsigned, forged, or altered):
    /// the artifact is held.
    Untrusted(String),
}

/// A sidecar found at startup that couldn't be trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incident {
    pub path: PathBuf,
    pub what: String,
}

/// What a state change is made of; the book adds the time, the revision and
/// the identity it already knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    pub sluis_sha256: Option<Sha256>,
    pub native: NativeHash,
    pub upstream_url: String,
    pub published_at: Option<i64>,
    pub licence: Option<String>,
    /// Why the registry withdrew it, if it did (see [`Record::yanked`]).
    pub yanked: Option<String>,
    /// The code it runs on install (see [`Record::install_code`]).
    pub install_code: Option<String>,
    /// The OSV advisories that affect it, by ID.
    pub advisories: Vec<String>,
    /// The informational kind of those that have one (see [`Record::informational`]).
    pub informational: BTreeMap<String, String>,
    pub state: State,
    pub reason: String,
}

/// Why a state change was refused.
#[derive(Debug)]
pub enum ChangeError {
    /// No trusted record for the artifact.
    Unknown,
    /// A release by hand of an artifact whose bytes were never kept.
    NoBytes,
    /// The artifact is blocked, and a block is permanent: it leaves that
    /// state only through [`Book::release_exception`].
    Permanent,
    /// An exception can't release it: its kept bytes are missing or don't
    /// hash to their recorded sha256.
    Integrity(String),
    /// An exception can't release it: an advisory still affects it, or the
    /// advisory data cannot be read to tell.
    Advisories(String),
    /// An exception can't release it: the policy's exclusion list still
    /// covers the version.
    Excluded(String),
    /// The change couldn't be written.
    Io(io::Error),
}

struct Entry {
    standing: Standing,
    path: PathBuf,
    /// The sidecar's modification time and size when it was last read or
    /// written, to notice a change made by another process.
    stamp: Option<Stamp>,
}

type Stamp = (std::time::SystemTime, u64);

/// The stamp of the file at `path`, if it exists.
#[mvl::partial]
#[mvl::effect(Fs)]
fn stamp_of(path: &Path) -> Option<Stamp> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

/// The book.
pub struct Book {
    /// Whether this process is the server, which owns leftover temp files.
    clean_temps: bool,
    mirror: Mirror,
    key: ServerKey,
    decisions: Option<Arc<Log>>,
    clock: fn() -> i64,
    entries: Mutex<HashMap<Id, Entry>>,
    /// Blobs whose sidecar couldn't be trusted, by SHA-256: held even when
    /// the sidecar was too damaged to name its artifact.
    untrusted_blobs: Mutex<HashSet<String>>,
    locks: Mutex<HashMap<Id, Arc<Mutex<()>>>>,
    /// Goes up at every change the index sees (a write, or a sidecar another
    /// process changed): what the snapshot rebuilds on (ADR-0013).
    generation: std::sync::atomic::AtomicU64,
    /// The stamp of `store/changed` when last looked at: an administrator's
    /// command touches it after every change it makes, so the server knows
    /// to read the sidecars again (see [`Book::notice_outside_changes`]).
    outside: Mutex<Option<Stamp>>,
}

impl std::fmt::Debug for Book {
    #[mvl::total]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Book({})", self.mirror.root().display())
    }
}

impl Book {
    /// Open the book over the mirror's store, reading every sidecar. Returns
    /// the sidecars that couldn't be trusted.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn open(
        mirror: Mirror,
        key: ServerKey,
        decisions: Option<Arc<Log>>,
    ) -> io::Result<(Book, Vec<Incident>)> {
        Book::open_as(mirror, key, decisions, true)
    }

    /// [`Book::open`] for a process that is not the server (an administrator's
    /// command): it leaves alone the temp files of writes in progress, which
    /// belong to the running server.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn open_for_admin(
        mirror: Mirror,
        key: ServerKey,
        decisions: Option<Arc<Log>>,
    ) -> io::Result<(Book, Vec<Incident>)> {
        Book::open_as(mirror, key, decisions, false)
    }

    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn open_as(
        mirror: Mirror,
        key: ServerKey,
        decisions: Option<Arc<Log>>,
        clean_temps: bool,
    ) -> io::Result<(Book, Vec<Incident>)> {
        create_private_dir(&quarantine_dir(&mirror))?;
        let book = Book {
            clean_temps,
            mirror,
            key,
            decisions,
            clock: now_unix,
            entries: Mutex::new(HashMap::new()),
            untrusted_blobs: Mutex::new(HashSet::new()),
            locks: Mutex::new(HashMap::new()),
            generation: std::sync::atomic::AtomicU64::new(0),
            outside: Mutex::new(None),
        };
        let incidents = book.load()?;
        book.recover()?;
        Ok((book, incidents))
    }

    /// Settle what a crash mid-release left, by what exists where (ADR-0021):
    /// a released record's quarantine copy goes, and so does any released
    /// object that no record claims (the release is retried).
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn recover(&self) -> io::Result<()> {
        let mut known = HashSet::new();
        for record in self.records() {
            let Some(digest) = &record.sluis_sha256 else {
                continue;
            };
            known.insert(digest.hex().to_string());
            if record.state == State::Released {
                self.mirror.drop_quarantined(record.registry, digest)?;
            }
        }
        self.mirror.sweep_released(&known)?;
        Ok(())
    }

    /// The same book with another clock, for tests.
    #[mvl::total]
    pub fn with_clock(self, clock: fn() -> i64) -> Book {
        Book { clock, ..self }
    }

    /// The server's key, which signs the records and the snapshots.
    #[mvl::total]
    pub fn key(&self) -> &ServerKey {
        &self.key
    }

    /// The public key its records verify against, in hex.
    #[mvl::total]
    pub fn public_hex(&self) -> &str {
        self.key.public_hex()
    }

    /// The bytes of the blob `digest`, or `None` if it isn't stored.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn blob(&self, registry: Registry, digest: &Sha256) -> io::Result<Option<Vec<u8>>> {
        self.mirror.blob(registry, digest)
    }

    /// The sidecar of the blob `digest`.
    #[mvl::total]
    pub fn sidecar_path(&self, digest: &Sha256) -> PathBuf {
        let blob = self.mirror.sidecar_base(digest);
        PathBuf::from(format!("{}.cdx.json", blob.display()))
    }

    #[mvl::total]
    fn quarantine_path(&self, id: &Id) -> PathBuf {
        let name = Sha256::of(artifact_url(id.0, &id.1, &id.2, id.3.as_deref()).as_bytes());
        quarantine_dir(&self.mirror).join(format!("{}.cdx.json", name.hex()))
    }

    /// Read every sidecar under the store into the index.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn load(&self) -> io::Result<Vec<Incident>> {
        let mut incidents = Vec::new();
        for path in self.sidecar_files()? {
            let text = fs::read_to_string(&path)?;
            match Record::from_signed_json(&text, self.key.public_hex()) {
                Ok(record) => self.adopt(record, path),
                Err(error) => {
                    let what = match &error {
                        ReadError::Unsigned => "it carries no signature".to_string(),
                        ReadError::BadSignature => {
                            "its signature doesn't verify against the server's key".to_string()
                        }
                        ReadError::Malformed(why) => format!("it isn't a valid record ({why})"),
                    };
                    // Name the artifact from the untrusted text, only to hold it.
                    if let Ok(named) = Record::from_unverified_json(&text) {
                        let id = named.id();
                        if let Ok(mut entries) = self.entries.lock() {
                            entries.insert(
                                id,
                                Entry {
                                    standing: Standing::Untrusted(what.clone()),
                                    stamp: stamp_of(&path),
                                    path: path.clone(),
                                },
                            );
                        }
                    }
                    // A sidecar sits next to its blob and is named for it.
                    if let Some(hex) = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .and_then(|n| n.strip_suffix(".cdx.json").map(str::to_string))
                    {
                        if let Ok(mut blobs) = self.untrusted_blobs.lock() {
                            blobs.insert(hex);
                        }
                    }
                    incidents.push(Incident { path, what });
                }
            }
        }
        Ok(incidents)
    }

    /// Put a verified record in the index. If the artifact has two
    /// sidecars (a crash between writing one and removing the other), the
    /// later revision wins and the other file is removed.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn adopt(&self, record: Record, path: PathBuf) {
        let id = record.id();
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        // An untrusted sidecar keeps its artifact held: a valid record found
        // elsewhere doesn't lift that, and neither file is deleted.
        let newer = match entries.get(&id) {
            None => Some(true),
            Some(Entry {
                standing: Standing::Trusted(existing),
                ..
            }) => Some(existing.revision < record.revision),
            Some(Entry {
                standing: Standing::Untrusted(_),
                ..
            }) => None,
        };
        match newer {
            Some(true) => {
                if let Some(old) = entries.insert(
                    id,
                    Entry {
                        standing: Standing::Trusted(Box::new(record)),
                        stamp: stamp_of(&path),
                        path,
                    },
                ) {
                    match remove_if_present(&old.path) {
                        Ok(()) | Err(_) => {}
                    }
                }
            }
            // An older duplicate of a record we hold.
            Some(false) => match remove_if_present(&path) {
                Ok(()) | Err(_) => {}
            },
            None => {}
        }
    }

    /// Every `*.cdx.json` under `store/`, in a stable order.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn sidecar_files(&self) -> io::Result<Vec<PathBuf>> {
        let store = self.mirror.root().join("store");
        let mut found = Vec::new();
        let mut dirs = vec![store];
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(&dir)? {
                let path = entry?.path();
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if path.is_dir() {
                    dirs.push(path);
                } else if is_temp_name(&name) {
                    // A write that didn't finish: the sidecar it was
                    // replacing is still there, whole. Only the server
                    // clears them: elsewhere they may be in progress.
                    if self.clean_temps {
                        remove_if_present(&path)?;
                    }
                } else if name.ends_with(".cdx.json") {
                    found.push(path);
                }
            }
        }
        found.sort();
        Ok(found)
    }

    /// Read again the sidecars of `ids` that another process changed since
    /// they were read (an administrator's recall while the server runs): the
    /// filesystem is the truth, and the index follows it.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn refresh(&self, ids: &[Id]) {
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        for id in ids {
            let Some(entry) = entries.get(id) else {
                continue;
            };
            let now = stamp_of(&entry.path);
            if now == entry.stamp {
                continue;
            }
            let path = entry.path.clone();
            match fs::read_to_string(&path) {
                Ok(text) => {
                    let standing = match Record::from_signed_json(&text, self.key.public_hex()) {
                        Ok(record) => Standing::Trusted(Box::new(record)),
                        Err(_) => Standing::Untrusted(
                            "its sidecar changed and no longer verifies".to_string(),
                        ),
                    };
                    entries.insert(
                        id.clone(),
                        Entry {
                            standing,
                            stamp: now,
                            path,
                        },
                    );
                    self.bump();
                }
                // Removed by hand: the artifact is unknown again.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    entries.remove(id);
                    self.bump();
                }
                // A read that failed for another reason (too many open
                // files, say) says nothing about the record: keep what we know.
                Err(_) => {}
            }
        }
    }

    /// [`Book::refresh`] for every artifact the book knows of `package`.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn refresh_package(&self, registry: Registry, package: &str) {
        let ids: Vec<Id> = match self.entries.lock() {
            Ok(entries) => entries
                .keys()
                .filter(|(r, p, _, _)| *r == registry && p == package)
                .cloned()
                .collect(),
            Err(_) => return,
        };
        self.refresh(&ids);
    }

    /// The file an administrator's command touches after each change.
    #[mvl::total]
    fn changed_marker(&self) -> PathBuf {
        self.mirror.root().join("store").join("changed")
    }

    /// Read every sidecar again if an administrator's command changed any
    /// since the last look: one `stat` when nothing changed. What must see
    /// every recall at once (the snapshot) calls this first.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn notice_outside_changes(&self) {
        let now = stamp_of(&self.changed_marker());
        let Ok(mut seen) = self.outside.lock() else {
            return;
        };
        if *seen == now {
            return;
        }
        *seen = now;
        drop(seen);
        self.refresh(&self.ids());
    }

    /// The book's generation: it goes up at every change the index sees.
    #[mvl::total]
    pub fn generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[mvl::total]
    fn bump(&self) {
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Every artifact the book has a record for, trusted or not.
    #[mvl::total]
    pub fn ids(&self) -> Vec<Id> {
        self.entries
            .lock()
            .map(|entries| entries.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Remove bytes from the mirror: an artifact that failed verification
    /// leaves nothing behind.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn discard(&self, registry: Registry, digest: &Sha256) -> io::Result<()> {
        self.mirror.discard(registry, digest)
    }

    /// Record an integrity incident in the `decisions` log: something that
    /// should not have happened, and what was done about it.
    #[mvl::partial]
    #[mvl::effect(Console)]
    pub fn note_incident(&self, what: &str, action: &str) {
        let Some(log) = &self.decisions else {
            return;
        };
        let text = |s: &str| Value::String(s.to_string());
        let fields = vec![
            ("event".to_string(), text("incident")),
            ("what".to_string(), text(what)),
            ("action".to_string(), text(action)),
        ];
        match log.append_at((self.clock)(), fields) {
            Ok(()) => {}
            Err(e) => report_log_failure(&e),
        }
    }

    /// Record in the `decisions` log that the policy file was read again:
    /// `outcome` (loaded, unchanged or refused), `what` (where from, or why
    /// not) and, for a change that took, its `diff`.
    #[mvl::partial]
    #[mvl::effect(Console)]
    pub fn note_policy(&self, outcome: &str, what: &str, diff: &str) {
        let Some(log) = &self.decisions else {
            return;
        };
        let text = |s: &str| Value::String(s.to_string());
        let mut fields = vec![
            ("event".to_string(), text("policy")),
            ("outcome".to_string(), text(outcome)),
            ("what".to_string(), text(what)),
        ];
        if !diff.is_empty() {
            fields.push(("diff".to_string(), text(diff)));
        }
        match log.append_at((self.clock)(), fields) {
            Ok(()) => {}
            Err(e) => report_log_failure(&e),
        }
    }

    /// Note in the `decisions` log what reading the policy file again found:
    /// the diff of a change that took, or why one didn't.
    #[mvl::partial]
    #[mvl::effect(Console)]
    pub fn note_reload(&self, reload: &crate::policy::watch::Reload) {
        use crate::policy::watch::Reload;
        match reload {
            Reload::Loaded { from, diff } => self.note_policy("loaded", from, diff),
            Reload::Unchanged(from) => self.note_policy("unchanged", from, ""),
            Reload::Refused(why) => self.note_policy("refused, the policy in force stays", why, ""),
        }
    }

    /// What the book knows of `id`.
    #[mvl::total]
    pub fn standing(&self, id: &Id) -> Option<Standing> {
        self.entries
            .lock()
            .ok()?
            .get(id)
            .map(|entry| entry.standing.clone())
    }

    /// Whether the blob with this digest has a sidecar that couldn't be
    /// trusted at startup: its bytes are never served.
    #[mvl::total]
    pub fn blob_untrusted(&self, digest: &Sha256) -> bool {
        self.untrusted_blobs
            .lock()
            .is_ok_and(|blobs| blobs.contains(digest.hex()))
    }

    /// The trusted record for `id`, if there is one.
    #[mvl::total]
    pub fn record(&self, id: &Id) -> Option<Record> {
        match self.standing(id)? {
            Standing::Trusted(record) => Some(*record),
            Standing::Untrusted(_) => None,
        }
    }

    /// The artifacts an id names: itself if it names a file, else every
    /// artifact of its version the book knows (a PyPI version's wheels,
    /// sdist and their `.metadata` files; cargo's and npm's one).
    #[mvl::total]
    pub fn artifacts_of(&self, id: &Id) -> Vec<Id> {
        if id.3.is_some() {
            return vec![id.clone()];
        }
        let Ok(entries) = self.entries.lock() else {
            return Vec::new();
        };
        let mut ids: Vec<Id> = entries
            .keys()
            .filter(|(r, p, v, _)| *r == id.0 && *p == id.1 && *v == id.2)
            .cloned()
            .collect();
        // They share registry, package and version.
        ids.sort_by(|a, b| a.3.cmp(&b.3));
        ids
    }

    /// Every trusted record.
    #[mvl::total]
    pub fn records(&self) -> Vec<Record> {
        let Ok(entries) = self.entries.lock() else {
            return Vec::new();
        };
        entries
            .values()
            .filter_map(|entry| match &entry.standing {
                Standing::Trusted(record) => Some(Record::clone(record)),
                Standing::Untrusted(_) => None,
            })
            .collect()
    }

    /// Drop a record the baseline wrote for a version it hid from the index
    /// (no bytes, #426) once the baseline no longer holds it. Anything else
    /// (admin, integrity, a record with bytes) is left alone.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn forget_hidden(&self, id: &Id) -> io::Result<()> {
        let lock = self.lock_for(id);
        let _turn = lock
            .lock()
            .map_err(|_| io::Error::other("the artifact's lock is poisoned"))?;
        let path = match self.record(id) {
            Some(r) if ![r.by_policy(), r.sluis_sha256.is_none()].contains(&false) => {
                self.quarantine_path(id)
            }
            _ => return Ok(()),
        };
        remove_if_present(&path)?;
        if let Ok(mut entries) = self.entries.lock() {
            entries.remove(id);
        }
        self.bump();
        Ok(())
    }

    /// The versions of `package` that must not appear in metadata served
    /// downward: everything the book knows that is not released, and
    /// everything whose record can't be trusted. A record the baseline
    /// wrote isn't counted: the gate judges that version again itself.
    #[mvl::total]
    pub fn held(&self, registry: Registry, package: &str) -> Vec<String> {
        let Ok(entries) = self.entries.lock() else {
            return Vec::new();
        };
        let mut held: Vec<String> = entries
            .iter()
            .filter(|((r, p, _, _), _)| *r == registry && p == package)
            .filter(|(_, entry)| match &entry.standing {
                Standing::Trusted(record) => {
                    ![record.state == State::Released, record.by_policy()].contains(&true)
                }
                Standing::Untrusted(_) => true,
            })
            .map(|((_, _, version, _), _)| version.clone())
            .collect();
        held.sort();
        held
    }

    /// The versions of `package` an administrator (or a verified fetch)
    /// released: a trusted Released record the baseline didn't write. The
    /// served index lists them even where the baseline would hold them, as
    /// the download does.
    #[mvl::total]
    pub fn released(&self, registry: Registry, package: &str) -> Vec<String> {
        let Ok(entries) = self.entries.lock() else {
            return Vec::new();
        };
        let mut out: Vec<String> = entries
            .iter()
            .filter(|((r, p, _, _), _)| *r == registry && p == package)
            .filter(|(_, entry)| match &entry.standing {
                Standing::Trusted(record) => record.released_by_admin(),
                Standing::Untrusted(_) => false,
            })
            .map(|((_, _, version, _), _)| version.clone())
            .collect();
        out.sort();
        out
    }

    /// Proof that the book holds a released, trusted record for `id`: the
    /// only thing that lets verified bytes become releasable.
    #[mvl::total]
    pub fn permit(&self, id: &Id) -> Option<ReleasePermit> {
        match self.record(id)?.state {
            State::Released => Some(ReleasePermit::granted()),
            State::Quarantined | State::Recalled | State::Blocked => None,
        }
    }

    /// The lock for one artifact: changes to it take turns.
    #[mvl::partial]
    fn lock_for(&self, id: &Id) -> Arc<Mutex<()>> {
        let Ok(mut locks) = self.locks.lock() else {
            return Arc::new(Mutex::new(()));
        };
        // Locks nobody holds any more are forgotten.
        locks.retain(|_, lock| Arc::strong_count(lock) > 1);
        Arc::clone(locks.entry(id.clone()).or_default())
    }

    /// Record `draft` as `id`'s new state: write the signed sidecar, update
    /// the index and append to the `decisions` log. The identity fields of an
    /// existing record (first seen) carry over.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn write(&self, id: &Id, draft: Draft) -> io::Result<Record> {
        self.write_as(id, draft, false)
    }

    /// [`Book::write`]; `admin` says an administrator asked, who may lift a
    /// recall or a block. Anything else (a release after verification, a
    /// quarantine after a failed re-check) never overwrites one: a recall
    /// that lands while a fetch is in flight stays.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn write_as(&self, id: &Id, draft: Draft, admin: bool) -> io::Result<Record> {
        let lock = self.lock_for(id);
        let _turn = lock
            .lock()
            .map_err(|_| io::Error::other("the artifact's lock is poisoned"))?;
        // What is on disk now, not what the index remembers.
        self.refresh(std::slice::from_ref(id));
        let previous = self.record(id);
        // What the baseline withdrew, the baseline may restore.
        let withdrawn = previous.as_ref().is_some_and(|p| {
            ![
                matches!(p.state, State::Recalled | State::Blocked),
                !p.by_policy(),
            ]
            .contains(&false)
        });
        let lifting = matches!(draft.state, State::Released | State::Quarantined);
        if let (true, true, false) = (withdrawn, lifting, admin) {
            return Err(io::Error::other(
                "the artifact was recalled or blocked meanwhile; only an administrator lifts that",
            ));
        }
        let now = (self.clock)();
        let record = Record {
            registry: id.0,
            package: id.1.clone(),
            version: id.2.clone(),
            file: id.3.clone(),
            sluis_sha256: draft.sluis_sha256,
            native: draft.native,
            upstream_url: draft.upstream_url,
            first_seen: previous.as_ref().map_or(now, |p| p.first_seen),
            published_at: draft.published_at,
            licence: draft.licence,
            yanked: draft.yanked,
            install_code: draft.install_code,
            advisories: draft.advisories,
            informational: draft.informational,
            state: draft.state,
            reason: draft.reason,
            state_at: now,
            revision: previous
                .as_ref()
                .map_or(1, |p| p.revision.saturating_add(1)),
        };
        let path = match &record.sluis_sha256 {
            Some(digest) => self.sidecar_path(digest),
            None => self.quarantine_path(id),
        };
        let releasing = record
            .sluis_sha256
            .as_ref()
            .filter(|_| record.state == State::Released);
        if let Some(digest) = releasing {
            // Release steps 1 and 2: the blob is in the released store, intact.
            self.mirror.copy_to_released(id.0, digest)?;
        }
        // Step 3, the commit point.
        write_atomic(&path, record.to_signed_json(&self.key).as_bytes())?;
        if let Some(digest) = releasing {
            // Step 4. A failure leaves a copy that recovery drops.
            match self.mirror.drop_quarantined(id.0, digest) {
                Ok(()) | Err(_) => {}
            }
        }
        if !self.clean_temps {
            // Another process's change: tell the server to look.
            write_atomic(&self.changed_marker(), format!("{now}\n").as_bytes())?;
        }
        // The artifact's earlier sidecar, if it lives elsewhere now.
        let old_path = self
            .entries
            .lock()
            .ok()
            .and_then(|e| e.get(id).map(|entry| entry.path.clone()));
        if let Some(old) = old_path {
            if old != path {
                remove_if_present(&old)?;
            }
        }
        if let Ok(mut entries) = self.entries.lock() {
            entries.insert(
                id.clone(),
                Entry {
                    standing: Standing::Trusted(Box::new(record.clone())),
                    stamp: stamp_of(&path),
                    path,
                },
            );
        }
        self.bump();
        self.log_change(previous.as_ref(), &record);
        Ok(record)
    }

    /// Change the state of an artifact the book has a record for: a recall or
    /// a block, or a release by hand.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn set_state(&self, id: &Id, state: State, reason: &str) -> Result<Record, ChangeError> {
        self.change_state(id, state, reason, false)
    }

    /// Lift a block, the one way out of it (#260): only with an approver,
    /// who is recorded in the reason and so in the `decisions` log. First
    /// the kept bytes must hash to their recorded sha256, and no advisory
    /// may still affect the version (spec 002: an exception skips neither).
    /// A rescan still recalls them for an advisory later.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn release_exception(
        &self,
        id: &Id,
        approver: &str,
        reason: &str,
        advisories: &Advisories,
        policy: &Policy,
    ) -> Result<Record, ChangeError> {
        let record = self.record(id).ok_or(ChangeError::Unknown)?;
        self.clear_for_exception(&record, advisories, policy)?;
        let reason = format!("exception approved by {approver}: {reason}");
        self.change_state(id, State::Released, &reason, true)
    }

    /// What an exception must find before it releases a block: the kept
    /// bytes intact, and no advisory affecting the version.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn clear_for_exception(
        &self,
        record: &Record,
        advisories: &Advisories,
        policy: &Policy,
    ) -> Result<(), ChangeError> {
        if let Some(excluded) = policy
            .exclusions
            .iter()
            .find(|e| e.covers(record.registry, &record.package, &record.version))
        {
            return Err(ChangeError::Excluded(format!(
                "on the exclusion list since {}: {}",
                excluded.date, excluded.reason
            )));
        }
        if let Some(expected) = &record.sluis_sha256 {
            match self.blob(record.registry, expected) {
                Ok(Some(bytes)) if Sha256::of(&bytes) == *expected => {}
                Ok(Some(_)) => {
                    return Err(ChangeError::Integrity(
                        "the kept bytes do not hash to their recorded sha256".to_string(),
                    ));
                }
                Ok(None) => {
                    return Err(ChangeError::Integrity(
                        "the kept bytes are missing".to_string(),
                    ));
                }
                Err(e) => return Err(ChangeError::Integrity(e.to_string())),
            }
        }
        let found = advisories
            .affecting(
                record.registry,
                &record.package,
                std::slice::from_ref(&record.version),
            )
            .map_err(|e| {
                ChangeError::Advisories(format!("the advisory data cannot be read: {e:?}"))
            })?;
        let ids: Vec<String> = found.iter().flatten().map(|a| a.id.clone()).collect();
        if ids.is_empty() {
            Ok(())
        } else {
            Err(ChangeError::Advisories(format!(
                "still affected by {}",
                ids.join(", ")
            )))
        }
    }

    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn change_state(
        &self,
        id: &Id,
        state: State,
        reason: &str,
        exception: bool,
    ) -> Result<Record, ChangeError> {
        let record = self.record(id).ok_or(ChangeError::Unknown)?;
        if record.permanent() {
            if state != State::Blocked {
                if !exception {
                    return Err(ChangeError::Permanent);
                }
            }
        }
        if let (State::Released, None, false) = (state, &record.sluis_sha256, record.by_policy()) {
            // No bytes were kept: it is released by being fetched again and
            // verified, not by a word. A version the baseline only hid (#426)
            // never had bytes to lose: releasing it lets the first fetch
            // verify and keep them.
            return Err(ChangeError::NoBytes);
        }
        self.write_as(
            id,
            Draft {
                sluis_sha256: record.sluis_sha256,
                native: record.native,
                upstream_url: record.upstream_url,
                published_at: record.published_at,
                licence: record.licence,
                yanked: record.yanked,
                install_code: record.install_code,
                advisories: record.advisories,
                informational: record.informational,
                state,
                reason: match state {
                    State::Released => format!("{BY_ADMIN}{reason}"),
                    _ => reason.to_string(),
                },
            },
            true,
        )
        .map_err(ChangeError::Io)
    }

    /// Append the change to the `decisions` log. A failure to log doesn't undo
    /// the change (the sidecar is the record), but is reported on stderr.
    #[mvl::partial]
    #[mvl::effect(Console)]
    fn log_change(&self, previous: Option<&Record>, record: &Record) {
        let Some(log) = &self.decisions else {
            return;
        };
        let text = |s: &str| Value::String(s.to_string());
        let mut fields = vec![
            ("event".to_string(), text("state")),
            ("purl".to_string(), text(&record.purl())),
            (
                "from".to_string(),
                text(previous.map_or("none", |p| p.state.name())),
            ),
            ("to".to_string(), text(record.state.name())),
            ("reason".to_string(), text(&record.reason)),
            (
                "revision".to_string(),
                Value::Number(f64::from(record.revision)),
            ),
        ];
        if let Some(sha) = &record.sluis_sha256 {
            fields.push(("sluis-sha256".to_string(), text(sha.hex())));
        }
        match log.append_at(record.state_at, fields) {
            Ok(()) => {}
            Err(e) => report_log_failure(&e),
        }
    }

    /// The directory the mirror and the book share.
    #[mvl::total]
    pub fn root(&self) -> &Path {
        self.mirror.root()
    }
}

#[mvl::total]
fn quarantine_dir(mirror: &Mirror) -> PathBuf {
    mirror.root().join("store").join("quarantine")
}

/// A failure to log doesn't undo what was logged (the sidecar is the record),
/// but it isn't silent.
#[mvl::partial]
#[mvl::effect(Console)]
fn report_log_failure(error: &io::Error) {
    use std::io::Write;
    match writeln!(
        std::io::stderr(),
        "sluis: cannot append to the decisions log: {error}"
    ) {
        Ok(()) | Err(_) => {}
    }
}
