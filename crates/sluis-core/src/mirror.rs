//! The layer-1 mirror (spec 002, Req 7; E3-S4): everything layer 1 fetched is
//! kept, raw, for as long as a build references it, so the second fetch costs
//! the registry nothing and a package unpublished upstream still resolves.
//!
//! Bodies are blobs named by their SHA-256 (see `blobs`: on the filesystem
//! `store/sha256/<aa>/<hex>`, where the record's sidecar sits next to it, ADR-0012).
//! Each request path has a small pointer file naming the blob and the
//! upstream validators (`ETag`, `Last-Modified`), under `mirror/` for
//! artifacts and `metadata/` for index files and packuments. No request path
//! ever becomes a file path: pointers are named by the path's hash.
//!
//! Every read re-hashes the blob against the digest its pointer names; a blob
//! that no longer matches is deleted and reads as a miss.
//!
//! The mirror keeps what is fetched; whether it may be *served* is layer 2's
//! decision (recall overrides retention: a recalled artifact is kept here and
//! never served on).

use crate::fsutil::{create_private_dir, write_atomic};
use crate::hash::Sha256;
use crate::json::{self, Value};
use crate::registry::Registry;
use db_core::storage::ingest::{Store, TableStore};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// What kind of thing a mirrored path is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A crate file or tarball: immutable once published.
    Artifact,
    /// An index file or packument: changes as versions are published.
    Metadata,
}

impl Kind {
    #[mvl::total]
    fn dir(self) -> &'static str {
        match self {
            Kind::Artifact => "mirror",
            Kind::Metadata => "metadata",
        }
    }
}

/// A mirrored response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub body: Vec<u8>,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    /// The URL it was fetched from.
    pub upstream_url: Option<String>,
    /// The status upstream answered with once it stopped serving this path
    /// (a `404` or `410` after it had served it): the mirror still has it.
    pub removed_upstream: Option<u16>,
}

/// The mirror, rooted at a directory (normally the server's data directory).
#[derive(Debug, Clone)]
pub struct Mirror {
    root: PathBuf,
    blobs: Store,
    /// Whether blob keys lead with the registry (`cargo/sha256/...`, ADR-0021):
    /// in a bucket yes; on the local disk no, so existing stores stay valid.
    by_registry: bool,
    /// The released bucket (ADR-0021), when `blobs` is the quarantine one.
    /// `None`: one store holds both, and release moves nothing.
    released: Option<Store>,
}

impl Mirror {
    /// Open (creating if needed) a mirror at `root`.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn open(root: PathBuf) -> io::Result<Mirror> {
        Mirror::build(root.clone(), Store::local(root.join("store")), false)
    }

    /// Open a mirror at `root` whose blobs live in `blobs`.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn open_with(root: PathBuf, blobs: Store) -> io::Result<Mirror> {
        Mirror::build(root, blobs, true)
    }

    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn build(root: PathBuf, blobs: Store, by_registry: bool) -> io::Result<Mirror> {
        create_private_dir(&root.join("store").join("sha256"))?;
        for registry in Registry::ALL {
            for kind in [Kind::Artifact, Kind::Metadata] {
                create_private_dir(&root.join(kind.dir()).join(registry.name()))?;
            }
        }
        Ok(Mirror {
            root,
            blobs,
            by_registry,
            released: None,
        })
    }

    /// The same mirror with a separate released store: `blobs` becomes the
    /// quarantine (ADR-0021).
    #[mvl::total]
    pub fn with_released(self, released: Store) -> Mirror {
        Mirror {
            released: Some(released),
            ..self
        }
    }

    /// Where the mirror lives.
    #[mvl::total]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The local layout of a blob: `sha256/<aa>/<hex>` under `store/`.
    #[mvl::total]
    fn local_key(digest: &Sha256) -> String {
        let hex = digest.hex();
        format!("sha256/{}/{hex}", hex.get(..2).unwrap_or("00"))
    }

    /// The object key of a blob: `<registry>/sha256/<aa>/<hex>` in a bucket,
    /// the local layout on disk.
    #[mvl::total]
    fn blob_key(&self, registry: Registry, digest: &Sha256) -> String {
        match self.by_registry {
            true => format!("{}/{}", registry.name(), Mirror::local_key(digest)),
            false => Mirror::local_key(digest),
        }
    }

    /// Where a record's sidecar sits: next to the blob file (ADR-0012). The
    /// sidecars are on the local disk whatever the blobs' home.
    #[mvl::total]
    pub fn sidecar_base(&self, digest: &Sha256) -> PathBuf {
        self.root.join("store").join(Mirror::local_key(digest))
    }

    /// The bytes of the blob `digest`, unchecked, or `None` if it isn't there.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn blob(&self, registry: Registry, digest: &Sha256) -> io::Result<Option<Vec<u8>>> {
        let key = self.blob_key(registry, digest);
        if let Some(bytes) = self
            .released
            .as_ref()
            .map(|r| r.get(&key))
            .transpose()?
            .flatten()
        {
            return Ok(Some(bytes));
        }
        self.blobs.get(&key)
    }

    #[mvl::total]
    fn pointer_path(&self, kind: Kind, registry: Registry, path: &str) -> PathBuf {
        self.root
            .join(kind.dir())
            .join(registry.name())
            .join(format!("{}.json", Sha256::of(path.as_bytes()).hex()))
    }

    /// What was kept for `path`, if anything intact. A blob that doesn't
    /// match its pointer is deleted, and reads as a miss.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn get(&self, kind: Kind, registry: Registry, path: &str) -> io::Result<Option<Entry>> {
        let pointer = self.pointer_path(kind, registry, path);
        let text = match fs::read(&pointer) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let Some(fields) = parse_pointer(&text) else {
            return Ok(None);
        };
        let Some(body) = self.blob(registry, &fields.digest)? else {
            return Ok(None);
        };
        if Sha256::of(&body) != fields.digest {
            self.blobs
                .delete(&self.blob_key(registry, &fields.digest))?;
            return Ok(None);
        }
        Ok(Some(Entry {
            body,
            content_type: fields.content_type,
            etag: fields.etag,
            last_modified: fields.last_modified,
            upstream_url: fields.upstream_url,
            removed_upstream: fields.removed_upstream,
        }))
    }

    /// Keep `entry` as the answer for `path`. Returns the blob's digest.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn put(
        &self,
        kind: Kind,
        registry: Registry,
        path: &str,
        entry: &Entry,
    ) -> io::Result<Sha256> {
        let digest = Sha256::of(&entry.body);
        self.blobs
            .put(&self.blob_key(registry, &digest), &entry.body)?;
        write_atomic(
            &self.pointer_path(kind, registry, path),
            pointer_json(path, &digest, entry).as_bytes(),
        )?;
        Ok(digest)
    }

    /// Note that upstream stopped serving `path` with `status`, keeping what
    /// was mirrored. Returns whether this is news (it wasn't noted before).
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn note_removed(
        &self,
        kind: Kind,
        registry: Registry,
        path: &str,
        status: u16,
    ) -> io::Result<bool> {
        let Some(mut entry) = self.get(kind, registry, path)? else {
            return Ok(false);
        };
        if entry.removed_upstream == Some(status) {
            return Ok(false);
        }
        entry.removed_upstream = Some(status);
        self.put(kind, registry, path, &entry)?;
        Ok(true)
    }

    /// Delete a blob (an integrity failure found by layer 2 leaves nothing
    /// behind). Pointers to it read as misses afterwards.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn discard(&self, registry: Registry, digest: &Sha256) -> io::Result<()> {
        let key = self.blob_key(registry, digest);
        if let Some(released) = &self.released {
            released.delete(&key)?;
        }
        self.blobs.delete(&key)
    }

    /// Release steps 1 and 2 (ADR-0021): copy the blob quarantine → released,
    /// then read it back and re-hash it, deleting the copy if it doesn't match.
    /// Nothing to do when one store holds both, or when it is already there.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn copy_to_released(&self, registry: Registry, digest: &Sha256) -> io::Result<()> {
        let Some(released) = &self.released else {
            return Ok(());
        };
        let key = self.blob_key(registry, digest);
        if released.get(&key)?.is_none() {
            let Some(bytes) = self.blobs.get(&key)? else {
                return Err(io::Error::other("the blob to release is not in quarantine"));
            };
            released.put(&key, &bytes)?;
        }
        let copied = released.get(&key)?.unwrap_or_default();
        if Sha256::of(&copied) != *digest {
            released.delete(&key)?;
            return Err(io::Error::other(
                "the released copy does not match its digest",
            ));
        }
        Ok(())
    }

    /// Release step 4: drop the quarantine copy once the released sidecar
    /// exists.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn drop_quarantined(&self, registry: Registry, digest: &Sha256) -> io::Result<()> {
        match &self.released {
            Some(_) => self.blobs.delete(&self.blob_key(registry, digest)),
            None => Ok(()),
        }
    }

    /// Crash recovery: delete the objects in the released store that no
    /// sidecar claims (a release that stopped before its commit point).
    /// `known` holds the digests (hex) of every artifact the book has.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn sweep_released(&self, known: &std::collections::HashSet<String>) -> io::Result<usize> {
        let Some(released) = &self.released else {
            return Ok(0);
        };
        let mut swept = 0usize;
        for key in released.list("")? {
            let hex = key.rsplit('/').next().unwrap_or_default();
            if !known.contains(hex) {
                released.delete(&key)?;
                swept = swept.saturating_add(1);
            }
        }
        Ok(swept)
    }
}

struct PointerFields {
    digest: Sha256,
    content_type: Option<String>,
    etag: Option<String>,
    last_modified: Option<String>,
    upstream_url: Option<String>,
    removed_upstream: Option<u16>,
}

#[mvl::total]
fn pointer_json(path: &str, digest: &Sha256, entry: &Entry) -> String {
    let text = |name: &str, value: &Option<String>| {
        value
            .as_ref()
            .map(|v| (name.to_string(), Value::String(v.clone())))
    };
    let mut fields = vec![
        ("schema".to_string(), Value::Number(1.0)),
        ("path".to_string(), Value::String(path.to_string())),
        (
            "sha256".to_string(),
            Value::String(digest.hex().to_string()),
        ),
    ];
    fields.extend(text("content-type", &entry.content_type));
    fields.extend(text("etag", &entry.etag));
    fields.extend(text("last-modified", &entry.last_modified));
    fields.extend(text("upstream-url", &entry.upstream_url));
    if let Some(status) = entry.removed_upstream {
        fields.push((
            "removed-upstream".to_string(),
            Value::Number(f64::from(status)),
        ));
    }
    Value::Object(fields).to_json()
}

#[mvl::total]
fn parse_pointer(text: &[u8]) -> Option<PointerFields> {
    let value = json::parse(text).ok()?;
    let string = |name: &str| value.get(name).and_then(Value::as_str).map(str::to_string);
    let digest = Sha256::from_hex(value.get("sha256")?.as_str()?).ok()?;
    let removed_upstream = match value.get("removed-upstream") {
        Some(Value::Number(n)) => u16::try_from(*n as i64).ok(),
        _ => None,
    };
    Some(PointerFields {
        digest,
        content_type: string("content-type"),
        etag: string("etag"),
        last_modified: string("last-modified"),
        upstream_url: string("upstream-url"),
        removed_upstream,
    })
}
