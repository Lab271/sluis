//! The content-addressed store (spec 001, Req 3), under `$XDG_CACHE_HOME/sluis`.
//!
//! Blobs are keyed by sluis's own SHA-256 (`sha256/<aa>/<hex>`). A native hash
//! that isn't a SHA-256 (npm's SHA-512) gets an alias file naming its blob.
//! Every read re-hashes the blob against both, so neither a modified blob nor
//! a forged alias is ever served: a mismatch deletes the entry and reads as a
//! miss. Writes go to `tmp/` first, then rename, so a crash never leaves an
//! entry under its final name that a reader takes for whole; and because every
//! read re-hashes, a torn one is refused and fetched again. This is layer 3's
//! cache, so writes are not fsynced unless asked ([`Store::with_durable_writes`]).
//! Everything is user-only (0600 / 0700).
//!
//! The store never decides *which* digest to serve: callers pass the native
//! hash from current metadata (layer 3's reference rule), so an extra entry
//! in a restored cache is simply never asked for.

use crate::fsutil::{
    create_private_dir, read_if_present, read_string_if_present, remove_if_present,
};
use crate::hash::Sha256;
use crate::model::{GoDocument, NativeHash};
use crate::verified::{VerifiedBytes, into_served, received, verify};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Distinguishes temp files written by one process at the same instant.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Why [`Store::put`] didn't store an artifact.
pub enum PutError {
    /// The bytes don't match the hash they were offered under: nothing
    /// written, and nothing to hand back under that hash.
    WrongHash,
    /// The write failed (a full disk, a permission problem). The bytes are
    /// still verified and come back, so they can be served anyway.
    NotWritten(io::Error, VerifiedBytes),
}

impl std::fmt::Debug for PutError {
    // Never prints the bytes; only which failure it was.
    #[mvl::total]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PutError::WrongHash => f.write_str("WrongHash"),
            PutError::NotWritten(e, _) => write!(f, "NotWritten({e})"),
        }
    }
}

/// The store, rooted at a directory (normally [`crate::dirs::store_dir`]).
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
    /// Whether writes are fsynced. Layer 3's store is a cache (a torn entry
    /// is refused on read and fetched again), so by default they are not.
    durable: bool,
}

impl Store {
    /// Open (creating if needed) a store at `root`, with its directories
    /// user-only.
    #[mvl::partial]
    pub fn open(root: PathBuf) -> io::Result<Store> {
        for dir in ["sha256", "alias", "metadata", "tmp"] {
            create_private_dir(&root.join(dir))?;
        }
        Ok(Store {
            root,
            durable: false,
        })
    }

    /// The same store, fsyncing every write: for a store that holds data no
    /// one can fetch again. Layer 3's is a cache and doesn't need it (layer
    /// 2's mirror, records, keys and logs sit outside this type and always
    /// fsync, ADR-0012).
    #[mvl::total]
    pub fn with_durable_writes(self) -> Store {
        Store {
            durable: true,
            ..self
        }
    }

    /// Whether writes are fsynced.
    #[mvl::total]
    pub fn is_durable(&self) -> bool {
        self.durable
    }

    /// Where the store lives.
    #[mvl::total]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The bytes for `native`, if a verified entry exists. What's on disk is
    /// `Tainted` (a cache can be restored from anywhere) and is verified again
    /// here; an entry that no longer matches is deleted and reads as `None`.
    #[mvl::partial]
    pub fn get(&self, native: &NativeHash) -> io::Result<Option<VerifiedBytes>> {
        let Some(digest) = self.digest_for(native)? else {
            return Ok(None);
        };
        let blob = self.blob_path(&digest);
        let Some(bytes) = read_if_present(&blob)? else {
            return Ok(None);
        };
        if Sha256::of(&bytes) != digest {
            remove_if_present(&blob)?;
            self.remove_alias(native)?;
            return Ok(None);
        }
        match verify(received(bytes), native) {
            Ok(verified) => Ok(Some(verified)),
            Err(_) => {
                // The blob is intact but isn't this artifact: the alias lies.
                self.remove_alias(native)?;
                Ok(None)
            }
        }
    }

    /// Store verified bytes for `native`, and hand them back, still verified.
    /// Only `Verified` bytes can be stored (ADR-0004), and only for the hash
    /// they match, so no alias ever points at the wrong artifact. If the write
    /// fails, the bytes come back with the error, so a caller can still serve
    /// them rather than fetch them again.
    #[mvl::partial]
    pub fn put(
        &self,
        native: &NativeHash,
        bytes: VerifiedBytes,
    ) -> Result<VerifiedBytes, PutError> {
        let raw = into_served(bytes);
        if !native.verify(&raw) {
            return Err(PutError::WrongHash);
        }
        let written = self.write_blob(native, &raw);
        // The bytes matched `native` a moment ago, so this relabel succeeds;
        // it keeps them `Verified` without any other way to rebuild the label.
        let verified = verify(received(raw), native).map_err(|_| PutError::WrongHash)?;
        match written {
            Ok(()) => Ok(verified),
            Err(error) => Err(PutError::NotWritten(error, verified)),
        }
    }

    /// Delete the bytes for `native` and its alias, so a withdrawn artifact
    /// is not on disk for anything to scan. `true` if there was an entry.
    /// A blob another entry shares by digest goes too; that entry is fetched
    /// again on its next request.
    #[mvl::partial]
    pub fn remove(&self, native: &NativeHash) -> io::Result<bool> {
        let Some(digest) = self.digest_for(native)? else {
            return Ok(false);
        };
        let blob = self.blob_path(&digest);
        let existed = blob.exists();
        remove_if_present(&blob)?;
        self.remove_alias(native)?;
        Ok(existed)
    }

    #[mvl::partial]
    fn write_blob(&self, native: &NativeHash, raw: &[u8]) -> io::Result<()> {
        let digest = Sha256::of(raw);
        self.write_atomic(&self.blob_path(&digest), raw)?;
        if let Some(alias) = self.alias_path(native) {
            self.write_atomic(&alias, digest.hex().as_bytes())?;
        }
        Ok(())
    }

    /// Keep a metadata body (an index file or packument) as the last one
    /// served for `path`, for offline mode. Metadata carries no published hash
    /// of its own; what makes offline serving safe is that artifacts still
    /// need a lockfile reference.
    #[mvl::partial]
    pub fn put_metadata(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        let digest = Sha256::of(bytes);
        // The same document again (the usual case: a revalidation that found
        // nothing new) writes nothing. The blob is content-addressed, and
        // `get_metadata` still checks it against its hash on every read.
        let blob = self.blob_path(&digest);
        if !blob.exists() {
            self.write_atomic(&blob, bytes)?;
        }
        let pointer = self.metadata_pointer(path);
        if fs::read(&pointer).ok().as_deref() != Some(digest.hex().as_bytes()) {
            self.write_atomic(&pointer, digest.hex().as_bytes())?;
        }
        Ok(())
    }

    /// The last metadata body kept for `path`, if its blob is intact.
    #[mvl::partial]
    pub fn get_metadata(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        let pointer = self.metadata_pointer(path);
        let Some(hex) = read_string_if_present(&pointer)? else {
            return Ok(None);
        };
        let Ok(digest) = Sha256::from_hex(hex.trim()) else {
            return Ok(None);
        };
        let blob = self.blob_path(&digest);
        match read_if_present(&blob)? {
            Some(bytes) if Sha256::of(&bytes) == digest => Ok(Some(bytes)),
            Some(_) => {
                remove_if_present(&blob)?;
                remove_if_present(&pointer)?;
                Ok(None)
            }
            None => Ok(None),
        }
    }

    /// The pointer file for a metadata path: named by the path's SHA-256, so
    /// no request path ever becomes a file path.
    #[mvl::total]
    fn metadata_pointer(&self, path: &str) -> PathBuf {
        self.root
            .join("metadata")
            .join(Sha256::of(path.as_bytes()).hex())
    }

    /// The blob digest `native` points at: the hash itself for SHA-256
    /// natives, the alias file's content otherwise. A missing or unreadable
    /// alias is a miss.
    #[mvl::partial]
    fn digest_for(&self, native: &NativeHash) -> io::Result<Option<Sha256>> {
        match native {
            NativeHash::Cargo(d) | NativeHash::Pypi(d) => Ok(Some(d.clone())),
            NativeHash::Npm(_) | NativeHash::Go(_) => {
                let Some(alias) = self.alias_path(native) else {
                    return Ok(None);
                };
                Ok(read_string_if_present(&alias)?
                    .and_then(|hex| Sha256::from_hex(hex.trim()).ok()))
            }
        }
    }

    #[mvl::total]
    fn blob_path(&self, digest: &Sha256) -> PathBuf {
        let hex = digest.hex();
        self.root
            .join("sha256")
            .join(hex.get(..2).unwrap_or("00"))
            .join(hex)
    }

    /// The alias file for a native hash that isn't a SHA-256, named by its
    /// digest in URL-safe base64 (no `/` in a file name).
    #[mvl::total]
    fn alias_path(&self, native: &NativeHash) -> Option<PathBuf> {
        match native {
            NativeHash::Npm(sha512) => {
                let name: String = sha512
                    .integrity()
                    .chars()
                    .map(|c| match c {
                        '/' => '_',
                        '+' => '-',
                        c => c,
                    })
                    .collect();
                Some(self.root.join("alias").join(name))
            }
            // Named by the document and the digest, hex, so one `h1:` of a
            // zip and of a `go.mod` never share a file.
            NativeHash::Go(sum) => {
                let document = match sum.document {
                    GoDocument::Zip => "h1-zip",
                    GoDocument::Mod => "h1-mod",
                };
                Some(
                    self.root
                        .join("alias")
                        .join(format!("{document}-{}", sum.digest.hex())),
                )
            }
            NativeHash::Cargo(_) | NativeHash::Pypi(_) => None,
        }
    }

    #[mvl::partial]
    fn remove_alias(&self, native: &NativeHash) -> io::Result<()> {
        match self.alias_path(native) {
            Some(alias) => remove_if_present(&alias),
            None => Ok(()),
        }
    }

    /// Write `bytes` to `path` so that `path` either doesn't exist or holds
    /// all of them: a user-only temp file, fsync, rename, fsync the directory.
    #[mvl::partial]
    fn write_atomic(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent directory"))?;
        create_private_dir(parent)?;
        let temp = self.temp_path();
        let written = write_file(&temp, bytes, self.durable).and_then(|()| fs::rename(&temp, path));
        if written.is_err() {
            // Best effort: a leftover temp file is never read, only wasted.
            match remove_if_present(&temp) {
                Ok(()) | Err(_) => {}
            }
            return written;
        }
        if self.durable {
            File::open(parent)?.sync_all()?;
        }
        Ok(())
    }

    #[mvl::total]
    fn temp_path(&self) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        self.root
            .join("tmp")
            .join(format!("{}-{nanos}-{n}", std::process::id()))
    }
}

#[mvl::partial]
fn write_file(path: &Path, bytes: &[u8], sync: bool) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    if sync {
        file.sync_all()?;
    }
    Ok(())
}
