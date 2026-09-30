//! Small filesystem helpers the server's files share: user-only directories,
//! reads where a missing file is no error, atomic replacement (temp file,
//! fsync, rename), and synced appends.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Distinguishes temp files written by one process at the same instant.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Create `path` and its parents, user-only (0700).
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)
}

/// The bytes of `path`, or `None` if there is no such file.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn read_if_present(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// The text of `path`, or `None` if there is no such file.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn read_string_if_present(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Remove a file; a missing file is fine.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Write `bytes` to `path` so that `path` either keeps its old content or
/// holds all of the new: a user-only temp file next to it, fsync, rename,
/// fsync the directory. A crash leaves the old file or the new one, never
/// half of one.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent directory"))?;
    create_private_dir(parent)?;
    let temp = sibling_temp(path)?;
    let written = write_new_synced(&temp, bytes).and_then(|()| fs::rename(&temp, path));
    if written.is_err() {
        // Best effort: a leftover temp file is never read, only wasted.
        match remove_if_present(&temp) {
            Ok(()) | Err(_) => {}
        }
        return written;
    }
    File::open(parent)?.sync_all()
}

/// A temp file name next to `path`, in the same directory so the rename stays
/// on one filesystem. It starts with a dot and ends in `.tmp-<pid>-<n>`, so
/// nothing that lists a directory for `*.cdx.json` or `*.jsonl` takes it for
/// data.
#[mvl::partial]
fn sibling_temp(path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?
        .to_string_lossy();
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    Ok(path.with_file_name(format!(".{name}.tmp-{}-{n}", std::process::id())))
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn write_new_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Open `path` for appending (creating it user-only), for a log with one
/// writer.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn open_append(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        create_private_dir(parent)?;
    }
    OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)
}

/// Whether a file name is a leftover of [`write_atomic`]: a write that didn't
/// finish. Safe to delete, never data.
#[mvl::total]
pub fn is_temp_name(name: &str) -> bool {
    name.starts_with('.') && name.contains(".tmp-")
}
