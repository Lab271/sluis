//! A temporary directory for tests, removed on drop.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> TempDir {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let root = match std::env::temp_dir().canonicalize() {
            Ok(r) => r,
            Err(e) => unreachable!("no temp dir: {e}"),
        };
        let dir = root.join(format!(
            "sluis-unit-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        if let Err(e) = std::fs::create_dir_all(&dir) {
            unreachable!("cannot create {}: {e}", dir.display());
        }
        TempDir(dir)
    }

    /// A directory that already exists, cleaned up by whoever owns it: this
    /// handle doesn't remove it.
    pub fn adopt(dir: PathBuf) -> std::mem::ManuallyDrop<TempDir> {
        std::mem::ManuallyDrop::new(TempDir(dir))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.0).is_err() {}
    }
}
