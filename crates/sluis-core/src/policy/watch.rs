//! The policy file as the running gate sees it (E4-S3): read at startup,
//! and read again when it changes on disk (`sluis admin exclude`, or an
//! edit pulled from git), noticed by its modification time and size at the
//! next request. An edit that doesn't parse is refused and the policy in
//! force stays: a typo never opens the gate, nor closes it.

use crate::policy::{Policy, parse};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

type Stamp = (SystemTime, u64);

/// What a check of the file found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reload {
    /// The file changed and the new policy is in force.
    Loaded(String),
    /// The file changed and doesn't parse (or can't be read): the previous
    /// policy stays in force.
    Refused(String),
}

/// The policy in force, and the file it comes from.
#[derive(Debug)]
pub struct Watched {
    path: Option<PathBuf>,
    state: Mutex<(Option<Stamp>, Arc<Policy>)>,
    /// Counts the policies that have come into force, so a view built under
    /// one can tell it was built under another.
    epoch: AtomicU64,
}

impl Watched {
    /// A policy no file backs: the defaults, or one a test builds.
    #[mvl::total]
    pub fn fixed(policy: Policy) -> Watched {
        Watched {
            path: None,
            state: Mutex::new((None, Arc::new(policy))),
            epoch: AtomicU64::new(0),
        }
    }

    /// The policy in `path`. With `required` false a missing file is the
    /// defaults, until one appears there.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn open(path: &Path, required: bool) -> Result<Watched, String> {
        let stamp = stamp_of(path);
        let policy = match fs::read_to_string(path) {
            Ok(text) => {
                parse(&text).map_err(|e| format!("{}:{}: {}", path.display(), e.line, e.what))?
            }
            Err(e) if matches!((e.kind(), required), (io::ErrorKind::NotFound, false)) => {
                Policy::default()
            }
            Err(e) => return Err(format!("cannot read the policy {}: {e}", path.display())),
        };
        Ok(Watched {
            path: Some(path.to_path_buf()),
            state: Mutex::new((stamp, Arc::new(policy))),
            epoch: AtomicU64::new(0),
        })
    }

    /// The file, if one backs this policy.
    #[mvl::total]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// The policy in force, without looking at the file: for a layer behind
    /// the one that does ([`Watched::current`] and notes the change).
    #[mvl::total]
    pub fn in_force(&self) -> Arc<Policy> {
        self.state
            .lock()
            .map(|state| Arc::clone(&state.1))
            .unwrap_or_else(|_| Arc::new(Policy::default()))
    }

    /// How many times a new policy has come into force: it changes whenever
    /// [`Watched::current`] swapped one in.
    #[mvl::total]
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    /// The policy in force now: read again first if the file changed.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn current(&self) -> (Arc<Policy>, Option<Reload>) {
        let Ok(mut state) = self.state.lock() else {
            return (Arc::new(Policy::default()), None);
        };
        let Some(path) = &self.path else {
            return (Arc::clone(&state.1), None);
        };
        let now = stamp_of(path);
        if now == state.0 {
            return (Arc::clone(&state.1), None);
        }
        // Noted once per change, whatever it brings.
        state.0 = now;
        let reload = match fs::read_to_string(path) {
            Ok(text) => match parse(&text) {
                Ok(policy) => {
                    state.1 = Arc::new(policy);
                    self.epoch.fetch_add(1, Ordering::SeqCst);
                    Reload::Loaded(path.display().to_string())
                }
                Err(e) => Reload::Refused(format!("{}:{}: {}", path.display(), e.line, e.what)),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                state.1 = Arc::new(Policy::default());
                self.epoch.fetch_add(1, Ordering::SeqCst);
                Reload::Loaded("the defaults (the file was removed)".to_string())
            }
            Err(e) => Reload::Refused(format!("cannot read {}: {e}", path.display())),
        };
        (Arc::clone(&state.1), Some(reload))
    }
}

/// The modification time and size of `path`, if it exists.
#[mvl::partial]
#[mvl::effect(Fs)]
fn stamp_of(path: &Path) -> Option<Stamp> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}
