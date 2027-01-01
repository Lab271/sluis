//! The policy file as the running gate sees it (E4-S3): read at startup,
//! and read again when it changes on disk (`sluis admin exclude`, or an
//! edit pulled from git), noticed by its modification time and size at the
//! next request, or at once on `sluis server reload` (E7-S2, ADR-0008). An
//! edit that doesn't parse is refused and the policy in force stays: a typo
//! never opens the gate, nor closes it. A change that takes comes with a
//! diff of the file, for the log.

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
    /// The file changed and the new policy is in force: where it came from,
    /// and the lines that changed (`-` before, `+` after).
    Loaded { from: String, diff: String },
    /// The file was read again and says what it said before.
    Unchanged(String),
    /// The file changed and doesn't parse (or can't be read): the previous
    /// policy stays in force.
    Refused(String),
}

/// What the watcher holds: the file's stamp when last read, the policy in
/// force, and the text it was read from.
#[derive(Debug)]
struct State {
    stamp: Option<Stamp>,
    policy: Arc<Policy>,
    text: String,
}

/// The policy in force, and the file it comes from.
#[derive(Debug)]
pub struct Watched {
    path: Option<PathBuf>,
    state: Mutex<State>,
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
            state: Mutex::new(State {
                stamp: None,
                policy: Arc::new(policy),
                text: String::new(),
            }),
            epoch: AtomicU64::new(0),
        }
    }

    /// The policy in `path`. With `required` false a missing file is the
    /// defaults, until one appears there.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn open(path: &Path, required: bool) -> Result<Watched, String> {
        let stamp = stamp_of(path);
        let (policy, text) = match fs::read_to_string(path) {
            Ok(text) => (
                parse(&text).map_err(|e| format!("{}:{}: {}", path.display(), e.line, e.what))?,
                text,
            ),
            Err(e) if matches!((e.kind(), required), (io::ErrorKind::NotFound, false)) => {
                (Policy::default(), String::new())
            }
            Err(e) => return Err(format!("cannot read the policy {}: {e}", path.display())),
        };
        Ok(Watched {
            path: Some(path.to_path_buf()),
            state: Mutex::new(State {
                stamp,
                policy: Arc::new(policy),
                text,
            }),
            epoch: AtomicU64::new(0),
        })
    }

    /// The file, if one backs this policy.
    #[mvl::total]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// The text of the policy in force, the file as it parsed when it came
    /// into force; empty for the defaults with no file behind them.
    #[mvl::total]
    pub fn text(&self) -> String {
        self.state
            .lock()
            .map(|s| s.text.clone())
            .unwrap_or_default()
    }

    /// The policy in force, without looking at the file: for a layer behind
    /// the one that does ([`Watched::current`] and notes the change).
    #[mvl::total]
    pub fn in_force(&self) -> Arc<Policy> {
        self.state
            .lock()
            .map(|state| Arc::clone(&state.policy))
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
            return (Arc::clone(&state.policy), None);
        };
        if stamp_of(path) == state.stamp {
            return (Arc::clone(&state.policy), None);
        }
        // Noted once per change, whatever it brings.
        let reload = self.read_again(path, &mut state);
        (Arc::clone(&state.policy), Some(reload))
    }

    /// Read the file again now, whether or not its stamp changed (an edit
    /// within the stamp's resolution keeps its size and time): what an
    /// operator asks for with `sluis server reload`. `None` when no file
    /// backs this policy.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn reload(&self) -> Option<Reload> {
        let path = self.path.as_ref()?;
        let Ok(mut state) = self.state.lock() else {
            return Some(Reload::Refused(
                "the policy is unavailable (a lock was poisoned)".to_string(),
            ));
        };
        Some(self.read_again(path, &mut state))
    }

    /// Read `path` into `state`: a policy that parses and differs comes into
    /// force, anything else leaves the one in force.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn read_again(&self, path: &Path, state: &mut State) -> Reload {
        state.stamp = stamp_of(path);
        let (text, from) = match fs::read_to_string(path) {
            Ok(text) => (text, path.display().to_string()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (
                String::new(),
                "the defaults (the file was removed)".to_string(),
            ),
            Err(e) => return Reload::Refused(format!("cannot read {}: {e}", path.display())),
        };
        if text == state.text {
            return Reload::Unchanged(from);
        }
        let policy = match parse(&text) {
            Ok(policy) => policy,
            Err(e) => {
                return Reload::Refused(format!("{}:{}: {}", path.display(), e.line, e.what));
            }
        };
        let diff = line_diff(&state.text, &text);
        state.policy = Arc::new(policy);
        state.text = text;
        self.epoch.fetch_add(1, Ordering::SeqCst);
        Reload::Loaded { from, diff }
    }
}

/// The lines that changed from `old` to `new`: the common head and tail
/// left out, then the old middle as `-` lines and the new middle as `+`
/// lines. Not the shortest diff, but every line it shows did change place,
/// and a policy file is short.
#[mvl::total]
pub fn line_diff(old: &str, new: &str) -> String {
    let old: Vec<&str> = old.lines().collect();
    let new: Vec<&str> = new.lines().collect();
    let head = old
        .iter()
        .zip(new.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let tail = old
        .get(head..)
        .unwrap_or(&[])
        .iter()
        .rev()
        .zip(new.get(head..).unwrap_or(&[]).iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let removed = old.get(head..old.len().saturating_sub(tail)).unwrap_or(&[]);
    let added = new.get(head..new.len().saturating_sub(tail)).unwrap_or(&[]);
    removed
        .iter()
        .map(|l| format!("-{l}\n"))
        .chain(added.iter().map(|l| format!("+{l}\n")))
        .collect()
}

/// The modification time and size of `path`, if it exists.
#[mvl::partial]
#[mvl::effect(Fs)]
fn stamp_of(path: &Path) -> Option<Stamp> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}
