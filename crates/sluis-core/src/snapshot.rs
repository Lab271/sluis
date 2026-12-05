//! Signed snapshots (ADR-0013; spec 002, Req 13; spec 001, Req 7; E4-S9):
//! one document, one sequence number, full every time, of what is
//! withdrawn (recalled or blocked) and the policy's digest. The server
//! issues one whenever either changes ([`Issuer`]); every downstream polls
//! for it and refuses what it withdraws, even from its own cache
//! ([`Follower`]), and stops taking artifacts it hasn't cached when it
//! hasn't heard from the server for too long.
//!
//! Signed like the sidecars: Ed25519 over the document as the in-tree
//! writer emits it, without its `signature` member, which is appended last.

use crate::hash::Sha256;
use crate::json::{self, Value};
use crate::keys::ServerKey;
use crate::record::State;
use crate::time::{format_rfc3339, parse_rfc3339};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Where the gate serves the current snapshot.
pub const SNAPSHOT_PATH: &str = "/-/sluis/snapshot";

/// Where the gate serves its public key, in hex.
pub const KEY_PATH: &str = "/-/sluis/key";

/// How long a downstream goes without a fresh snapshot before it stops
/// taking artifacts it hasn't cached (spec 001, Req 7).
pub const MAX_AGE_SECS: i64 = 600;

const SIGNATURE_MARKER: &str = ",\"signature\":{";

/// One withdrawn artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withdrawn {
    pub purl: String,
    /// sluis's SHA-256 of its bytes, hex, when they were kept.
    pub sha256: Option<String>,
    /// `recalled` or `blocked`.
    pub state: State,
    pub reason: String,
    /// Unix seconds.
    pub since: i64,
}

/// A snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub sequence: u64,
    /// Unix seconds.
    pub issued: i64,
    /// `sha256:<hex>` of the policy in force.
    pub policy: String,
    /// Sorted by purl.
    pub withdrawn: Vec<Withdrawn>,
}

/// Why a snapshot was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotError {
    Malformed(String),
    Unsigned,
    BadSignature,
    /// A validly signed snapshot older than one already accepted.
    Rollback {
        held: u64,
        offered: u64,
    },
    /// No key to check it against.
    NoKey,
}

impl Snapshot {
    /// The withdrawal of `purl`, if it is withdrawn.
    #[mvl::total]
    pub fn withdrawn(&self, purl: &str) -> Option<&Withdrawn> {
        self.withdrawn.iter().find(|w| w.purl == purl)
    }

    /// The signed document as text.
    #[mvl::total]
    pub fn to_signed_json(&self, key: &ServerKey) -> String {
        let body = self.to_document().to_json();
        let signature = key.sign(body.as_bytes());
        let head = body.strip_suffix('}').unwrap_or(&body);
        format!(
            "{head}{SIGNATURE_MARKER}\"algorithm\":\"Ed25519\",\"keyId\":{},\"value\":\"{signature}\"}}}}",
            json::quote(&key.key_id())
        )
    }

    #[mvl::total]
    fn to_document(&self) -> Value {
        let text = |s: &str| Value::String(s.to_string());
        let withdrawn = self
            .withdrawn
            .iter()
            .map(|w| {
                let mut fields = vec![("purl".to_string(), text(&w.purl))];
                if let Some(sha) = &w.sha256 {
                    fields.push(("sha256".to_string(), text(sha)));
                }
                fields.push(("state".to_string(), text(w.state.name())));
                fields.push(("reason".to_string(), text(&w.reason)));
                fields.push(("since".to_string(), text(&format_rfc3339(w.since))));
                Value::Object(fields)
            })
            .collect();
        Value::Object(vec![
            ("format".to_string(), Value::Number(1.0)),
            ("sequence".to_string(), Value::Number(self.sequence as f64)),
            ("issued".to_string(), text(&format_rfc3339(self.issued))),
            ("policy".to_string(), text(&self.policy)),
            ("withdrawn".to_string(), Value::Array(withdrawn)),
        ])
    }

    /// Read a snapshot, trusting it only if its signature verifies against
    /// `public_hex`.
    #[mvl::total]
    pub fn from_signed_json(text: &str, public_hex: &str) -> Result<Snapshot, SnapshotError> {
        let index = text
            .rfind(SIGNATURE_MARKER)
            .ok_or(SnapshotError::Unsigned)?;
        let signed = format!("{}}}", text.get(..index).unwrap_or(""));
        let document =
            json::parse(text.as_bytes()).map_err(|e| SnapshotError::Malformed(format!("{e:?}")))?;
        let signature = document
            .get("signature")
            .and_then(|s| s.get("value"))
            .and_then(Value::as_str)
            .ok_or(SnapshotError::Unsigned)?;
        if !ServerKey::verify(public_hex, signed.as_bytes(), signature) {
            return Err(SnapshotError::BadSignature);
        }
        let bad = |what: &str| SnapshotError::Malformed(what.to_string());
        let number = |v: Option<&Value>| match v {
            Some(Value::Number(n)) if *n >= 0.0 => Some(*n as u64),
            _ => None,
        };
        if number(document.get("format")) != Some(1) {
            return Err(bad("not a format 1 snapshot"));
        }
        let when = |v: Option<&Value>| v.and_then(Value::as_str).and_then(parse_rfc3339);
        let withdrawn = match document.get("withdrawn") {
            Some(Value::Array(list)) => list
                .iter()
                .map(|w| {
                    Some(Withdrawn {
                        purl: w.get("purl")?.as_str()?.to_string(),
                        sha256: w.get("sha256").and_then(Value::as_str).map(str::to_string),
                        state: State::from_name(w.get("state")?.as_str()?)?,
                        reason: w
                            .get("reason")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        since: when(w.get("since"))?,
                    })
                })
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| bad("a withdrawn entry is incomplete"))?,
            _ => return Err(bad("no withdrawn list")),
        };
        Ok(Snapshot {
            sequence: number(document.get("sequence")).ok_or_else(|| bad("no sequence"))?,
            issued: when(document.get("issued")).ok_or_else(|| bad("no issued time"))?,
            policy: document
                .get("policy")
                .and_then(Value::as_str)
                .ok_or_else(|| bad("no policy digest"))?
                .to_string(),
            withdrawn,
        })
    }
}

/// The digest a snapshot names a policy by.
#[mvl::total]
pub fn policy_digest(policy: &crate::policy::Policy) -> String {
    format!(
        "sha256:{}",
        Sha256::of(format!("{policy:?}").as_bytes()).hex()
    )
}

/// The server's side: the current snapshot, issued again with the next
/// sequence number whenever what it holds changes.
#[cfg(feature = "gate")]
#[derive(Debug)]
pub struct Issuer {
    dir: PathBuf,
    /// The book generation and policy digest the current snapshot was built
    /// at, the snapshot, and its signed text.
    current: Mutex<Option<(u64, String, Snapshot, String)>>,
}

#[cfg(feature = "gate")]
impl Issuer {
    /// An issuer keeping its snapshots and sequence number in `dir`.
    #[mvl::total]
    pub fn in_dir(dir: PathBuf) -> Issuer {
        Issuer {
            dir,
            current: Mutex::new(None),
        }
    }

    /// The current snapshot's sequence and signed text: rebuilt when the
    /// book or the policy changed since, and issued anew (next sequence,
    /// written to `<seq>.json`) when what it holds did.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn current(
        &self,
        book: &crate::book::Book,
        policy: &crate::policy::Policy,
        now: i64,
    ) -> io::Result<(u64, String)> {
        // A recall made by `sluis server recall` must be in the next one.
        book.notice_outside_changes();
        let mut current = self
            .current
            .lock()
            .map_err(|_| io::Error::other("the snapshot lock is poisoned"))?;
        let generation = book.generation();
        let digest = policy_digest(policy);
        if let Some((g, d, snapshot, text)) = current.as_ref() {
            if (*g, d.as_str()) == (generation, digest.as_str()) {
                return Ok((snapshot.sequence, text.clone()));
            }
        }
        let mut withdrawn: Vec<Withdrawn> = book
            .records()
            .into_iter()
            .filter(|r| matches!(r.state, State::Recalled | State::Blocked))
            .map(|r| Withdrawn {
                purl: r.purl(),
                sha256: r.sluis_sha256.as_ref().map(|s| s.hex().to_string()),
                state: r.state,
                reason: r.reason.clone(),
                since: r.state_at,
            })
            .collect();
        withdrawn.sort_by(|a, b| a.purl.cmp(&b.purl));
        let unchanged = current
            .as_ref()
            .is_some_and(|(_, d, s, _)| (d, &s.withdrawn) == (&digest, &withdrawn));
        if let (true, Some((_, _, snapshot, text))) = (unchanged, current.as_ref()) {
            let kept = (snapshot.sequence, text.clone());
            *current = current.take().map(|(_, d, s, t)| (generation, d, s, t));
            return Ok(kept);
        }
        let snapshot = Snapshot {
            sequence: self.last_sequence()?.saturating_add(1),
            issued: now,
            policy: digest.clone(),
            withdrawn,
        };
        let text = snapshot.to_signed_json(book.key());
        crate::fsutil::create_private_dir(&self.dir)?;
        crate::fsutil::write_atomic(
            &self.dir.join(format!("{}.json", snapshot.sequence)),
            text.as_bytes(),
        )?;
        crate::fsutil::write_atomic(
            &self.dir.join("sequence"),
            snapshot.sequence.to_string().as_bytes(),
        )?;
        let answer = (snapshot.sequence, text.clone());
        *current = Some((generation, digest, snapshot, text));
        Ok(answer)
    }

    /// The last sequence number issued, from `sequence` (0 if none yet).
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn last_sequence(&self) -> io::Result<u64> {
        read_sequence(&self.dir)
    }
}

/// The last sequence number issued in `dir`, from `sequence` (0 if none yet).
#[mvl::partial]
#[mvl::effect(Fs)]
fn read_sequence(dir: &Path) -> io::Result<u64> {
    match fs::read_to_string(dir.join("sequence")) {
        Ok(text) => text
            .trim()
            .parse()
            .map_err(|_| io::Error::other("snapshots/sequence is not a number")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    }
}

/// Whether the issuer keeping its snapshots in `dir` could issue the next
/// one: the counter it numbers them by reads. It says nothing of the
/// snapshot's age, which is no staleness here: a snapshot is issued when what
/// it holds changes, so a quiet server's is old and right (ADR-0013).
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn issuable(dir: &Path) -> bool {
    read_sequence(dir).is_ok()
}

/// The downstream's side: the last snapshot accepted, the server's pinned
/// key, and when a snapshot was last confirmed.
#[derive(Debug)]
pub struct Follower {
    /// Where its state is kept; `None` keeps it in memory only.
    dir: Option<PathBuf>,
    state: Mutex<FollowerState>,
    max_age: i64,
    clock: fn() -> i64,
}

#[derive(Debug)]
struct FollowerState {
    key: Option<String>,
    current: Option<Snapshot>,
    /// Unix seconds of the last successful refresh (or of starting).
    confirmed: i64,
}

/// What [`Follower::accept`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accepted {
    /// A newer snapshot is in force.
    Newer(Snapshot),
    /// The same sequence again.
    Same,
}

/// The server key pinned in `dir`'s `server.pub`, by a first contact or an
/// enrollment. Reading it writes nothing.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn pinned_key(dir: &Path) -> Option<String> {
    fs::read_to_string(dir.join("server.pub"))
        .ok()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
}

impl Follower {
    /// A follower keeping its state in `dir` (`snapshot.json`, `server.pub`),
    /// with `key` pinned when given; the last snapshot accepted is read back
    /// if it still verifies.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn open(dir: &Path, key: Option<String>, clock: fn() -> i64) -> Follower {
        let key = key.or_else(|| pinned_key(dir));
        let current = key.as_ref().and_then(|k| {
            let text = fs::read_to_string(dir.join("snapshot.json")).ok()?;
            Snapshot::from_signed_json(&text, k).ok()
        });
        Follower {
            dir: Some(dir.to_path_buf()),
            state: Mutex::new(FollowerState {
                key,
                current,
                confirmed: clock(),
            }),
            max_age: MAX_AGE_SECS,
            clock,
        }
    }

    /// A follower that writes nothing: the pinned key and the snapshot
    /// held live in memory and are gone with the process (`--no-cache`).
    #[mvl::total]
    pub fn in_memory(key: Option<String>, clock: fn() -> i64) -> Follower {
        Follower {
            dir: None,
            state: Mutex::new(FollowerState {
                key,
                current: None,
                confirmed: clock(),
            }),
            max_age: MAX_AGE_SECS,
            clock,
        }
    }

    /// The same follower, going stale after `seconds` (tests).
    #[mvl::total]
    pub fn with_max_age(self, seconds: i64) -> Follower {
        Follower {
            max_age: seconds,
            ..self
        }
    }

    /// The pinned key, if any.
    #[mvl::partial]
    pub fn key(&self) -> Option<String> {
        self.state.lock().ok()?.key.clone()
    }

    /// Pin `key` if none is pinned (trust on first use until E7); refuse a
    /// different one.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn pin(&self, key: &str) -> Result<(), String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "the snapshot lock is poisoned".to_string())?;
        match &state.key {
            Some(pinned) if pinned == key => Ok(()),
            Some(pinned) => Err(match &self.dir {
                Some(dir) => format!(
                    "the server's key is {key}, not the pinned {pinned}; if the server's key really changed, remove {}",
                    dir.join("server.pub").display()
                ),
                None => format!("the server's key is {key}, not the pinned {pinned}"),
            }),
            None => {
                if let Some(dir) = &self.dir {
                    crate::fsutil::create_private_dir(dir).map_err(|e| e.to_string())?;
                    crate::fsutil::write_atomic(&dir.join("server.pub"), key.as_bytes())
                        .map_err(|e| e.to_string())?;
                }
                state.key = Some(key.to_string());
                Ok(())
            }
        }
    }

    /// Check and take a snapshot: its signature against the pinned key, and
    /// its sequence against the one held.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn accept(&self, text: &str) -> Result<Accepted, SnapshotError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| SnapshotError::Malformed("the snapshot lock is poisoned".to_string()))?;
        let key = state.key.clone().ok_or(SnapshotError::NoKey)?;
        let snapshot = Snapshot::from_signed_json(text, &key)?;
        let held = state.current.as_ref().map(|s| s.sequence);
        match held {
            Some(held) if snapshot.sequence < held => Err(SnapshotError::Rollback {
                held,
                offered: snapshot.sequence,
            }),
            Some(held) if snapshot.sequence == held => {
                state.confirmed = (self.clock)();
                Ok(Accepted::Same)
            }
            _ => {
                // Kept for offline use and the next start; a failure to keep
                // it costs only that.
                if let Some(dir) = &self.dir {
                    if crate::fsutil::create_private_dir(dir).is_ok() {
                        match crate::fsutil::write_atomic(
                            &dir.join("snapshot.json"),
                            text.as_bytes(),
                        ) {
                            Ok(()) | Err(_) => {}
                        }
                    }
                }
                state.confirmed = (self.clock)();
                state.current = Some(snapshot.clone());
                Ok(Accepted::Newer(snapshot))
            }
        }
    }

    /// The server said the snapshot held is still current.
    #[mvl::partial]
    pub fn confirm(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.confirmed = (self.clock)();
        }
    }

    /// The sequence held, if any.
    #[mvl::partial]
    pub fn sequence(&self) -> Option<u64> {
        self.state.lock().ok()?.current.as_ref().map(|s| s.sequence)
    }

    /// The withdrawal of `purl` in the snapshot held, with its sequence.
    #[mvl::partial]
    pub fn withdrawn(&self, purl: &str) -> Option<(u64, Withdrawn)> {
        let state = self.state.lock().ok()?;
        let snapshot = state.current.as_ref()?;
        snapshot
            .withdrawn(purl)
            .map(|w| (snapshot.sequence, w.clone()))
    }

    /// How many seconds since the last refresh, when that is more than the
    /// maximum age.
    #[mvl::partial]
    pub fn stale(&self) -> Option<i64> {
        let state = self.state.lock().ok()?;
        let age = (self.clock)().saturating_sub(state.confirmed);
        (age > self.max_age).then_some(age)
    }
}
