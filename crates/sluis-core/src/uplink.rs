//! A downstream uploads its own `served.jsonl` to the server's control plane
//! (ADR-0002: logs are pushed up; ADR-0012; E3-S8), by tailing the file,
//! because a laptop can't be assumed to run a shipper. The file is the
//! buffer: after a server outage the upload catches up from the offset it
//! recorded.
//!
//! - Only whole lines are sent: a torn last line (a crash mid-write) waits
//!   until it is finished, and is cut off by the writer if it never is.
//! - A batch's idempotency key is the downstream's own id, its file and the
//!   offsets it starts and ends at, so sending a batch again (because an
//!   answer was lost) is safe: the server stores it once. A batch whose
//!   answer was lost is sent again as exactly that batch, even when more
//!   lines have been written since (the end offset is recorded as
//!   `pending`): a larger batch under the same key would be taken for the
//!   one already stored, and its new lines lost.
//! - After a rotation the upload finishes the rotated file, found by inode,
//!   then continues in the new one, without loss or duplication.
//!
//! The recorded position lives next to the log, in `served.upload`.

use crate::control::{AUDIT_LOG_PATH, IDEMPOTENCY_HEADER};
use crate::fsutil::write_atomic;
use crate::guard::with_authorization;
use crate::http::Limits;
use crate::http::client::post_via;
use crate::http::tls::TlsClient;
use crate::json::{self, Value};
use crate::logs::read_complete_lines;
use crate::protocol::{LayerAddr, PROTOCOL_HEADER, PROTOCOL_VERSION};
use ring::rand::{SecureRandom, SystemRandom};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The most lines in one batch.
const MAX_BATCH_LINES: usize = 500;

/// The most bytes in one batch, under the control plane's request limit.
const MAX_BATCH_BYTES: usize = 512 * 1024;

/// Why an upload attempt stopped. The position is kept: the next attempt
/// starts where this one did.
#[derive(Debug)]
pub enum UplinkError {
    /// The server couldn't be reached, or answered with an error.
    Server(String),
    /// A file of ours couldn't be read or written.
    Local(io::Error),
}

/// The uploader of one downstream's `served.jsonl`.
#[derive(Debug)]
pub struct Uplink {
    dir: PathBuf,
    control: LayerAddr,
    token: String,
    /// mTLS to a remote control plane (E8-S1), where the client
    /// certificate replaces the token.
    tls: Option<TlsClient>,
    limits: Limits,
    protocol: u32,
    id: String,
    /// The inode of the file being uploaded, and how far. `turn` names this
    /// file's turn: a new one at every switch, so an inode the filesystem
    /// reuses for a later file never makes two batches look alike.
    inode: u64,
    turn: String,
    offset: u64,
    /// Where the batch sent last ends, while its answer isn't known: the
    /// next attempt sends exactly that batch again. At or before `offset`
    /// when there is none.
    pending: u64,
    /// Lines the server refused as invalid and that were skipped, with its
    /// reason; taken by [`Uplink::take_skipped`].
    skipped: Vec<String>,
}

impl Uplink {
    /// An uploader for the `served.jsonl` in `dir`, sending to `control`
    /// with `token`. Resumes from the position recorded in `dir`.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn open(dir: &Path, control: LayerAddr, token: String) -> io::Result<Uplink> {
        let mut uplink = Uplink {
            dir: dir.to_path_buf(),
            control,
            token,
            tls: None,
            limits: Limits::control(),
            protocol: PROTOCOL_VERSION,
            id: String::new(),
            inode: 0,
            turn: String::new(),
            offset: 0,
            pending: 0,
            skipped: Vec::new(),
        };
        match fs::read(uplink.state_path()) {
            Ok(bytes) => {
                if let Ok(state) = json::parse(&bytes) {
                    uplink.id = state
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let number = |name: &str| match state.get(name) {
                        Some(Value::Number(n)) => *n as u64,
                        _ => 0,
                    };
                    uplink.inode = number("inode");
                    uplink.turn = state
                        .get("turn")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    uplink.offset = number("offset");
                    uplink.pending = number("pending");
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        if uplink.id.is_empty() {
            let mut bytes = [0u8; 8];
            SystemRandom::new()
                .fill(&mut bytes)
                .map_err(|_| io::Error::other("no system randomness for the downstream id"))?;
            uplink.id = crate::hash::to_hex(&bytes);
            uplink.save()?;
        }
        Ok(uplink)
    }

    /// The same uploader, reaching the control plane over mTLS (E8-S1).
    #[mvl::total]
    pub fn with_tls(self, tls: TlsClient) -> Uplink {
        Uplink {
            tls: Some(tls),
            ..self
        }
    }

    /// The same uploader, speaking another protocol version: for testing how
    /// adjacent versions work together (E3-S2).
    #[mvl::total]
    pub fn with_protocol_version(self, protocol: u32) -> Uplink {
        Uplink { protocol, ..self }
    }

    /// The reasons for lines skipped since the last call.
    #[mvl::total]
    pub fn take_skipped(&mut self) -> Vec<String> {
        std::mem::take(&mut self.skipped)
    }

    #[mvl::total]
    fn state_path(&self) -> PathBuf {
        self.dir.join("served.upload")
    }

    #[mvl::total]
    fn live_path(&self) -> PathBuf {
        self.dir.join("served.jsonl")
    }

    /// Record the position, atomically.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn save(&self) -> io::Result<()> {
        let state = Value::Object(vec![
            ("id".to_string(), Value::String(self.id.clone())),
            ("inode".to_string(), Value::Number(self.inode as f64)),
            ("turn".to_string(), Value::String(self.turn.clone())),
            ("offset".to_string(), Value::Number(self.offset as f64)),
            ("pending".to_string(), Value::Number(self.pending as f64)),
        ]);
        write_atomic(&self.state_path(), state.to_json().as_bytes())
    }

    /// Start on the file with `inode`, from its beginning, under a new turn.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn switch_to(&mut self, inode: u64) -> Result<(), UplinkError> {
        let mut bytes = [0u8; 4];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| UplinkError::Local(io::Error::other("no system randomness")))?;
        self.turn = crate::hash::to_hex(&bytes);
        self.inode = inode;
        self.offset = 0;
        self.pending = 0;
        self.save().map_err(UplinkError::Local)
    }

    /// The oldest rotated file named after `after` (or, with `None`, the
    /// oldest there is): the one to read next, with its inode. Rotated files
    /// are named for their day, so name order is time order.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn next_rotated(&self, after: Option<&str>) -> io::Result<Option<u64>> {
        let mut found: Vec<(String, u64)> = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let rotated = ![name.starts_with("served-"), name.ends_with(".jsonl")].contains(&false);
            if rotated {
                found.push((name, entry.metadata()?.ino()));
            }
        }
        found.sort();
        Ok(found
            .into_iter()
            .find(|(name, _)| after.is_none_or(|a| name.as_str() > a))
            .map(|(_, ino)| ino))
    }

    /// The rotated file (`served-<date>.jsonl`) with this inode, if there is
    /// one.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn rotated_with_inode(&self, inode: u64) -> io::Result<Option<PathBuf>> {
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let rotated = ![name.starts_with("served-"), name.ends_with(".jsonl")].contains(&false);
            if let (true, true) = (rotated, entry.metadata()?.ino() == inode) {
                return Ok(Some(entry.path()));
            }
        }
        Ok(None)
    }

    /// Upload everything that is ready: every whole line written since the
    /// recorded position, oldest first. Returns how many lines were sent.
    #[mvl::partial]
    #[mvl::effect(Fs, Net)]
    pub fn tick(&mut self) -> Result<usize, UplinkError> {
        let mut sent = 0usize;
        // Bounded: a rotation per day, and a batch per pass.
        for _ in 0..10_000 {
            let live = self.live_path();
            let live_inode = match fs::metadata(&live) {
                Ok(meta) => meta.ino(),
                // Nothing logged yet.
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(sent),
                Err(e) => return Err(UplinkError::Local(e)),
            };
            if self.inode == 0 {
                self.switch_to(live_inode)?;
            }
            let (file, rotated) = if self.inode == live_inode {
                (live, false)
            } else {
                match self
                    .rotated_with_inode(self.inode)
                    .map_err(UplinkError::Local)?
                {
                    Some(path) => (path, true),
                    None => {
                        // The file we were reading is gone (deleted by
                        // retention): on with the oldest that is left.
                        let next = self.next_rotated(None).map_err(UplinkError::Local)?;
                        self.switch_to(next.unwrap_or(live_inode))?;
                        continue;
                    }
                }
            };
            let (lines, _) = read_complete_lines(&file, self.offset).map_err(UplinkError::Local)?;
            if lines.is_empty() {
                if !rotated {
                    return Ok(sent);
                }
                // The rotated file is finished: on to the next one, and after
                // the last rotated one, the live file. Several rotations can
                // have happened while the server was away.
                let finished = file
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let next = self
                    .next_rotated(Some(&finished))
                    .map_err(UplinkError::Local)?;
                self.switch_to(next.unwrap_or(live_inode))?;
                continue;
            }
            sent = sent.saturating_add(self.send_batches(&lines)?);
        }
        Ok(sent)
    }

    /// Send `lines` (the ones at the recorded offset, in order) in batches,
    /// recording the position after each accepted one.
    #[mvl::partial]
    #[mvl::effect(Fs, Net)]
    fn send_batches(&mut self, lines: &[String]) -> Result<usize, UplinkError> {
        let mut sent = 0usize;
        let mut batch: Vec<&String> = Vec::new();
        let mut batch_bytes = 0usize;
        // A batch whose answer was lost ends where it ended before.
        let mut resend_to = (self.pending > self.offset).then_some(self.pending);
        for line in lines {
            let at = self
                .offset
                .saturating_add(u64::try_from(batch_bytes).unwrap_or(u64::MAX));
            let full = match resend_to {
                Some(end) => at >= end,
                None => [
                    batch.len() >= MAX_BATCH_LINES,
                    batch_bytes.saturating_add(line.len()) > MAX_BATCH_BYTES,
                ]
                .contains(&true),
            };
            // (An empty batch is never full: a single line is always sent.)
            if let (true, false) = (full, batch.is_empty()) {
                sent = sent.saturating_add(self.send_one(&batch)?);
                batch.clear();
                batch_bytes = 0;
                resend_to = None;
            }
            batch.push(line);
            batch_bytes = batch_bytes.saturating_add(line.len()).saturating_add(1);
        }
        if !batch.is_empty() {
            sent = sent.saturating_add(self.send_one(&batch)?);
        }
        Ok(sent)
    }

    /// One batch at the recorded offset. A batch the server calls invalid is
    /// sent line by line, and a line it still refuses is skipped: one
    /// damaged line must not hold back everything after it.
    #[mvl::partial]
    #[mvl::effect(Fs, Net)]
    fn send_one(&mut self, batch: &[&String]) -> Result<usize, UplinkError> {
        // Recorded before it is sent: if the answer is lost, even to a crash,
        // the next attempt sends this batch and no other under its key.
        self.pending = self.offset.saturating_add(bytes_of(batch));
        self.save().map_err(UplinkError::Local)?;
        match self.post(batch, "")? {
            Verdict::Accepted => {
                self.advance(batch)?;
                Ok(batch.len())
            }
            Verdict::Invalid(_) if batch.len() > 1 => {
                let mut sent = 0usize;
                for (index, line) in batch.iter().enumerate() {
                    let suffix = format!("-l{index}");
                    match self.post(&[line], &suffix)? {
                        Verdict::Accepted => sent = sent.saturating_add(1),
                        Verdict::Invalid(why) => self.skipped.push(why),
                        Verdict::Failed(why) => {
                            // Where it stopped is where the next try starts.
                            self.save().map_err(UplinkError::Local)?;
                            return Err(UplinkError::Server(why));
                        }
                    }
                    self.move_past(&[line]);
                }
                self.save().map_err(UplinkError::Local)?;
                Ok(sent)
            }
            // A single line the server won't take: skipped.
            Verdict::Invalid(why) => {
                self.skipped.push(why);
                self.advance(batch)?;
                Ok(0)
            }
            Verdict::Failed(why) => Err(UplinkError::Server(why)),
        }
    }

    /// Move the position past `lines`, without recording it yet.
    #[mvl::total]
    fn move_past(&mut self, lines: &[&String]) {
        self.offset = self.offset.saturating_add(bytes_of(lines));
    }

    /// Move the recorded position past `lines`.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn advance(&mut self, lines: &[&String]) -> Result<(), UplinkError> {
        self.move_past(lines);
        self.save().map_err(UplinkError::Local)
    }

    /// POST a batch; the status the server answered with.
    #[mvl::partial]
    #[mvl::effect(Net)]
    fn post(&self, lines: &[impl AsRef<str>], key_suffix: &str) -> Result<Verdict, UplinkError> {
        let mut body = String::new();
        for line in lines {
            body.push_str(line.as_ref());
            body.push('\n');
        }
        // The batch's identity: the file and where it starts. Sent again, it
        // is the same batch.
        let end = self.offset.saturating_add(bytes_of(lines));
        let key = format!(
            "{}-{}-{}-{}-{end}{key_suffix}",
            self.id, self.turn, self.inode, self.offset
        );
        let headers = with_authorization(
            &[
                (PROTOCOL_HEADER.to_string(), self.protocol.to_string()),
                (IDEMPOTENCY_HEADER.to_string(), key),
            ],
            self.tls.is_none().then_some(self.token.as_str()),
        );
        post_via(
            self.tls.as_ref(),
            &self.control.host,
            self.control.port,
            AUDIT_LOG_PATH,
            &headers,
            body.as_bytes(),
            &self.limits,
        )
        .map(|response| Verdict::of(response.status, &response.body))
        .map_err(|e| UplinkError::Server(format!("{e:?}")))
    }
}

/// How many bytes `lines` take in the file, each with its newline.
#[mvl::total]
fn bytes_of(lines: &[impl AsRef<str>]) -> u64 {
    let bytes: usize = lines
        .iter()
        .map(|l| l.as_ref().len().saturating_add(1))
        .sum();
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

/// What the control plane said to a batch.
enum Verdict {
    /// Stored (or already stored).
    Accepted,
    /// The batch itself is invalid: a damaged line.
    Invalid(String),
    /// Anything else, including a protocol-version refusal, which says
    /// nothing about the batch: try again later, keeping the position.
    Failed(String),
}

impl Verdict {
    #[mvl::total]
    fn of(status: u16, body: &[u8]) -> Verdict {
        let text = String::from_utf8_lossy(body);
        match status {
            200 => Verdict::Accepted,
            400 if !text.contains("protocol version") => Verdict::Invalid(text.trim().to_string()),
            other => Verdict::Failed(format!("the server answered {other}: {}", text.trim())),
        }
    }
}
