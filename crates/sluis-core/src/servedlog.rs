//! What was served, and to whom (ADR-0012, ADR-0023, E3-S8): one event per
//! artifact handed out, in a log table.
//!
//! - Layer 3 writes `served`: every artifact it serves to a package manager,
//!   with who asked (the local user), what (package URL and sluis hash), the
//!   state of its record (a downstream only serves released artifacts), the
//!   snapshot sequence it was served under, where the bytes came from, and
//!   whether it was served offline. It stays on the developer's machine.
//! - The gate writes `downloads` ([`record_download`]): every artifact it
//!   hands to a downstream, with the peer's address and, over mTLS, the
//!   common name of its client certificate. This is the server's own account
//!   of who has what; nothing is uploaded to it.

use crate::book::Id;
use crate::hash::Sha256;
use crate::http::server::Peer;
use crate::json::Value;
use crate::logs::Log;
use crate::record::artifact_url;
use std::sync::Arc;

/// Where layer 3 records what it served, and for whom.
#[derive(Debug, Clone)]
pub struct ServedLog {
    log: Arc<Log>,
    who: String,
}

impl ServedLog {
    /// A served log for `who`: the local user (OIDC claims arrive in E11).
    #[mvl::total]
    pub fn new(log: Arc<Log>, who: String) -> ServedLog {
        ServedLog { log, who }
    }

    /// Record one artifact served. `cache` says where the bytes came from
    /// (`hit`, `miss` or `offline`). A failure to log never fails a request.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn record(
        &self,
        id: &Id,
        sluis_sha256: &Sha256,
        cache: &str,
        offline: bool,
        snapshot: Option<u64>,
    ) {
        let text = |s: &str| Value::String(s.to_string());
        let fields = vec![
            ("event".to_string(), text("served")),
            ("who".to_string(), text(&self.who)),
            (
                "purl".to_string(),
                text(&artifact_url(id.0, &id.1, &id.2, id.3.as_deref())),
            ),
            ("sluis-sha256".to_string(), text(sluis_sha256.hex())),
            ("state".to_string(), text("released")),
            (
                "snapshot".to_string(),
                snapshot.map_or(Value::Null, |s| Value::Number(s as f64)),
            ),
            ("offline".to_string(), Value::Bool(offline)),
            ("cache".to_string(), text(cache)),
        ];
        match self.log.append(fields) {
            Ok(()) | Err(_) => {}
        }
    }
}

/// Record one artifact the gate handed to `peer` in the `downloads` table.
/// `who` is the client certificate's common name over mTLS, else the peer's
/// IP address; `peer` is always its address; `cert-serial` is the serial of
/// that certificate, which names it in an enrollment and in the CRL (#139). A failure to log never fails a
/// request.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn record_download(log: &Log, peer: &Peer, id: &Id, sluis_sha256: &Sha256) {
    record_download_of(
        log,
        peer,
        &artifact_url(id.0, &id.1, &id.2, id.3.as_deref()),
        sluis_sha256,
    );
}

/// [`record_download`] for an artifact named by its package URL: a git
/// commit has no registry [`Id`] (ADR-0032).
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn record_download_of(log: &Log, peer: &Peer, purl: &str, sluis_sha256: &Sha256) {
    let text = |s: &str| Value::String(s.to_string());
    let fields = vec![
        ("event".to_string(), text("downloaded")),
        ("who".to_string(), text(&peer.who())),
        (
            "peer".to_string(),
            peer.addr
                .map_or(Value::Null, |addr| text(&addr.ip().to_string())),
        ),
        (
            "cert-serial".to_string(),
            peer.serial.as_deref().map_or(Value::Null, text),
        ),
        ("purl".to_string(), text(purl)),
        ("sluis-sha256".to_string(), text(sluis_sha256.hex())),
    ];
    match log.append(fields) {
        Ok(()) | Err(_) => {}
    }
}

/// Record in the `decisions` log what the gate answered a git request:
/// `verdict` is `served`, `refused` or `error`, `commits` the commits the
/// client asked for (a fetch names them; an advertisement names none).
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn record_git_decision(
    log: &Log,
    peer: &Peer,
    repo: &str,
    call: &str,
    verdict: &str,
    status: u16,
    commits: &[String],
) {
    let text = |s: &str| Value::String(s.to_string());
    let fields = vec![
        ("event".to_string(), text("git")),
        ("who".to_string(), text(&peer.who())),
        ("repo".to_string(), text(repo)),
        ("call".to_string(), text(call)),
        ("verdict".to_string(), text(verdict)),
        ("status".to_string(), Value::Number(f64::from(status))),
        (
            "commits".to_string(),
            Value::Array(commits.iter().map(|c| text(c)).collect()),
        ),
    ];
    match log.append(fields) {
        Ok(()) | Err(_) => {}
    }
}
