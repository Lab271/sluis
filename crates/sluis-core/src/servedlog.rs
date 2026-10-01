//! `served.jsonl` (ADR-0012, E3-S8): layer 3 records every artifact it serves
//! to a package manager: who asked, what (package URL and sluis hash), the
//! state of its record (a downstream only serves released artifacts), the
//! snapshot sequence it was served under, and whether it was served offline.
//! A downstream uploads its own file to the server's control plane.

use crate::book::Id;
use crate::hash::Sha256;
use crate::json::Value;
use crate::logs::JsonlLog;
use crate::record::artifact_url;
use std::sync::Arc;

/// Where layer 3 records what it served, and for whom.
#[derive(Debug, Clone)]
pub struct ServedLog {
    log: Arc<JsonlLog>,
    who: String,
}

impl ServedLog {
    /// A served log for `who`: the local user (OIDC claims arrive in E11).
    #[mvl::total]
    pub fn new(log: Arc<JsonlLog>, who: String) -> ServedLog {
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
