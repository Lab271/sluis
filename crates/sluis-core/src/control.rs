//! The control plane (ADR-0008, E3-S3): a second listener, apart from the
//! data plane, that takes every state change. One endpoint: the
//! configuration reload (`POST /control/v1/reload`, E7-S2), which reads the
//! policy file again now, logs the diff, and answers what it found. It is
//! the one call left here, and `sluis server reload` runs on the server
//! itself: SBOM review is a read, so it is on the data plane (#268).
//!
//! Downstreams upload nothing: the gate records every artifact it hands
//! out, and to whom, itself (ADR-0002, ADR-0023).

use crate::book::Book;
use crate::http::response::Response;
use crate::http::server::{Request, text};
use crate::json;
use crate::policy::watch::{Reload, Watched};
use crate::protocol::{PROTOCOL_VERSION, check_version_as};
use std::sync::Arc;

/// Where an operator asks the server to read its configuration files again
/// (`sluis server reload`).
pub const RELOAD_PATH: &str = "/control/v1/reload";

/// The control plane's state: what its endpoints read.
#[derive(Debug, Default)]
pub struct ControlPlane {
    protocol: u32,
    /// The policy file the gate enforces, and the book its reloads are
    /// noted in: what `POST /control/v1/reload` reads again.
    reload: Option<(Arc<Watched>, Arc<Book>)>,
}

impl ControlPlane {
    /// A control plane with no endpoint switched on yet: each `with_*`
    /// adds one.
    #[mvl::total]
    pub fn new() -> ControlPlane {
        ControlPlane {
            protocol: PROTOCOL_VERSION,
            ..ControlPlane::default()
        }
    }

    /// The same plane, reloading `policy` on request and noting each reload
    /// in `book`.
    #[mvl::total]
    pub fn with_reload(self, policy: Arc<Watched>, book: Arc<Book>) -> ControlPlane {
        ControlPlane {
            reload: Some((policy, book)),
            ..self
        }
    }

    /// The same plane, speaking another protocol version: for testing how
    /// adjacent versions work together (E3-S2).
    #[mvl::total]
    pub fn with_protocol_version(self, protocol: u32) -> ControlPlane {
        ControlPlane { protocol, ..self }
    }

    /// Answer a control-plane request. The caller has already checked the
    /// per-user token and the `Host`.
    #[mvl::partial]
    pub fn handle(&self, request: Request) -> Response {
        let Request { head, .. } = request;
        let endpoint = match head.path.as_str() {
            RELOAD_PATH if self.reload.is_some() => "the reload endpoint",
            _ => return json_status(404, "Not Found", "no such control-plane endpoint"),
        };
        if head.method != "POST" {
            return json_status(405, "Method Not Allowed", &format!("{endpoint} takes POST"));
        }
        if let Err(refusal) = check_version_as(&head, self.protocol) {
            return refusal;
        }
        self.reload()
    }

    /// Read the policy file again now, note what that found, and answer
    /// it: `200` with the outcome (and the diff of a change that took), or
    /// `422` with the line a broken file fails at, the policy in force
    /// staying.
    #[mvl::partial]
    #[mvl::effect(Fs, Console)]
    fn reload(&self) -> Response {
        let Some((policy, book)) = &self.reload else {
            return json_status(404, "Not Found", "no such control-plane endpoint");
        };
        let Some(reload) = policy.reload() else {
            return json_status(
                409,
                "Conflict",
                "this server's policy is not read from a file",
            );
        };
        book.note_reload(&reload);
        let (outcome, from, diff) = match &reload {
            Reload::Loaded { from, diff } => ("loaded", from, diff.as_str()),
            Reload::Unchanged(from) => ("unchanged", from, ""),
            Reload::Refused(why) => {
                return json_status(
                    422,
                    "Unprocessable Content",
                    &format!("{why}; the policy in force stays"),
                );
            }
        };
        let mut response = text(
            200,
            "OK",
            &format!(
                "{{\"outcome\":{},\"from\":{},\"diff\":{}}}\n",
                json::quote(outcome),
                json::quote(from),
                json::quote(diff)
            ),
        );
        response.headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        response
    }
}

/// A JSON error body: control-plane callers are programs, not people.
#[mvl::total]
fn json_status(status: u16, reason: &str, message: &str) -> Response {
    let escaped: String = message
        .chars()
        .flat_map(|c| match c {
            '"' => vec!['\\', '"'],
            '\\' => vec!['\\', '\\'],
            c if c.is_control() => vec![' '],
            c => vec![c],
        })
        .collect();
    let mut response = text(status, reason, &format!("{{\"error\":\"{escaped}\"}}\n"));
    response.headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    response
}
