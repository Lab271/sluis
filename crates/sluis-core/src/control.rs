//! The control plane (ADR-0008, E3-S3): a second listener, apart from the
//! data plane, that takes every state change. Two endpoints: the
//! configuration reload (`POST /control/v1/reload`, E7-S2), which reads the
//! policy file again now, logs the diff, and answers what it found; and the
//! SBOM review (`POST /control/v1/sbom`, E10), which looks each component up
//! in the book, the advisory data, and the gate's `downloads` table (who was
//! served it, ADR-0023).
//!
//! Downstreams upload nothing: the gate records every artifact it hands
//! out, and to whom, itself (ADR-0002, ADR-0023).

use crate::book::Book;
use crate::http::response::Response;
use crate::http::server::{Request, text};
use crate::json::{self, Value};
use crate::logs::Log;
use crate::osv::db::Advisories;
use crate::policy::watch::{Reload, Watched};
use crate::protocol::{PROTOCOL_VERSION, check_version_as};
use crate::record::Record;
use crate::review::{self, Assessment, Known, Now, Target};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Where an operator asks the server to read its configuration files again
/// (`sluis server reload`).
pub const RELOAD_PATH: &str = "/control/v1/reload";

/// Where a developer's SBOM is reviewed against what the server knows
/// (`sluis sbom check`, E10 story 3).
pub const SBOM_PATH: &str = "/control/v1/sbom";

/// The control plane's state: what its endpoints read.
#[derive(Debug, Default)]
pub struct ControlPlane {
    protocol: u32,
    /// The policy file the gate enforces, and the book its reloads are
    /// noted in: what `POST /control/v1/reload` reads again.
    reload: Option<(Arc<Watched>, Arc<Book>)>,
    /// The book and the advisory data an SBOM is reviewed against: what
    /// `POST /control/v1/sbom` reads.
    review: Option<(Arc<Book>, Arc<Advisories>)>,
    /// The gate's `downloads` table: who was served what, for the review.
    downloads: Option<Arc<Log>>,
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

    /// The same plane, reviewing SBOMs against `book` and `advisories`.
    #[mvl::total]
    pub fn with_review(self, book: Arc<Book>, advisories: Arc<Advisories>) -> ControlPlane {
        ControlPlane {
            review: Some((book, advisories)),
            ..self
        }
    }

    /// The same plane, speaking another protocol version: for testing how
    /// adjacent versions work together (E3-S2).
    #[mvl::total]
    pub fn with_protocol_version(self, protocol: u32) -> ControlPlane {
        ControlPlane { protocol, ..self }
    }

    /// The same plane, counting the users an SBOM's components were served
    /// to from the gate's `downloads` table.
    #[mvl::total]
    pub fn with_downloads(self, downloads: Arc<Log>) -> ControlPlane {
        ControlPlane {
            downloads: Some(downloads),
            ..self
        }
    }

    /// Answer a control-plane request. The caller has already checked the
    /// per-user token and the `Host`.
    #[mvl::partial]
    pub fn handle(&self, request: Request) -> Response {
        let Request { head, body, .. } = request;
        let endpoint = match head.path.as_str() {
            RELOAD_PATH if self.reload.is_some() => "the reload endpoint",
            SBOM_PATH if self.review.is_some() => "the SBOM review endpoint",
            _ => return json_status(404, "Not Found", "no such control-plane endpoint"),
        };
        if head.method != "POST" {
            return json_status(405, "Method Not Allowed", &format!("{endpoint} takes POST"));
        }
        if let Err(refusal) = check_version_as(&head, self.protocol) {
            return refusal;
        }
        if head.path == SBOM_PATH {
            return self.review(&body);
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

    /// Review an SBOM: each component's package URL looked up in the book
    /// (every record of its version), its advisories now from the offline
    /// data, and how many users the gate's `downloads` table says were served
    /// it. `400` for a document that isn't a CycloneDX or SPDX SBOM.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn review(&self, body: &[u8]) -> Response {
        let Some((book, advisories)) = &self.review else {
            return json_status(404, "Not Found", "no such control-plane endpoint");
        };
        let purls = match review::purls(body) {
            Ok(purls) => purls,
            Err(why) => return json_status(400, "Bad Request", &format!("not an SBOM: {why}")),
        };
        let users = served_users(self.downloads.as_deref());
        let mut assessments = Vec::new();
        for purl in purls {
            let target = review::target(&purl);
            let (known, now, served) = match &target {
                Target::Package {
                    registry,
                    name,
                    version,
                } => {
                    book.refresh_package(*registry, name);
                    let records: Vec<Record> = book
                        .artifacts_of(&(*registry, name.clone(), version.clone(), None))
                        .iter()
                        .filter_map(|id| book.record(id))
                        .collect();
                    let served: HashSet<&String> = records
                        .iter()
                        .filter_map(|r| users.get(&r.purl()))
                        .flatten()
                        .collect();
                    let now = match advisories.affecting(
                        *registry,
                        name,
                        std::slice::from_ref(version),
                    ) {
                        Ok(mut found) => Now::Checked(found.pop().unwrap_or_default()),
                        Err(e) => Now::Unavailable(format!("{e:?}")),
                    };
                    (known(&records), Some(now), served.len())
                }
                Target::Other(_) | Target::Unreadable => (None, None, 0),
            };
            assessments.push(Assessment {
                purl,
                target,
                known,
                now,
                users: served,
            });
        }
        let mut response = text(200, "OK", &review::answer(&assessments).to_json());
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

/// What the records of one version say together: the worst state (and its
/// reason), the earliest first-seen, and every advisory they noted. `None`
/// without records.
#[mvl::partial]
fn known(records: &[Record]) -> Option<Known> {
    let worst = records.iter().max_by_key(|r| review::rank(r.state))?;
    let mut advisories_then: Vec<String> = records
        .iter()
        .flat_map(|r| r.advisories.iter().cloned())
        .collect();
    advisories_then.sort();
    advisories_then.dedup();
    Some(Known {
        state: worst.state,
        reason: worst.reason.clone(),
        first_seen: records
            .iter()
            .map(|r| r.first_seen)
            .min()
            .unwrap_or(worst.first_seen),
        advisories_then,
        files: records.len(),
    })
}

/// Who was served each artifact, by its package URL, from the gate's
/// `downloads` table (no table, or one that can't be read, counts as
/// nothing served).
#[mvl::partial]
#[mvl::effect(Fs)]
fn served_users(downloads: Option<&Log>) -> HashMap<String, HashSet<String>> {
    let mut users: HashMap<String, HashSet<String>> = HashMap::new();
    let Some(Ok(events)) = downloads.map(|log| log.lines(0)) else {
        return users;
    };
    for doc in events {
        let field = |name: &str| doc.get(name).and_then(Value::as_str).map(str::to_string);
        if let (Some(purl), Some(who)) = (field("purl"), field("who")) {
            users.entry(purl).or_default().insert(who);
        }
    }
    users
}
