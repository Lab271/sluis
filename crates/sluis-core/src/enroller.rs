//! The server side of enrollment (#139): what the control plane does when a
//! stranger redeems an invitation and when an enrolled client renews.
//!
//! Redeeming needs no certificate: the one-time secret is the credential,
//! and the client has already checked the CA fingerprint from the invitation
//! against what this server sends first (`GET /control/v1/enroll/ca`).
//! Renewing needs the client's current certificate. Whatever the failure,
//! a redemption says the same thing about the secret (`enroll::Refused`).

use crate::clock::now_unix;
use crate::enroll::{Enrollments, Refused};
use crate::http::response::Response;
use crate::http::server::{Peer, text};
use crate::json::{self, Value};
use crate::oplog::{self, Layer, Level};
use crate::ratelimit::Limiter;
use crate::x509::{Ca, ENROLLED_DAYS, parse_request};

/// Tries per peer address and window at redemption: ten in a quarter hour.
const TRIES: u32 = 10;
const WINDOW_SECONDS: i64 = 900;

/// The longest body a redemption or renewal takes: a request is about 300
/// bytes of PEM, an invitation's secret 64.
pub const MAX_BODY: usize = 4096;

/// Everything the enrollment routes need.
#[derive(Debug)]
pub struct Enroller {
    enrollments: Enrollments,
    /// The intermediate CA that signs client certificates.
    signer: Ca,
    /// Its certificate, which a client presents after its own.
    signer_pem: String,
    /// The root CA certificate clients trust, served unauthenticated.
    root_pem: String,
    /// The Ed25519 key the server signs snapshots with, in hex: a client
    /// takes it here instead of trusting the first one it sees.
    snapshot_key: String,
    limiter: Limiter,
}

/// What a client gets for an invitation or a renewal.
#[mvl::total]
fn json_response(status: u16, reason: &str, body: &str) -> Response {
    let mut response = text(status, reason, &format!("{body}\n"));
    response.headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    response
}

#[mvl::total]
fn failure(status: u16, reason: &str, message: &str) -> Response {
    json_response(
        status,
        reason,
        &format!("{{\"error\":{}}}", json::quote(message)),
    )
}

/// A string field of a JSON body.
#[mvl::total]
fn field(body: &[u8], name: &str) -> Option<String> {
    let value = json::parse(body).ok()?;
    Some(value.get(name).and_then(Value::as_str)?.to_string())
}

impl Enroller {
    /// An enroller issuing from `signer` (whose certificate is `signer_pem`),
    /// keeping its records in `enrollments`.
    #[mvl::partial]
    pub fn new(
        enrollments: Enrollments,
        (signer, signer_pem): (Ca, String),
        root_pem: String,
        snapshot_key: String,
    ) -> Enroller {
        Enroller {
            enrollments,
            signer,
            signer_pem,
            root_pem,
            snapshot_key,
            limiter: Limiter::new(TRIES, WINDOW_SECONDS),
        }
    }

    /// The enrollment records.
    #[mvl::total]
    pub fn enrollments(&self) -> &Enrollments {
        &self.enrollments
    }

    /// The root CA certificate: public, and what the invitation's
    /// fingerprint names.
    #[mvl::total]
    pub fn root(&self) -> Response {
        let mut response = text(200, "OK", &self.root_pem);
        response.headers = vec![(
            "Content-Type".to_string(),
            "application/x-pem-file".to_string(),
        )];
        response
    }

    /// Redeem an invitation: `{"secret": ..., "csr": ...}` from `peer`.
    #[mvl::partial]
    #[mvl::effect(Fs, Console, Clock)]
    pub fn redeem(&self, peer: &Peer, body: &[u8]) -> Response {
        let now = now_unix();
        let Some(ip) = peer.addr.map(|a| a.ip()) else {
            return failure(400, "Bad Request", "no peer address");
        };
        if !self.limiter.allow(ip, now) {
            oplog::emit(
                Level::Warn,
                Layer::Server,
                "enroll-throttled",
                &[("peer", ip.to_string())],
            );
            return failure(429, "Too Many Requests", "too many tries; wait and retry");
        }
        let (Some(secret), Some(csr)) = (field(body, "secret"), field(body, "csr")) else {
            return failure(400, "Bad Request", "a redemption is {\"secret\", \"csr\"}");
        };
        let point = match parse_request(&csr) {
            Ok(point) => point,
            Err(why) => return failure(400, "Bad Request", &why),
        };
        let redeemed = match self.enrollments.redeem(&secret, now) {
            Ok(redeemed) => redeemed,
            Err(Refused) => {
                oplog::emit(
                    Level::Warn,
                    Layer::Server,
                    "enroll-refused",
                    &[("peer", ip.to_string())],
                );
                return failure(403, "Forbidden", &Refused.to_string());
            }
        };
        if let Err(why) = self.enrollments.claim(&redeemed, now) {
            return failure(409, "Conflict", &why);
        }
        let response = self.issue(&redeemed.name, &point, now);
        oplog::emit(
            Level::Info,
            Layer::Server,
            "enroll-redeemed",
            &[
                ("name", redeemed.name),
                ("invitation", redeemed.id),
                ("minted-by", redeemed.minter),
                ("peer", ip.to_string()),
                ("status", response.status.to_string()),
            ],
        );
        response
    }

    /// Renew the certificate of `peer`, who presented its current one:
    /// `{"csr": ...}`. A revoked name can't.
    #[mvl::partial]
    #[mvl::effect(Fs, Console, Clock)]
    pub fn renew(&self, peer: &Peer, body: &[u8]) -> Response {
        let now = now_unix();
        let Some(name) = &peer.subject else {
            return failure(401, "Unauthorized", "a client certificate is required");
        };
        let Some(csr) = field(body, "csr") else {
            return failure(400, "Bad Request", "a renewal is {\"csr\"}");
        };
        let point = match parse_request(&csr) {
            Ok(point) => point,
            Err(why) => return failure(400, "Bad Request", &why),
        };
        if !self.enrollments.client(name).is_some_and(|c| c.live) {
            return failure(403, "Forbidden", "this client is not enrolled");
        }
        let response = self.issue(name, &point, now);
        oplog::emit(
            Level::Info,
            Layer::Server,
            "enroll-renewed",
            &[
                ("name", name.clone()),
                ("status", response.status.to_string()),
            ],
        );
        response
    }

    /// Sign a certificate for `name` and `point`, record its serial, and
    /// answer with what the client keeps.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn issue(&self, name: &str, point: &[u8], now: i64) -> Response {
        let issued = match self.signer.issue_enrolled(name, point, now, ENROLLED_DAYS) {
            Ok(issued) => issued,
            Err(why) => return failure(500, "Internal Server Error", &why),
        };
        let expires = now.saturating_add(ENROLLED_DAYS.saturating_mul(86_400));
        if let Err(why) = self.enrollments.issued(name, &issued.serial, expires, now) {
            return failure(403, "Forbidden", &why);
        }
        json_response(
            200,
            "OK",
            &format!(
                "{{\"name\":{},\"certificate\":{},\"chain\":{},\"ca\":{},\"expires\":{expires},\"snapshot-key\":{}}}",
                json::quote(name),
                json::quote(&issued.certificate_pem),
                json::quote(&self.signer_pem),
                json::quote(&self.root_pem),
                json::quote(&self.snapshot_key),
            ),
        )
    }
}
