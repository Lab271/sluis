//! The server side of enrollment (#139): what the control plane does when a
//! stranger redeems an invitation and when an enrolled client renews.
//!
//! Redeeming needs no certificate: the one-time secret is the credential,
//! and the client has already checked the CA fingerprint from the invitation
//! against what this server sends first (`GET /control/v1/enroll/ca`).
//! Renewing needs the client's current certificate. Whatever the failure,
//! a redemption says the same thing about the secret (`enroll::Refused`).

use crate::clock::now_unix;
use crate::enroll::{Enrollments, Held, Refused};
use crate::fsutil::write_atomic;
use crate::http::response::Response;
use crate::http::server::{Peer, text};
use crate::json::{self, Value};
use crate::oplog::{self, Layer, Level};
use crate::ratelimit::Limiter;
use crate::serverconfig::EnrollFiles;
use crate::x509::{Ca, ENROLLED_DAYS, certificate_fingerprint, parse_request};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Tries per invitation and window at redemption: ten in a quarter hour.
/// Behind the edge's NLB every client shares one peer address, so the limit
/// is keyed by the invitation instead (#476).
const TRIES: u32 = 10;
/// The failed redemptions, across all invitations and clients, allowed per
/// window: the bound on guessing secrets that the per-invitation limit
/// can't give, since a guess names an invitation that doesn't exist.
const FAILURES: u32 = 100;
const WINDOW_SECONDS: i64 = 900;
/// The key the global ceiling on failed redemptions counts under.
const FAILED_KEY: &str = "failed";
/// The key a malformed secret is limited under: it names no invitation.
const MALFORMED_KEY: &str = "malformed";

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
    /// Tries per invitation (#476).
    limiter: Limiter,
    /// Failed redemptions overall.
    failures: Limiter,
}

/// Where the server keeps its enrollment records: under its state
/// directory, with the CRL it writes.
#[mvl::partial]
pub fn state_dir() -> Result<PathBuf, String> {
    crate::dirs::state_dir()
        .map(|dir| dir.join("enroll"))
        .ok_or_else(|| "$HOME is not set; no place for the enrollment records".to_string())
}

/// The CRL file the listeners read when enrollment is on: the CA's own CRL
/// followed by the enrollment CA's, which names every revoked client.
#[mvl::total]
pub fn crl_path(state: &Path) -> PathBuf {
    state.join("clients.crl")
}

/// The enrollment CA (and its certificate in PEM) from its files.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn load_signer(files: &EnrollFiles) -> Result<(Ca, String), String> {
    let read =
        |path: &Path| std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()));
    let certificate = read(&files.ca)?;
    let ca = Ca::load(&certificate, &read(&files.key)?)
        .map_err(|e| format!("{}: {e}", files.ca.display()))?;
    Ok((ca, certificate))
}

/// Write the CRL the listeners read (`crl_path`): `root_crl` (the CRL the
/// configuration names, which covers the enrollment CA itself) and then the
/// enrollment CA's, naming every certificate `enrollments` has revoked that
/// hasn't expired anyway. A listener takes it up when the file changes.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn write_crl(
    enrollments: &Enrollments,
    signer: &Ca,
    (root_crl, out): (&Path, &Path),
    now: i64,
) -> Result<(), String> {
    let root =
        std::fs::read_to_string(root_crl).map_err(|e| format!("{}: {e}", root_crl.display()))?;
    let root = if root.ends_with('\n') {
        root
    } else {
        format!("{root}\n")
    };
    let number = u64::try_from(now).unwrap_or(1);
    let own = signer.crl_pem(now, number, &enrollments.revoked(now))?;
    write_atomic(out, format!("{root}{own}").as_bytes())
        .map_err(|e| format!("{}: {e}", out.display()))
}

/// Revoke the client `name` and publish the CRL that says so: the one step
/// `sluis admin revoke` and the web share. Returns how many certificates.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn revoke_and_publish(
    enrollments: &Enrollments,
    signer: &Ca,
    crl: (&Path, &Path),
    (name, now): (&str, i64),
) -> Result<usize, String> {
    let count = enrollments.revoke(name, now)?;
    write_crl(enrollments, signer, crl, now)?;
    Ok(count)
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

/// A redemption refused for too many tries, logged with the peer address.
#[mvl::partial]
#[mvl::effect(Console)]
fn throttled(ip: IpAddr) -> Response {
    oplog::emit_security(
        Level::Warn,
        Layer::Server,
        "enroll-throttled",
        &[("peer", ip.to_string())],
    );
    failure(429, "Too Many Requests", "too many tries; wait and retry")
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
            failures: Limiter::new(FAILURES, WINDOW_SECONDS),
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
        if !self.failures.allowed(FAILED_KEY, now) {
            return throttled(ip);
        }
        let (Some(secret), Some(csr)) = (field(body, "secret"), field(body, "csr")) else {
            return failure(400, "Bad Request", "a redemption is {\"secret\", \"csr\"}");
        };
        let invitation = Enrollments::invitation_id(&secret);
        let key = invitation.as_deref().unwrap_or(MALFORMED_KEY);
        if !self.limiter.allow(key, now) {
            return throttled(ip);
        }
        let point = match parse_request(&csr) {
            Ok(point) => point,
            Err(why) => return failure(400, "Bad Request", &why),
        };
        let redeemed = match self.enrollments.redeem(&secret, now) {
            Ok(redeemed) => redeemed,
            Err(Refused) => {
                self.failures.allow(FAILED_KEY, now);
                oplog::emit_security(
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
        oplog::emit_security(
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
        let Some(name) = peer.subject().map(str::to_string) else {
            return failure(401, "Unauthorized", "a client certificate is required");
        };
        let Some(csr) = field(body, "csr") else {
            return failure(400, "Bad Request", "a renewal is {\"csr\"}");
        };
        let point = match parse_request(&csr) {
            Ok(point) => point,
            Err(why) => return failure(400, "Bad Request", &why),
        };
        if !self.enrollments.client(&name).is_some_and(|c| c.live) {
            return failure(403, "Forbidden", "this client is not enrolled");
        }
        let response = self.issue(&name, &point, now);
        // The certificate it renewed with names it; behind the edge's NLB
        // the address would not (#472).
        let fingerprint = peer.client.as_ref().map(|c| c.fingerprint.clone());
        oplog::emit_security(
            Level::Info,
            Layer::Server,
            "enroll-renewed",
            &[
                ("name", name),
                ("cert-fingerprint", fingerprint.unwrap_or_default()),
                (
                    "enrolment-id",
                    peer.enrolment_id.clone().unwrap_or_default(),
                ),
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
        let held = Held {
            serial: issued.serial.clone(),
            expires,
            fingerprint: Some(issued.fingerprint.clone()),
            issuer_fingerprint: certificate_fingerprint(&self.signer_pem),
        };
        if let Err(why) = self.enrollments.issued(name, held, now) {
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
