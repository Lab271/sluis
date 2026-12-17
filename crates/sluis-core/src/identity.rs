//! Who made a request, as the log tables record it (#472, ADR-0036).
//!
//! A row never carries a client address: behind the edge's balancers every
//! connection comes from the balancer, and the edge's security stream is
//! the only place source addresses are kept. A row names the caller by
//! something that stays true years later:
//!
//! - a **machine** (mTLS) by its certificate: the SHA-256 of the
//!   certificate's DER, the SHA-256 of the CA certificate that issued it,
//!   and the enrolment it was issued under;
//! - a **human** (the dashboard) by the Okta `sub` and the session;
//! - a **local** user (layer 3 on a developer's machine) by name;
//! - otherwise **anonymous**.
//!
//! `name` and `cert-serial` are for reading only: a name can be reused and a
//! serial is only unique per CA.

use crate::json::Value;

/// A client certificate a server accepted (or refused), as a row names it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientCert {
    /// SHA-256 of the certificate's DER, lower-case hex.
    pub fingerprint: String,
    /// SHA-256 of the DER of the CA certificate that issued it, when the
    /// server holds that certificate (in the chain the client presented,
    /// or among the CAs it trusts).
    pub issuer_fingerprint: Option<String>,
    /// The common name of its subject: display only.
    pub name: Option<String>,
    /// Its serial number (hex): display only.
    pub serial: Option<String>,
}

/// A person signed in to the dashboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Human {
    /// The Okta `sub`.
    pub sub: String,
    /// The session: a prefix of the hash of the session cookie, never the
    /// cookie itself.
    pub session_id: String,
}

/// Who made a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    Machine {
        cert: ClientCert,
        /// The enrolment the certificate was issued under, when the server
        /// enrols its clients and has it on record.
        enrolment_id: Option<String>,
    },
    Human(Human),
    /// The local user a downstream serves (layer 3).
    Local(String),
    Anonymous,
}

impl Identity {
    /// `machine`, `human`, `local` or `anonymous`.
    #[mvl::total]
    pub fn kind(&self) -> &'static str {
        match self {
            Identity::Machine { .. } => "machine",
            Identity::Human(_) => "human",
            Identity::Local(_) => "local",
            Identity::Anonymous => "anonymous",
        }
    }

    /// The identity fields of a log row, every one present (`null` when it
    /// doesn't apply), so a query never has to ask whether a key exists.
    #[mvl::total]
    pub fn fields(&self) -> Vec<(String, Value)> {
        let text = |s: &str| Value::String(s.to_string());
        let maybe = |s: Option<&str>| s.map_or(Value::Null, text);
        let (name, cert, enrolment, human) = match self {
            Identity::Machine { cert, enrolment_id } => (
                cert.name.as_deref(),
                Some(cert),
                enrolment_id.as_deref(),
                None,
            ),
            Identity::Human(human) => (Some(human.sub.as_str()), None, None, Some(human)),
            Identity::Local(name) => (Some(name.as_str()), None, None, None),
            Identity::Anonymous => (None, None, None, None),
        };
        vec![
            ("identity-kind".to_string(), text(self.kind())),
            ("name".to_string(), maybe(name)),
            (
                "cert-fingerprint".to_string(),
                maybe(cert.map(|c| c.fingerprint.as_str())),
            ),
            (
                "issuer-fingerprint".to_string(),
                maybe(cert.and_then(|c| c.issuer_fingerprint.as_deref())),
            ),
            ("enrolment-id".to_string(), maybe(enrolment)),
            (
                "cert-serial".to_string(),
                maybe(cert.and_then(|c| c.serial.as_deref())),
            ),
            ("okta-sub".to_string(), maybe(human.map(|h| h.sub.as_str()))),
            (
                "session-id".to_string(),
                maybe(human.map(|h| h.session_id.as_str())),
            ),
        ]
    }
}
