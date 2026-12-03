//! The client's side of enrollment by one-time code (#139): what it sends,
//! what the server answers, and the record it keeps so the proxy knows when
//! and where to renew. The files themselves are written by the CLI.

use crate::json::{self, Value};

/// The record of an enrollment, next to the client certificate.
pub const RECORD_FILE: &str = "enrolled.json";

/// What the server answers to a redemption or a renewal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    /// The name the server enrolled the client under.
    pub name: String,
    /// The client certificate (PEM).
    pub certificate: String,
    /// The intermediate CA that signed it (PEM), sent with the certificate.
    pub chain: String,
    /// The server's snapshot key (hex): the proxy pins it instead of
    /// trusting the first it sees.
    pub snapshot_key: String,
    /// When the certificate expires (Unix seconds).
    pub expires: i64,
}

/// A redemption request: the invitation's secret and a certificate request.
#[mvl::total]
pub fn redemption_body(secret: &str, csr: &str) -> String {
    format!(
        "{{\"secret\":{},\"csr\":{}}}",
        json::quote(secret),
        json::quote(csr)
    )
}

/// A renewal request: a certificate request for a new key.
#[mvl::total]
pub fn renewal_body(csr: &str) -> String {
    format!("{{\"csr\":{}}}", json::quote(csr))
}

#[mvl::total]
fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key)?.as_str().map(str::to_string)
}

#[mvl::total]
fn number(value: &Value, key: &str) -> Option<i64> {
    match value.get(key) {
        Some(Value::Number(n)) => Some(*n as i64),
        _ => None,
    }
}

/// The certificate and what goes with it from a 200 answer. Refuses an
/// answer that lacks any part.
#[mvl::total]
pub fn parse_issued(body: &[u8]) -> Result<Issued, String> {
    let incomplete = || "the server's answer is not an enrollment".to_string();
    let value = json::parse(body).map_err(|_| incomplete())?;
    Ok(Issued {
        name: text(&value, "name").ok_or_else(incomplete)?,
        certificate: text(&value, "certificate").ok_or_else(incomplete)?,
        chain: text(&value, "chain").ok_or_else(incomplete)?,
        snapshot_key: text(&value, "snapshot-key").ok_or_else(incomplete)?,
        expires: number(&value, "expires").ok_or_else(incomplete)?,
    })
}

/// What the server said was wrong, from its `{"error": ...}` answer.
#[mvl::total]
pub fn refusal(body: &[u8]) -> String {
    json::parse(body)
        .ok()
        .and_then(|value| text(&value, "error"))
        .unwrap_or_else(|| "the server refused".to_string())
}

/// Where a client enrolled and when its certificate was issued and expires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrolled {
    /// The control plane the invitation named: where to renew.
    pub control: String,
    pub name: String,
    pub issued: i64,
    pub expires: i64,
    /// When the last renewal was tried, 0 if none has been.
    pub attempt: i64,
    /// Why the last renewal failed; empty if it worked or none was tried.
    pub failure: String,
}

impl Enrolled {
    #[mvl::total]
    pub fn to_json(&self) -> String {
        let number = |n: i64| Value::Number(n as f64);
        Value::Object(vec![
            ("control".to_string(), Value::String(self.control.clone())),
            ("name".to_string(), Value::String(self.name.clone())),
            ("issued".to_string(), number(self.issued)),
            ("expires".to_string(), number(self.expires)),
            ("attempt".to_string(), number(self.attempt)),
            ("failure".to_string(), Value::String(self.failure.clone())),
        ])
        .to_json()
    }

    #[mvl::total]
    pub fn from_json(bytes: &[u8]) -> Option<Enrolled> {
        let value = json::parse(bytes).ok()?;
        Some(Enrolled {
            control: text(&value, "control")?,
            name: text(&value, "name")?,
            issued: number(&value, "issued")?,
            expires: number(&value, "expires")?,
            // Records from before #306 carry neither.
            attempt: number(&value, "attempt").unwrap_or(0),
            failure: text(&value, "failure").unwrap_or_default(),
        })
    }

    /// When to renew: half way through the certificate's life.
    #[mvl::total]
    pub fn renew_at(&self) -> i64 {
        let life = self.expires.saturating_sub(self.issued);
        self.issued.saturating_add(life.checked_div(2).unwrap_or(0))
    }

    /// True when under a quarter of the certificate's life remains.
    #[mvl::total]
    pub fn near_expiry(&self, now: i64) -> bool {
        let life = self.expires.saturating_sub(self.issued);
        let left = self.expires.saturating_sub(now).max(0);
        left.saturating_mul(4) < life
    }

    /// The lines `sluis status` prints at time `now`.
    #[mvl::total]
    pub fn describe(&self, now: i64) -> Vec<String> {
        let left = self.expires.saturating_sub(now);
        let mut lines = vec![
            format!("enrolled as {} with {}", self.name, self.control),
            if left > 0 {
                format!(
                    "certificate expires {} (in {}h)",
                    crate::time::format_rfc3339(self.expires),
                    left.checked_div(3600).unwrap_or(0)
                )
            } else {
                format!(
                    "certificate expired {}",
                    crate::time::format_rfc3339(self.expires)
                )
            },
            if self.attempt == 0 {
                "last renewal: none yet".to_string()
            } else if self.failure.is_empty() {
                format!(
                    "last renewal: ok at {}",
                    crate::time::format_rfc3339(self.attempt)
                )
            } else {
                format!(
                    "last renewal: failed at {}: {}",
                    crate::time::format_rfc3339(self.attempt),
                    self.failure
                )
            },
        ];
        if self.near_expiry(now) {
            lines.push("WARNING: under 25% of the certificate's life remains".to_string());
        }
        lines
    }
}
