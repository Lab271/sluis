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
        })
    }

    /// When to renew: half way through the certificate's life.
    #[mvl::total]
    pub fn renew_at(&self) -> i64 {
        let life = self.expires.saturating_sub(self.issued);
        self.issued.saturating_add(life.checked_div(2).unwrap_or(0))
    }
}
