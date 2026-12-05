//! Local protection (spec 001, Req 5; E2-S6): on a developer's machine, other
//! local processes and web pages must not use sluis. Every layer refuses a
//! `Host` other than loopback, which stops DNS rebinding, and requires the
//! per-user token: layer 3 from cargo and npm, layers 2 and 1 from the layer
//! in front of them, so no layer's loopback port is a way around it.
//!
//! The token is 32 random bytes as hex, kept user-only under
//! `$XDG_DATA_HOME/sluis`. cargo sends it raw (`auth-required` in
//! `config.json`, with the `cargo:token` provider), npm as a bearer token
//! (`_authToken`). It is never logged or echoed in a refusal.

use crate::fsutil::{create_private_dir, read_string_if_present};
use crate::hash::from_base64;
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::refusal::Refusal;
use crate::registry::Registry;
use ring::rand::{SecureRandom, SystemRandom};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// The one path layer 3 answers without a token: cargo fetches its sparse
/// registry's `config.json` before it knows a token is needed. It reveals
/// only the download URL and that a token is required.
pub const TOKEN_FREE_PATH: &str = "/cargo/index/config.json";

/// The per-user token, read from `path`, or created there (user-only) if
/// there is none yet. `sluis setup` and `sluis dev` both call this, so they
/// agree whichever runs first.
#[mvl::partial]
pub fn load_or_create(path: &Path) -> io::Result<String> {
    if let Some(token) = read_token(path)? {
        return Ok(token);
    }
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("no system randomness for the token"))?;
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent directory"))?;
    create_private_dir(parent)?;
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(mut file) => {
            file.write_all(token.as_bytes())?;
            file.sync_all()?;
            Ok(token)
        }
        // Another sluis process created it first: use that one.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            read_token(path)?.ok_or_else(|| io::Error::other("token file is not a valid token"))
        }
        Err(e) => Err(e),
    }
}

/// The token in `path`, if it holds a valid one.
#[mvl::partial]
pub fn read_token(path: &Path) -> io::Result<Option<String>> {
    Ok(read_string_if_present(path)?.and_then(|text| {
        let token = text.trim();
        let valid = token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit());
        valid.then(|| token.to_string())
    }))
}

/// Whether a request's `Host` names loopback: `127.0.0.1` or `localhost`,
/// with or without a port. Anything else (a rebinding attacker's domain, a
/// LAN address) or no `Host` at all is refused.
#[mvl::total]
pub fn host_is_loopback(request: &RequestHead) -> bool {
    let Some(host) = request.header("host") else {
        return false;
    };
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.chars().all(|c| c.is_ascii_digit()) => name,
        _ => host,
    };
    name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost")
}

/// The refusal for a foreign `Host`: 421 Misdirected Request.
#[mvl::total]
pub fn misdirected() -> Response {
    Response {
        status: 421,
        reason: "Misdirected Request".to_string(),
        headers: vec![(
            "Content-Type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        )],
        body: b"sluis: this server only answers requests for 127.0.0.1 or localhost\n".to_vec(),
    }
}

/// Layer 3's guard: the Host check, then the token.
#[derive(Debug, Clone)]
pub struct Guard {
    token: String,
}

impl Guard {
    /// A guard that accepts `token`.
    #[mvl::total]
    pub fn new(token: String) -> Guard {
        Guard { token }
    }

    /// `Ok` if the request may be answered, else the refusal to send.
    #[mvl::total]
    pub fn check(&self, request: &RequestHead, registry: Option<Registry>) -> Result<(), Response> {
        if !host_is_loopback(request) {
            return Err(misdirected());
        }
        if request.path == TOKEN_FREE_PATH || self.presented(request) {
            return Ok(());
        }
        let refusal = Refusal::unauthorized(
            "sluis: this request has no valid sluis token; run `sluis setup` to configure your package managers\n"
                .to_string(),
        );
        Err(refusal.into_response_for(registry))
    }

    /// Go and git cannot send credentials to a plain-HTTP URL, so their
    /// token is the first path segment under `/go` (ADR-0015) or `/git`
    /// (ADR-0032): `/go/<token>/…`. When the segment is the token, the
    /// request comes back without it, carrying the token as `Authorization`,
    /// so no later step (log, record, refusal) sees it in a path. Any other
    /// request comes back unchanged.
    #[mvl::total]
    pub fn admit_path_token(&self, request: RequestHead) -> RequestHead {
        for prefix in ["/go/", "/git/"] {
            let Some((segment, rest)) = request
                .path
                .strip_prefix(prefix)
                .and_then(|tail| tail.split_once('/'))
            else {
                continue;
            };
            if !constant_time_eq(segment.as_bytes(), self.token.as_bytes()) {
                continue;
            }
            let mut headers = request.headers.clone();
            headers.push(("Authorization".to_string(), self.token.clone()));
            return RequestHead {
                method: request.method.clone(),
                path: format!("{prefix}{rest}"),
                headers,
            };
        }
        request
    }

    /// The token, for a layer that presents it to the layer above.
    #[mvl::total]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Whether the request carries the token: raw (cargo), `Bearer` (npm),
    /// or as the password of `Basic` credentials (uv and pip, which send
    /// the user and password of the index URL; the user is not checked).
    #[mvl::total]
    fn presented(&self, request: &RequestHead) -> bool {
        let Some(value) = request.header("authorization") else {
            return false;
        };
        let value = value.trim();
        if let Some(encoded) = value.strip_prefix("Basic ") {
            let password = from_base64(encoded.trim())
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .and_then(|pair| pair.split_once(':').map(|(_, p)| p.to_string()));
            return password.is_some_and(|p| constant_time_eq(p.as_bytes(), self.token.as_bytes()));
        }
        let offered = value.strip_prefix("Bearer ").unwrap_or(value).trim();
        constant_time_eq(offered.as_bytes(), self.token.as_bytes())
    }
}

/// `headers` plus `Authorization: <token>` when there is a token: how one
/// sluis layer presents the per-user token to the next. Only inter-layer
/// requests carry it; layer 1 never forwards it to a registry.
#[mvl::partial]
pub fn with_authorization(
    headers: &[(String, String)],
    token: Option<&str>,
) -> Vec<(String, String)> {
    let mut out = headers.to_vec();
    if let Some(token) = token {
        out.push(("Authorization".to_string(), token.to_string()));
    }
    // Every call to another sluis layer carries the request id of the
    // request being served, if any (ADR-0018).
    if let Some(id) = crate::oplog::current() {
        out.push((crate::oplog::REQUEST_ID_HEADER.to_string(), id));
    }
    out
}

/// Byte equality whose time doesn't depend on where the inputs differ.
#[mvl::total]
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
