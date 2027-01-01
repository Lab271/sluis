//! Local protection (spec 001, Req 5): on a developer's machine, web pages
//! must not use sluis through a browser. Every layer refuses a `Host` other
//! than loopback, which stops DNS rebinding.
//!
//! The proxy asks no program on the machine for a token (#496): it answers
//! any local process. The token is what one sluis layer presents to the next,
//! and what the proxy presents to a server over plain HTTP. A server's
//! listener on loopback requires it (ADR-0007), so the layers behind it are
//! authenticated whichever path leads to them.
//!
//! The token is 32 random bytes as hex, kept user-only under
//! `$XDG_DATA_HOME/sluis`. It is never sent to a registry and never logged:
//! a stale path token (settings written before #496 put it in Go's path and
//! cargo's git path) is replaced by [`redact_path_token`] before the request
//! is logged or forwarded.

use crate::fsutil::{create_private_dir, read_string_if_present};
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::refusal::Refusal;
use crate::registry::Registry;
use ring::rand::{SecureRandom, SystemRandom};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// The token, read from `path`, or created there (user-only) if there is
/// none yet. `sluis proxy` and `sluis dev` both call this, so they agree
/// whichever runs first.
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

/// The refusal for a request with more than one `Host` header: 400 Bad
/// Request, since which host the client meant is not knowable (RFC 9112).
#[mvl::total]
pub fn ambiguous_host() -> Response {
    Response {
        status: 400,
        reason: "Bad Request".to_string(),
        headers: vec![(
            "Content-Type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        )],
        body: b"sluis: this request has more than one Host header\n".to_vec(),
    }
}

/// The Host part of both guards: exactly one `Host` header (400 otherwise),
/// and it names loopback (421 otherwise). `host_is_loopback` reads the first
/// header, which is the only one there is after this check.
#[mvl::total]
fn host_guard(request: &RequestHead) -> Result<(), Response> {
    let hosts = request
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .count();
    if hosts > 1 {
        return Err(ambiguous_host());
    }
    if host_is_loopback(request) {
        Ok(())
    } else {
        Err(misdirected())
    }
}

/// The proxy's guard: the Host check. The proxy asks no program on the
/// machine for a token (#496), so this is all it requires of a request.
#[mvl::total]
pub fn check_host(request: &RequestHead) -> Result<(), Response> {
    host_guard(request)
}

/// The request with a stale path token replaced. Settings written before
/// #496 put the token, which is still the live credential toward a server
/// over plain HTTP, in Go's path (`/go/<token>/…`) and cargo's git path
/// (`/git/<token>/…`); a first segment of 64 hex digits under either is
/// replaced before the request is logged or forwarded, so no log, record or
/// refusal holds it. The request then names no module or repository and is
/// answered 404, as #496 decided for stale settings. Any other request comes
/// back unchanged.
#[mvl::total]
pub fn redact_path_token(request: RequestHead) -> RequestHead {
    for prefix in ["/go/", "/git/"] {
        let Some((segment, rest)) = request
            .path
            .strip_prefix(prefix)
            .and_then(|tail| tail.split_once('/'))
        else {
            continue;
        };
        let stale = segment.len() == 64 && segment.chars().all(|c| c.is_ascii_hexdigit());
        if stale {
            return RequestHead {
                path: format!("{prefix}stale-token/{rest}"),
                ..request
            };
        }
    }
    request
}

/// The guard of a server's listener on loopback: the Host check, then the
/// token. Only sluis's own processes talk to such a listener, and each
/// presents the token.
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
        host_guard(request)?;
        if self.presented(request) {
            return Ok(());
        }
        let refusal = Refusal::unauthorized(
            "sluis: this request has no valid sluis token; only a sluis proxy or another sluis command presents one to this port\n"
                .to_string(),
        );
        Err(refusal.into_response_for(registry))
    }

    /// The token, for a layer that presents it to the layer above.
    #[mvl::total]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Whether `Authorization` carries the token, raw: how one sluis layer
    /// presents it to the next.
    #[mvl::total]
    fn presented(&self, request: &RequestHead) -> bool {
        request
            .header("authorization")
            .is_some_and(|value| constant_time_eq(value.trim().as_bytes(), self.token.as_bytes()))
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
