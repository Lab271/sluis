//! Refusals that explain (spec 001, Req 12): one type carrying a reason and the
//! message a package manager shows the developer. Every error path in the
//! three layers builds a [`Refusal`] and turns it into a [`Response`] the same
//! way, so cargo and npm always see one consistent kind of explanation
//! (spike 001, findings 15 and 16).

use crate::http::client::FetchError;
use crate::http::response::Response;
use crate::http::server::text;
use crate::registry::Registry;

/// Why sluis refused a request, and the HTTP status that reason becomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// A neighbour (a registry, or another sluis layer) could not be reached
    /// at all: resolution, connection, TLS or the exchange itself failed.
    Unreachable,
    /// A neighbour didn't answer within the timeouts.
    Timeout,
    /// A registry answered, but with a server error (5xx).
    UpstreamError,
    /// An artifact didn't match the hash its registry publishes, or there was
    /// no published hash to check it against (ADR-0004).
    Integrity,
    /// Offline, and the requested metadata or artifact isn't in the cache.
    Offline,
    /// A request to layer 3 without the per-user token (spec 001, Req 5).
    Unauthorized,
    /// The requested path isn't served by any registry sluis knows.
    NotFound,
    /// The request's inter-layer protocol version doesn't match this layer's.
    ProtocolVersionMismatch,
    /// The data plane only answers `GET` (ADR-0008).
    MethodNotAllowed,
    /// The artifact is kept but is not released: recalled, blocked or held
    /// in quarantine (spec 002, Req 1 and 7).
    Withheld,
}

impl Reason {
    /// The HTTP status a refusal for this reason gets.
    #[mvl::total]
    pub fn status(&self) -> u16 {
        match self {
            Reason::Unreachable | Reason::Timeout | Reason::UpstreamError | Reason::Integrity => {
                502
            }
            Reason::Offline => 503,
            Reason::Unauthorized => 401,
            Reason::NotFound => 404,
            Reason::ProtocolVersionMismatch => 400,
            Reason::MethodNotAllowed => 405,
            Reason::Withheld => 403,
        }
    }

    /// The HTTP reason phrase for [`Reason::status`].
    #[mvl::total]
    fn reason_phrase(&self) -> &'static str {
        match self {
            Reason::Unreachable | Reason::Timeout | Reason::UpstreamError | Reason::Integrity => {
                "Bad Gateway"
            }
            Reason::Offline => "Service Unavailable",
            Reason::Unauthorized => "Unauthorized",
            Reason::NotFound => "Not Found",
            Reason::ProtocolVersionMismatch => "Bad Request",
            Reason::MethodNotAllowed => "Method Not Allowed",
            Reason::Withheld => "Forbidden",
        }
    }
}

/// A refusal: why, and the message a package manager shows the developer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reason: Reason,
    pub message: String,
}

impl Refusal {
    /// A refusal for `reason`, with the given developer-facing message.
    #[mvl::total]
    pub fn new(reason: Reason, message: String) -> Refusal {
        Refusal { reason, message }
    }

    /// A neighbour `who` (a registry or another sluis layer) at `where_` is
    /// unreachable. Maps a [`FetchError`] to the reason and a human
    /// explanation of why, so the developer reads why instead of a debug
    /// dump (spike 001, finding 16).
    #[mvl::total]
    pub fn unreachable(prefix: &str, who: &str, where_: &str, error: &FetchError) -> Refusal {
        let (reason, why) = match error {
            FetchError::Timeout => (Reason::Timeout, "it didn't answer in time".to_string()),
            FetchError::Resolve(e) => (
                Reason::Unreachable,
                format!("its name didn't resolve ({e})"),
            ),
            FetchError::Connect(e) => (Reason::Unreachable, format!("the connection failed ({e})")),
            FetchError::Tls(e) => (Reason::Unreachable, format!("TLS failed ({e})")),
            FetchError::Io(e) => (Reason::Unreachable, format!("the exchange failed ({e})")),
        };
        Refusal::new(
            reason,
            format!("{prefix}: {who} at {where_} is unreachable: {why}\n"),
        )
    }

    /// A registry `who` at `where_` answered with a server error. Its own body
    /// is dropped: the developer reads which registry failed and how.
    #[mvl::total]
    pub fn upstream_error(
        prefix: &str,
        who: &str,
        where_: &str,
        status: u16,
        phrase: &str,
    ) -> Refusal {
        Refusal::new(
            Reason::UpstreamError,
            format!("{prefix}: {who} at {where_} answered {status} {phrase}\n"),
        )
    }

    /// An artifact `what` arrived with bytes that don't match the hash its
    /// registry publishes: refused, and nothing stored.
    #[mvl::total]
    pub fn integrity_mismatch(prefix: &str, what: &str, expected: &str, actual: &str) -> Refusal {
        Refusal::new(
            Reason::Integrity,
            format!(
                "{prefix}: {what} doesn't match its published hash (expected {expected}, got {actual}); refused, nothing stored\n"
            ),
        )
    }

    /// A request without the per-user token. The message never includes a
    /// token, offered or expected.
    #[mvl::total]
    pub fn unauthorized(message: String) -> Refusal {
        Refusal::new(Reason::Unauthorized, message)
    }

    /// Offline, `what` isn't in the cache: fail fast, and say how to fix it.
    #[mvl::total]
    pub fn offline_uncached(what: &str) -> Refusal {
        Refusal::new(
            Reason::Offline,
            format!(
                "sluis (offline): {what} is not in the cache; run `sluis prefetch` in the project while online\n"
            ),
        )
    }

    /// An artifact `what` has no published hash sluis could check it against,
    /// so it isn't served at all.
    #[mvl::total]
    pub fn unverifiable(prefix: &str, what: &str) -> Refusal {
        Refusal::new(
            Reason::Integrity,
            format!(
                "{prefix}: {what} has no published hash to verify it against; refused, nothing stored\n"
            ),
        )
    }

    /// The requested path isn't served by any registry sluis knows.
    #[mvl::total]
    pub fn not_found(message: String) -> Refusal {
        Refusal::new(Reason::NotFound, message)
    }

    /// The request's inter-layer protocol version doesn't match this layer's.
    #[mvl::total]
    pub fn protocol_version_mismatch(message: String) -> Refusal {
        Refusal::new(Reason::ProtocolVersionMismatch, message)
    }

    /// `what` is kept but not served: `state` is quarantined, recalled or
    /// blocked, for `reason`.
    #[mvl::total]
    pub fn withheld(prefix: &str, what: &str, state: &str, reason: &str) -> Refusal {
        Refusal::new(
            Reason::Withheld,
            format!(
                "{prefix}: {what} is {state} and is not served: {reason}. It stays in the mirror; ask whoever runs this sluis server about it.\n"
            ),
        )
    }

    /// A method other than `GET` on the data plane (ADR-0008).
    #[mvl::total]
    pub fn method_not_allowed(message: String) -> Refusal {
        Refusal::new(Reason::MethodNotAllowed, message)
    }

    /// The response a package manager sees for this refusal, as plain text.
    #[mvl::total]
    pub fn into_response(self) -> Response {
        text(
            self.reason.status(),
            self.reason.reason_phrase(),
            &self.message,
        )
    }

    /// The response `registry`'s client sees for this refusal. Cargo's
    /// sparse-index client shows a plain-text error body verbatim, but npm's
    /// registry client only extracts a message from a JSON body (matching
    /// real npm registries), so npm gets `{"error": "..."}` instead.
    #[mvl::total]
    pub fn into_response_for(self, registry: Option<Registry>) -> Response {
        match registry {
            Some(Registry::Npm) => json_error(
                self.reason.status(),
                self.reason.reason_phrase(),
                &self.message,
            ),
            // uv and pip show a plain-text body as cargo does.
            Some(Registry::Cargo | Registry::Pypi | Registry::Go) | None => self.into_response(),
        }
    }
}

/// The most of a refusal's message a log line carries.
const MAX_LOGGED_CHARS: usize = 200;

/// Why sluis refused, for the request log (#224): the first line of a
/// refusal sluis wrote itself (plain text, or npm's `{"error": ...}`), with
/// control characters dropped and the length capped. `None` for a success,
/// and for a registry's own body passed through: only messages that start
/// with `sluis` are logged, so a registry can't write the log.
#[mvl::partial]
pub fn logged_reason(response: &Response) -> Option<String> {
    if response.status < 400 {
        return None;
    }
    let body = String::from_utf8_lossy(&response.body);
    let json = response
        .header("content-type")
        .is_some_and(|t| t.starts_with("application/json"));
    let message = if json {
        crate::json::parse(body.as_bytes())
            .ok()?
            .get("error")?
            .as_str()?
            .to_string()
    } else {
        body.into_owned()
    };
    let line = message.lines().next()?;
    if !line.starts_with("sluis") {
        return None;
    }
    let clean: String = line
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_LOGGED_CHARS)
        .collect();
    Some(clean)
}

/// A `{"error": "..."}` body, npm-registry style, for `message` with control
/// characters and quotes escaped so the result is always valid JSON.
#[mvl::total]
fn json_error(status: u16, reason: &str, message: &str) -> Response {
    let mut body = String::from("{\"error\":\"");
    for c in message.trim_end().chars() {
        match c {
            '"' => body.push_str("\\\""),
            '\\' => body.push_str("\\\\"),
            '\n' => body.push_str("\\n"),
            '\r' => body.push_str("\\r"),
            '\t' => body.push_str("\\t"),
            c if (c as u32) < 0x20 => body.push_str(&format!("\\u{:04x}", c as u32)),
            c => body.push(c),
        }
    }
    body.push_str("\"}");
    Response {
        status,
        reason: reason.to_string(),
        headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        body: body.into_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[mvl::total]
    fn each_reason_gets_its_status() {
        assert_eq!(Reason::Unreachable.status(), 502);
        assert_eq!(Reason::Timeout.status(), 502);
        assert_eq!(Reason::UpstreamError.status(), 502);
        assert_eq!(Reason::Integrity.status(), 502);
        assert_eq!(Reason::Offline.status(), 503);
        assert_eq!(Reason::Unauthorized.status(), 401);
        assert_eq!(Reason::NotFound.status(), 404);
        assert_eq!(Reason::ProtocolVersionMismatch.status(), 400);
        assert_eq!(Reason::MethodNotAllowed.status(), 405);
    }

    #[test]
    #[mvl::total]
    fn unreachable_explains_each_fetch_error() {
        let cases = [
            (
                FetchError::Timeout,
                Reason::Timeout,
                "didn't answer in time",
            ),
            (
                FetchError::Resolve("nxdomain".to_string()),
                Reason::Unreachable,
                "name didn't resolve (nxdomain)",
            ),
            (
                FetchError::Connect("refused".to_string()),
                Reason::Unreachable,
                "connection failed (refused)",
            ),
            (
                FetchError::Tls("bad cert".to_string()),
                Reason::Unreachable,
                "TLS failed (bad cert)",
            ),
            (
                FetchError::Io("reset".to_string()),
                Reason::Unreachable,
                "exchange failed (reset)",
            ),
        ];
        for (error, reason, why) in cases {
            let refusal = Refusal::unreachable(
                "sluis upstream",
                "the cargo registry",
                "https://index.crates.io",
                &error,
            );
            assert_eq!(refusal.reason, reason);
            assert!(
                refusal.message.contains(why),
                "message {:?} should contain {why:?}",
                refusal.message
            );
            assert!(
                refusal
                    .message
                    .contains("the cargo registry at https://index.crates.io is unreachable")
            );
        }
    }

    #[test]
    #[mvl::total]
    fn not_found_carries_its_message() {
        let refusal =
            Refusal::not_found("sluis: /pypi/simple is not a registry path\n".to_string());
        assert_eq!(refusal.reason, Reason::NotFound);
        let response = refusal.into_response();
        assert_eq!(response.status, 404);
        assert!(String::from_utf8_lossy(&response.body).contains("/pypi/simple"));
    }

    #[test]
    #[mvl::total]
    fn protocol_version_mismatch_carries_its_message() {
        let refusal =
            Refusal::protocol_version_mismatch("sluis: protocol version mismatch\n".to_string());
        assert_eq!(refusal.reason, Reason::ProtocolVersionMismatch);
        let response = refusal.into_response();
        assert_eq!(response.status, 400);
        assert!(String::from_utf8_lossy(&response.body).contains("protocol version mismatch"));
    }

    #[test]
    #[mvl::total]
    fn cargo_gets_plain_text_and_npm_gets_json() {
        let refusal = || {
            Refusal::unreachable(
                "sluis upstream",
                "the npm registry",
                "https://registry.npmjs.org",
                &FetchError::Timeout,
            )
        };
        let cargo_response = refusal().into_response_for(Some(Registry::Cargo));
        assert_eq!(
            cargo_response.header("content-type"),
            Some("text/plain; charset=utf-8")
        );
        assert!(String::from_utf8_lossy(&cargo_response.body).contains("didn't answer in time"));

        let npm_response = refusal().into_response_for(Some(Registry::Npm));
        assert_eq!(npm_response.status, 502);
        assert_eq!(
            npm_response.header("content-type"),
            Some("application/json")
        );
        let body = String::from_utf8_lossy(&npm_response.body);
        assert!(body.starts_with("{\"error\":\""));
        assert!(body.contains("didn't answer in time"));

        let unknown_response = refusal().into_response_for(None);
        assert_eq!(
            unknown_response.header("content-type"),
            Some("text/plain; charset=utf-8")
        );
    }

    #[test]
    #[mvl::total]
    fn method_not_allowed_carries_its_message() {
        let refusal = Refusal::method_not_allowed(
            "sluis: POST is not served here; the data plane only answers GET\n".to_string(),
        );
        assert_eq!(refusal.reason, Reason::MethodNotAllowed);
        let response = refusal.into_response();
        assert_eq!(response.status, 405);
        assert!(String::from_utf8_lossy(&response.body).contains("only answers GET"));
    }
}
