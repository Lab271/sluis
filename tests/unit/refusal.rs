//! Refusals that explain (E1-S7): every reason gets a status and a
//! human-readable message a package manager can show the developer.

use sluis_core::http::client::FetchError;
use sluis_core::refusal::{Reason, Refusal};
use sluis_core::registry::Registry;

fn body(refusal: Refusal) -> (u16, String) {
    let response = refusal.into_response();
    (
        response.status,
        String::from_utf8_lossy(&response.body).to_string(),
    )
}

#[test]
fn unreachable_explains_resolve_failure() {
    let refusal = Refusal::unreachable(
        "sluis upstream",
        "the cargo registry",
        "https://index.crates.io",
        &FetchError::Resolve("nxdomain".to_string()),
    );
    assert_eq!(refusal.reason, Reason::Unreachable);
    let (status, message) = body(refusal);
    assert_eq!(status, 502);
    assert!(message.contains("the cargo registry at https://index.crates.io is unreachable"));
    assert!(message.contains("name didn't resolve (nxdomain)"));
}

#[test]
fn unreachable_explains_connect_failure() {
    let (status, message) = body(Refusal::unreachable(
        "sluis gate",
        "the upstream layer",
        "127.0.0.1:9",
        &FetchError::Connect("connection refused".to_string()),
    ));
    assert_eq!(status, 502);
    assert!(message.contains("connection failed (connection refused)"));
}

#[test]
fn unreachable_explains_tls_failure() {
    let (status, message) = body(Refusal::unreachable(
        "sluis upstream",
        "the npm registry",
        "https://registry.npmjs.org",
        &FetchError::Tls("certificate expired".to_string()),
    ));
    assert_eq!(status, 502);
    assert!(message.contains("TLS failed (certificate expired)"));
}

#[test]
fn unreachable_explains_io_failure() {
    let (status, message) = body(Refusal::unreachable(
        "sluis",
        "the gate",
        "127.0.0.1:7270",
        &FetchError::Io("connection reset".to_string()),
    ));
    assert_eq!(status, 502);
    assert!(message.contains("the exchange failed (connection reset)"));
}

#[test]
fn unreachable_explains_timeout_as_its_own_reason() {
    let refusal = Refusal::unreachable(
        "sluis upstream",
        "the cargo registry",
        "https://index.crates.io",
        &FetchError::Timeout,
    );
    assert_eq!(refusal.reason, Reason::Timeout);
    let (status, message) = body(refusal);
    assert_eq!(status, 502);
    assert!(message.contains("didn't answer in time"));
}

#[test]
fn npm_gets_a_json_error_body_cargo_gets_plain_text() {
    let refusal = || {
        Refusal::unreachable(
            "sluis upstream",
            "the npm registry",
            "https://registry.npmjs.org",
            &FetchError::Timeout,
        )
    };

    let npm_response = refusal().into_response_for(Some(Registry::Npm));
    assert_eq!(npm_response.status, 502);
    assert_eq!(
        npm_response.header("content-type"),
        Some("application/json")
    );
    let npm_body = String::from_utf8_lossy(&npm_response.body);
    assert!(npm_body.contains("\"error\""));
    assert!(npm_body.contains("didn't answer in time"));

    let cargo_response = refusal().into_response_for(Some(Registry::Cargo));
    assert_eq!(
        cargo_response.header("content-type"),
        Some("text/plain; charset=utf-8")
    );
}

#[test]
fn not_found_carries_its_own_message() {
    let (status, message) = body(Refusal::not_found(
        "sluis: /pypi/simple is not a registry path; sluis serves /cargo/ and /npm/\n".to_string(),
    ));
    assert_eq!(status, 404);
    assert!(message.contains("/pypi/simple"));
}

#[test]
fn protocol_version_mismatch_carries_its_own_message() {
    let (status, message) = body(Refusal::protocol_version_mismatch(
        "sluis: protocol version mismatch: this layer speaks Sluis-Protocol: 1, the request says 99; upgrade the older side\n".to_string(),
    ));
    assert_eq!(status, 400);
    assert!(message.contains("protocol version mismatch"));
}

#[test]
fn method_not_allowed_carries_its_own_message() {
    let (status, message) = body(Refusal::method_not_allowed(
        "sluis: POST is not served here; the data plane only answers GET\n".to_string(),
    ));
    assert_eq!(status, 405);
    assert!(message.contains("only answers GET"));
}

/// The request log names why sluis refused (#224), and only sluis's own
/// words: a registry's body passed through is never logged.
#[test]
fn the_log_carries_sluis_refusals_only() {
    use sluis_core::http::response::Response;
    use sluis_core::refusal::logged_reason;
    let unreachable = Refusal::unreachable(
        "sluis",
        "the gate",
        "127.0.0.1:7272",
        &FetchError::Connect("Connection refused".to_string()),
    );
    let cargo = unreachable.clone().into_response();
    assert_eq!(
        logged_reason(&cargo).as_deref(),
        Some(
            "sluis: the gate at 127.0.0.1:7272 is unreachable: the connection failed (Connection refused)"
        )
    );
    // npm gets the same refusal as JSON.
    let npm = unreachable.into_response_for(Some(Registry::Npm));
    assert_eq!(logged_reason(&npm), logged_reason(&cargo));

    let response = |status: u16, kind: &str, body: &str| Response {
        status,
        reason: String::new(),
        headers: vec![("Content-Type".to_string(), kind.to_string())],
        body: body.as_bytes().to_vec(),
    };
    // A registry's 404, plain or JSON, and a success: nothing.
    assert_eq!(
        logged_reason(&response(404, "text/plain", "Not Found\n")),
        None
    );
    assert_eq!(
        logged_reason(&response(
            404,
            "application/json",
            r#"{"error":"Not found"}"#
        )),
        None
    );
    assert_eq!(
        logged_reason(&response(200, "text/plain", "sluis: fine")),
        None
    );
    // One line, no control characters, capped.
    let hostile = format!("sluis: a\x1b[31m\rb\nsecond line {}", "x".repeat(500));
    assert_eq!(
        logged_reason(&response(502, "text/plain", &hostile)).as_deref(),
        Some("sluis: a[31mb")
    );
    let long = format!("sluis: {}", "y".repeat(500));
    assert_eq!(
        logged_reason(&response(502, "text/plain", &long)).map(|l| l.chars().count()),
        Some(200)
    );
}
