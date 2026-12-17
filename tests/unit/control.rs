//! The control plane's routes (E3-S3), who a request came from, the
//! request-body reader and the data plane's last step, without sockets.

use sluis_core::control::{ControlPlane, RELOAD_PATH};
use sluis_core::http::Limits;
use sluis_core::http::request::{BodyError, RequestHead, read_request_body};
use sluis_core::http::response::Response;
use sluis_core::http::server::{Peer, Request};
use sluis_core::protocol::{PROTOCOL_HEADER, harden_data_plane, require_read};
use std::io::Cursor;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn head(method: &str, path: &str, headers: &[(&str, &str)]) -> RequestHead {
    RequestHead {
        method: method.to_string(),
        path: path.to_string(),
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    }
}

fn call(plane: &ControlPlane, method: &str, path: &str) -> u16 {
    plane
        .handle(Request {
            head: head(method, path, &[(PROTOCOL_HEADER, "1")]),
            body: Vec::new(),
            peer: Peer::default(),
        })
        .status
}

#[test]
fn only_switched_on_endpoints_exist() {
    let plane = ControlPlane::new();
    // Downstreams upload nothing any more (ADR-0023): the old audit-log
    // endpoint is gone, and reload exists only once switched on.
    for path in [
        "/control/v1/audit-log",
        RELOAD_PATH,
        "/",
        "/control/v1/other",
    ] {
        assert_eq!(call(&plane, "POST", path), 404, "{path}");
    }
}

#[test]
fn peers_are_named_by_certificate_never_by_address() {
    let addr: std::net::SocketAddr = ok("10.0.0.7:5555".parse());
    let by_address = Peer {
        addr: Some(addr),
        ..Peer::default()
    };
    assert_eq!(by_address.subject(), None);
    assert_eq!(by_address.identity().kind(), "anonymous");
    let by_certificate = Peer {
        addr: Some(addr),
        client: Some(sluis_core::identity::ClientCert {
            fingerprint: "ab".repeat(32),
            name: Some("alice".to_string()),
            ..Default::default()
        }),
        enrolment_id: None,
    };
    assert_eq!(by_certificate.subject(), Some("alice"));
    assert_eq!(by_certificate.identity().kind(), "machine");
    for peer in [by_address, by_certificate] {
        let row = sluis_core::json::Value::Object(peer.identity().fields()).to_json();
        assert!(!row.contains("10.0.0.7"), "{row}");
    }
}

#[test]
fn request_bodies_are_read_by_content_length_within_the_limit() {
    let limits = Limits {
        max_body_bytes: 8,
        ..Limits::standard()
    };
    let post = |headers: &[(&str, &str)], data: &[u8]| {
        read_request_body(
            &mut Cursor::new(data.to_vec()),
            &head("POST", "/x", headers),
            &limits,
        )
    };
    assert_eq!(ok(post(&[("Content-Length", "3")], b"abcdef")), b"abc");
    assert_eq!(ok(post(&[("Content-Length", "0")], b"")), b"");
    assert_eq!(post(&[], b"abc"), Err(BodyError::LengthRequired));
    assert_eq!(
        post(&[("Content-Length", "9")], b"123456789"),
        Err(BodyError::TooLarge)
    );
    assert!(matches!(
        post(&[("Content-Length", "x")], b""),
        Err(BodyError::BadLength(_))
    ));
    assert_eq!(
        post(&[("Transfer-Encoding", "chunked")], b""),
        Err(BodyError::ChunkedUnsupported)
    );
    assert!(matches!(
        post(&[("Content-Length", "5")], b"ab"),
        Err(BodyError::Io(_))
    ));
    let get = head("GET", "/x", &[]);
    assert_eq!(
        ok(read_request_body(
            &mut Cursor::new(Vec::new()),
            &get,
            &limits
        )),
        b""
    );
}

#[test]
fn the_data_plane_answers_get_and_head_only() {
    for method in ["GET", "HEAD"] {
        assert!(require_read(&head(method, "/npm/ms", &[])).is_ok());
    }
    for method in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "get"] {
        let Err(refusal) = require_read(&head(method, "/npm/ms", &[])) else {
            unreachable!("{method} should be refused");
        };
        assert_eq!(refusal.status, 405);
    }
}

#[test]
fn the_data_plane_drops_cookies_and_relabels_html() {
    let response = |content_type: &str| Response {
        status: 200,
        reason: "OK".to_string(),
        headers: vec![
            ("Content-Type".to_string(), content_type.to_string()),
            ("Set-Cookie".to_string(), "a=b".to_string()),
            ("ETag".to_string(), "\"x\"".to_string()),
        ],
        body: b"<html>".to_vec(),
    };
    for html in [
        "text/html",
        "TEXT/HTML; charset=utf-8",
        "application/xhtml+xml",
    ] {
        let hardened = harden_data_plane(response(html));
        assert_eq!(hardened.header("set-cookie"), None);
        assert_eq!(
            hardened.header("content-type"),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(hardened.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(hardened.header("etag"), Some("\"x\""));
    }
    let json = harden_data_plane(response("application/json"));
    assert_eq!(json.header("content-type"), Some("application/json"));
}
