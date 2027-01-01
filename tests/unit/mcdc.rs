//! MC/DC vectors for the multi-leaf decisions in `tests/mcdc/obligations.json`
//! (ADR-0011). Each test is tagged `mcdc__<obligation-id>__v<N>`; `make
//! test-mcdc` matches these tags against `cargo-mvl-mcdc harvest`'s output.
//! Single-leaf branches and compiler-void `match` arms aren't gated, so they
//! have no tagged tests here.

use sluis_core::downstream::Downstream;
use sluis_core::gate::{SERVED_TTL_SECS, ServedUsers, cached_users};
use sluis_core::hash::{HashError, Sha256, Sha512};
use sluis_core::http::Limits;
use sluis_core::http::chunked::decode_chunked;
use sluis_core::http::request::{HeadError, parse_request_head, read_request_head};
use sluis_core::http::tls::subject_common_name;
use sluis_core::json::{self, JsonError, Value};
use sluis_core::protocol::LayerAddr;
use sluis_core::setup::{Edit, revert_ini_key, set_ini_key};
use sluis_core::upstream::Origin;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::io::{BufReader, Cursor};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn err<T, E>(r: Result<T, E>) -> E {
    match r {
        Ok(_) => unreachable!("expected an error"),
        Err(e) => e,
    }
}

// == downstream_respond_dfc292ea: the Host check ==============================

fn closed_port() -> LayerAddr {
    let port = ok(ok(TcpListener::bind("127.0.0.1:0")).local_addr()).port();
    LayerAddr {
        host: "127.0.0.1".to_string(),
        port,
    }
}

fn public() -> LayerAddr {
    LayerAddr {
        host: "127.0.0.1".to_string(),
        port: 7271,
    }
}

fn get(path: &str) -> sluis_core::http::request::RequestHead {
    sluis_core::http::request::RequestHead::get(path)
}

/// `request` as a package manager on this machine sends it: to the proxy
/// on loopback.
fn local(
    mut request: sluis_core::http::request::RequestHead,
) -> sluis_core::http::request::RequestHead {
    request
        .headers
        .push(("Host".to_string(), "127.0.0.1".to_string()));
    request
}

/// `request` with `Host` set to `host`: what a rebinding attack sends.
fn from(
    host: &str,
    mut request: sluis_core::http::request::RequestHead,
) -> sluis_core::http::request::RequestHead {
    request.headers.push(("Host".to_string(), host.to_string()));
    request
}

/// A request with an empty body, from `host`.
fn sent(
    host: &str,
    head: sluis_core::http::request::RequestHead,
) -> sluis_core::http::server::Request {
    sluis_core::http::server::Request {
        head: from(host, head),
        body: Vec::new(),
        peer: Default::default(),
    }
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__downstream_respond_dfc292ea__v1_loopback_host() {
    let r = Downstream::in_front_of(closed_port(), public(), Limits::standard())
        .handle(local(get("/cargo/index/config.json")));
    assert_eq!(r.status, 200);
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__downstream_respond_dfc292ea__v2_foreign_host() {
    let r = Downstream::in_front_of(closed_port(), public(), Limits::standard())
        .handle(from("attacker.example", get("/cargo/index/config.json")));
    assert_eq!(r.status, 421, "refused before anything else");
}

// == downstream_respond_12259b4c: registry == Cargo && route(rest) == Config ==

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__downstream_respond_12259b4c__v1_cargo_and_config() {
    let r = Downstream::in_front_of(closed_port(), public(), Limits::standard())
        .handle(local(get("/cargo/index/config.json")));
    assert_eq!(r.status, 200);
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__downstream_respond_12259b4c__v2_cargo_but_not_config() {
    let r = Downstream::in_front_of(closed_port(), public(), Limits::standard())
        .handle(local(get("/cargo/index/it/oa/itoa")));
    assert_eq!(r.status, 502, "falls through to the (unreachable) gate");
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__downstream_respond_12259b4c__v3_not_cargo() {
    let r = Downstream::in_front_of(closed_port(), public(), Limits::standard())
        .handle(local(get("/npm/ms")));
    assert_eq!(r.status, 502, "falls through to the (unreachable) gate");
}

// == downstream_handle_request_18403573: the Host check before npm audit =====

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__downstream_handle_request_18403573__v1_loopback_host() {
    let mut head = get("/npm/-/npm/v1/security/advisories/bulk");
    head.method = "POST".to_string();
    let r = Downstream::in_front_of(closed_port(), public(), Limits::standard())
        .handle_request(sent("127.0.0.1", head));
    assert_eq!(r.status, 400, "falls through to npm audit's own checks");
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__downstream_handle_request_18403573__v2_foreign_host() {
    let mut head = get("/npm/-/npm/v1/security/advisories/bulk");
    head.method = "POST".to_string();
    let r = Downstream::in_front_of(closed_port(), public(), Limits::standard())
        .handle_request(sent("attacker.example", head));
    assert_eq!(r.status, 421, "refused before anything else");
}

// == downstream_git_18403573: the Host check before a git fetch ==============

const GIT_REFS: &str = "/git/github.com/o/r/info/refs?service=git-upload-pack";

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__downstream_git_18403573__v1_loopback_host() {
    let r = Downstream::in_front_of(closed_port(), public(), Limits::standard())
        .handle_request(sent("127.0.0.1", get(GIT_REFS)));
    assert_eq!(r.status, 502, "falls through to the (unreachable) gate");
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__downstream_git_18403573__v2_foreign_host() {
    let r = Downstream::in_front_of(closed_port(), public(), Limits::standard())
        .handle_request(sent("attacker.example", get(GIT_REFS)));
    assert_eq!(r.status, 421, "refused before anything else");
}

// == http_chunked_skip_trailers_ec7a73bd: eof || trailer is empty ============

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_chunked_skip_trailers_ec7a73bd__v1_eof_before_trailers_end() {
    let mut reader = BufReader::new(Cursor::new(b"0\r\n".as_slice()));
    let body = ok(decode_chunked(&mut reader, 1024));
    assert!(body.is_empty());
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_chunked_skip_trailers_ec7a73bd__v2_trailers_end_immediately() {
    let mut reader = BufReader::new(Cursor::new(b"0\r\n\r\n".as_slice()));
    let body = ok(decode_chunked(&mut reader, 1024));
    assert!(body.is_empty());
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_chunked_skip_trailers_ec7a73bd__v3_a_trailer_line_then_the_end() {
    let mut reader = BufReader::new(Cursor::new(b"0\r\nX-Trailer: foo\r\n\r\n".as_slice()));
    let body = ok(decode_chunked(&mut reader, 1024));
    assert!(body.is_empty());
}

// == http_request_parse_request_head_24e1813d: trailing garbage || bad version =

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_request_parse_request_head_24e1813d__v1_trailing_garbage() {
    let e = err(parse_request_head(
        "GET / HTTP/1.1 extra",
        &Limits::standard(),
    ));
    assert!(matches!(e, HeadError::UnsupportedRequestLine(_)));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_request_parse_request_head_24e1813d__v2_unsupported_version() {
    let e = err(parse_request_head("GET / FTP/2.0", &Limits::standard()));
    assert!(matches!(e, HeadError::UnsupportedRequestLine(_)));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_request_parse_request_head_24e1813d__v3_http_1_1_is_accepted() {
    let r = ok(parse_request_head("GET / HTTP/1.1", &Limits::standard()));
    assert_eq!(r.path, "/");
}

// == http_request_parse_request_head_a9cae84d: empty name || not all token chars =

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_request_parse_request_head_a9cae84d__v1_empty_header_name() {
    let e = err(parse_request_head(
        "GET / HTTP/1.1\r\n: value",
        &Limits::standard(),
    ));
    assert!(matches!(e, HeadError::MalformedHeader(_)));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_request_parse_request_head_a9cae84d__v2_invalid_char_in_name() {
    let e = err(parse_request_head(
        "GET / HTTP/1.1\r\nBad Name: value",
        &Limits::standard(),
    ));
    assert!(matches!(e, HeadError::MalformedHeader(_)));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_request_parse_request_head_a9cae84d__v3_valid_header_name() {
    let r = ok(parse_request_head(
        "GET / HTTP/1.1\r\nHost: h",
        &Limits::standard(),
    ));
    assert_eq!(r.header("host"), Some("h"));
}

// == http_request_reject_smuggling_9ef0b4b3: has_transfer_encoding || content_lengths.any(...) =

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_request_reject_smuggling_9ef0b4b3__v1_content_length_and_transfer_encoding() {
    let e = err(parse_request_head(
        "GET / HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked",
        &Limits::standard(),
    ));
    assert_eq!(e, HeadError::Smuggling);
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_request_reject_smuggling_9ef0b4b3__v2_duplicate_differing_content_length() {
    let e = err(parse_request_head(
        "GET / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6",
        &Limits::standard(),
    ));
    assert_eq!(e, HeadError::Smuggling);
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_request_reject_smuggling_9ef0b4b3__v3_a_single_content_length_is_accepted() {
    let r = ok(parse_request_head(
        "GET / HTTP/1.1\r\nContent-Length: 5",
        &Limits::standard(),
    ));
    assert_eq!(r.header("content-length"), Some("5"));
}

// == http_request_read_request_head_74a25cd7: line == "\r\n" || line == "\n" ==

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_request_read_request_head_74a25cd7__v1_crlf_blank_line() {
    let mut reader = Cursor::new(b"GET / HTTP/1.1\r\n\r\n".as_slice());
    let head = ok(read_request_head(&mut reader, &Limits::standard()));
    assert_eq!(head, "GET / HTTP/1.1");
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_request_read_request_head_74a25cd7__v2_lf_only_blank_line() {
    let mut reader = Cursor::new(b"GET / HTTP/1.1\r\n\n".as_slice());
    let head = ok(read_request_head(&mut reader, &Limits::standard()));
    assert_eq!(head, "GET / HTTP/1.1");
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_request_read_request_head_74a25cd7__v3_a_header_line_then_the_end() {
    let mut reader = Cursor::new(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n".as_slice());
    let head = ok(read_request_head(&mut reader, &Limits::standard()));
    assert_eq!(head, "GET / HTTP/1.1\r\nHost: h");
}

// == json_parse_value_bbd17e23: *c == '-' || c.is_ascii_digit() ==============

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__json_parse_value_bbd17e23__v1_leading_minus() {
    assert_eq!(ok(json::parse(b"-5")), Value::Number(-5.0));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__json_parse_value_bbd17e23__v2_a_digit() {
    assert_eq!(ok(json::parse(b"5")), Value::Number(5.0));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__json_parse_value_bbd17e23__v3_neither() {
    assert_eq!(err(json::parse(b"?")), JsonError::UnexpectedChar('?'));
}

// == setup_key_name_af693318: empty || starts_with('#') || starts_with('[') =

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__setup_key_name_af693318__v1_blank_line_is_skipped() {
    let (_, edit) = set_ini_key("\nkey=old\n", "key", "new");
    assert_eq!(edit.previous.as_deref(), Some("key=old"));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__setup_key_name_af693318__v2_comment_line_is_skipped() {
    let (_, edit) = set_ini_key("# comment\nkey=old\n", "key", "new");
    assert_eq!(edit.previous.as_deref(), Some("key=old"));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__setup_key_name_af693318__v3_table_header_is_skipped() {
    let (_, edit) = set_ini_key("[header]\nkey=old\n", "key", "new");
    assert_eq!(edit.previous.as_deref(), Some("key=old"));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__setup_key_name_af693318__v4_a_plain_key_line_matches() {
    let (_, edit) = set_ini_key("key=old\n", "key", "new");
    assert_eq!(edit.previous.as_deref(), Some("key=old"));
}

// == setup_join_d37b0333: !out.is_empty() && trailing ========================

fn edit(previous: Option<&str>, had_trailing_newline: bool) -> Edit {
    Edit {
        table: None,
        created_table: false,
        key: "key".to_string(),
        previous: previous.map(str::to_string),
        had_trailing_newline,
    }
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__setup_join_d37b0333__v1_non_empty_and_trailing() {
    let out = revert_ini_key("key=old\n", &edit(Some("key=old"), true));
    assert_eq!(out, "key=old\n");
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__setup_join_d37b0333__v2_non_empty_but_not_trailing() {
    let out = revert_ini_key("key=old\n", &edit(Some("key=old"), false));
    assert_eq!(out, "key=old");
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__setup_join_d37b0333__v3_empty_short_circuits() {
    let out = revert_ini_key("", &edit(None, true));
    assert_eq!(out, "");
}

// == upstream_parse_ec753646: rest.is_empty() || rest.contains('/') =========

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__upstream_parse_ec753646__v1_empty_host() {
    assert!(Origin::parse("https://").is_err());
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__upstream_parse_ec753646__v2_a_path_after_the_host() {
    assert!(Origin::parse("https://x/path").is_err());
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__upstream_parse_ec753646__v3_a_bare_host_is_accepted() {
    assert!(Origin::parse("https://example.com").is_ok());
}

// == hash_from_hex_5729630d: len == 64 && all hex digits ======================

const HEX64: &str = "baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd";

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__hash_from_hex_5729630d__v1_64_hex_digits() {
    assert_eq!(ok(Sha256::from_hex(HEX64)).hex(), HEX64);
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__hash_from_hex_5729630d__v2_wrong_length() {
    assert!(matches!(
        Sha256::from_hex("baf1"),
        Err(HashError::BadHex(_))
    ));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__hash_from_hex_5729630d__v3_64_chars_not_all_hex() {
    let not_hex = HEX64.replacen('b', "z", 1);
    assert_eq!(not_hex.len(), 64);
    assert!(matches!(
        Sha256::from_hex(&not_hex),
        Err(HashError::BadHex(_))
    ));
}

// == hash_from_integrity_dd43c962: len == 88 && all base64 ===================

const B64_88: &str =
    "6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==";

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__hash_from_integrity_dd43c962__v1_88_base64_chars() {
    let integrity = format!("sha512-{B64_88}");
    assert_eq!(
        ok(Sha512::from_integrity(&integrity)).integrity(),
        integrity
    );
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__hash_from_integrity_dd43c962__v2_wrong_length() {
    assert!(matches!(
        Sha512::from_integrity("sha512-6Flz"),
        Err(HashError::BadBase64(_))
    ));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__hash_from_integrity_dd43c962__v3_88_chars_not_all_base64() {
    let bad = B64_88.replacen('6', "!", 1);
    assert_eq!(bad.len(), 88);
    assert!(matches!(
        Sha512::from_integrity(&format!("sha512-{bad}")),
        Err(HashError::BadBase64(_))
    ));
}

// == guard_check_953c6e23: token presented ====================================

fn guarded(path: &str, auth: Option<&str>) -> Result<(), u16> {
    let token = "5e11755e11755e11755e11755e11755e11755e11755e11755e11755e11755e11";
    let mut headers = vec![("Host".to_string(), "127.0.0.1".to_string())];
    if let Some(a) = auth {
        headers.push(("Authorization".to_string(), a.replace("TOKEN", token)));
    }
    let request = sluis_core::http::request::RequestHead {
        method: "GET".to_string(),
        path: path.to_string(),
        headers,
    };
    sluis_core::guard::Guard::new(token.to_string())
        .check(&request, None)
        .map_err(|r| r.status)
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__guard_check_953c6e23__v1_the_token_is_presented() {
    assert_eq!(guarded("/npm/ms", Some("TOKEN")), Ok(()));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__guard_check_953c6e23__v2_no_token_is_presented() {
    assert_eq!(guarded("/npm/ms", None), Err(401));
}

// == guard_host_guard_8ca63712: more than one Host header ====================

fn hosts(hosts: &[&str]) -> Result<(), u16> {
    let request = sluis_core::http::request::RequestHead {
        method: "GET".to_string(),
        path: "/npm/ms".to_string(),
        headers: hosts
            .iter()
            .map(|h| ("Host".to_string(), h.to_string()))
            .collect(),
    };
    sluis_core::guard::check_host(&request).map_err(|r| r.status)
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__guard_host_guard_8ca63712__v1_two_host_headers() {
    assert_eq!(hosts(&["127.0.0.1", "attacker.example"]), Err(400));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__guard_host_guard_8ca63712__v2_one_host_header() {
    assert_eq!(hosts(&["127.0.0.1"]), Ok(()));
}

// == guard_host_guard_c0eb0e25: the Host names loopback ======================

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__guard_host_guard_c0eb0e25__v1_the_host_is_loopback() {
    assert_eq!(hosts(&["127.0.0.1:7271"]), Ok(()));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__guard_host_guard_c0eb0e25__v2_the_host_is_not_loopback() {
    assert_eq!(hosts(&["attacker.example"]), Err(421));
}

// == guard_redact_path_token_abb58a33: the segment is a stale token ==========

fn redacted(path: &str) -> String {
    sluis_core::guard::redact_path_token(sluis_core::http::request::RequestHead::get(path)).path
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__guard_redact_path_token_abb58a33__v1_a_stale_token_in_the_path() {
    assert_eq!(
        redacted(&format!(
            "/go/{}/a.io/m/@v/list",
            "5e11755e11755e11755e11755e11755e11755e11755e11755e11755e11755e11"
        )),
        "/go/stale-token/a.io/m/@v/list"
    );
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__guard_redact_path_token_abb58a33__v2_no_stale_token_in_the_path() {
    assert_eq!(redacted("/go/a.io/m/@v/list"), "/go/a.io/m/@v/list");
}

// == web_get_1ed69019: now >= s.taken && now - s.taken < CACHE_SECONDS ==

/// How many times a cache read its source, after a first reading at 100
/// and a second request at `then`.
fn reads_after(then: i64) -> u32 {
    use sluis_core::web::{Cache, Stats};
    use std::sync::{Arc, Mutex};
    let reads = Arc::new(Mutex::new(0u32));
    let counter = Arc::clone(&reads);
    let cache = Cache::over(move |now| {
        if let Ok(mut n) = counter.lock() {
            *n = n.saturating_add(1);
        }
        Stats {
            taken: now,
            ..Stats::default()
        }
    });
    cache.get(100);
    cache.get(then);
    reads.lock().map_or(0, |n| *n)
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_get_1ed69019__v1_a_young_reading_is_kept() {
    assert_eq!(reads_after(110), 1);
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_get_1ed69019__v2_an_old_reading_is_read_again() {
    assert_eq!(reads_after(100 + sluis_core::web::CACHE_SECONDS), 2);
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_get_1ed69019__v3_a_clock_gone_backwards_is_read_again() {
    assert_eq!(reads_after(10), 2);
}

// == http_tls_der_element_7bcec6d5: count == 0 || count > 4 ===================
// A DER long-form length takes `count` bytes: none (indefinite, not DER) or
// more than four is refused before anything is read.

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_tls_der_element_7bcec6d5__v1_a_certificate_with_long_lengths_is_read() {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mtls/client.pem");
    let der = ok(CertificateDer::from_pem_file(path));
    assert_eq!(subject_common_name(der.as_ref()).as_deref(), Some("client"));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_tls_der_element_7bcec6d5__v2_a_length_of_no_bytes_is_refused() {
    assert_eq!(subject_common_name(&[0x30, 0x80, 0x30, 0x00]), None);
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__http_tls_der_element_7bcec6d5__v3_a_length_of_five_bytes_is_refused() {
    assert_eq!(
        subject_common_name(&[0x30, 0x85, 0, 0, 0, 0, 2, 0x30, 0x00]),
        None
    );
}

// == review_encode_b8135214: byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) ==

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__review_encode_b8135214__v1_alphanumeric_is_kept() {
    assert_eq!(sluis_core::review::encode("a7"), "a7");
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__review_encode_b8135214__v2_an_unreserved_mark_is_kept() {
    assert_eq!(sluis_core::review::encode("-._~"), "-._~");
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__review_encode_b8135214__v3_anything_else_is_percent_encoded() {
    assert_eq!(sluis_core::review::encode(" :"), "%20%3A");
}

// == review_text_64d7e0f3: level == "FAIL" || !quiet ==

fn review_line(fails: bool, rule: &str, level: &str) -> Value {
    let doc = format!(
        r#"{{"components":[{{"purl":"pkg:cargo/a@1","findings":[{{"rule":"{rule}","fails":{fails},"level":"{level}","detail":"d"}}]}}],"summary":{{}}}}"#
    );
    ok(json::parse(doc.as_bytes()))
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__review_text_64d7e0f3__v1_a_quiet_report_hides_a_non_failure() {
    let text = sluis_core::review::text(&review_line(false, "allowed", "info"), true);
    assert!(!text.contains("info "), "{text}");
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__review_text_64d7e0f3__v2_a_loud_report_shows_a_non_failure() {
    let text = sluis_core::review::text(&review_line(false, "allowed", "info"), false);
    assert!(text.contains("info pkg:cargo/a@1 allowed: d"), "{text}");
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__review_text_64d7e0f3__v3_a_quiet_report_still_shows_a_failure() {
    let text = sluis_core::review::text(&review_line(true, "unlisted", "fail"), true);
    assert!(text.contains("FAIL pkg:cargo/a@1 unlisted: d"), "{text}");
}

// == gate_cached_users_c81ef268: a cache entry that is present and younger than the TTL ==

fn one_user() -> Arc<ServedUsers> {
    let mut users = HashMap::new();
    users.insert(
        "pkg:npm/ms@2.1.3".to_string(),
        HashSet::from(["client".to_string()]),
    );
    Arc::new(users)
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__gate_cached_users_c81ef268__v1_a_fresh_entry_is_kept() {
    let cached = one_user();
    let held = Mutex::new(Some((100, Arc::clone(&cached))));
    let loads = Cell::new(0);
    let kept = cached_users(&held, 100 + SERVED_TTL_SECS - 1, || {
        loads.set(loads.get() + 1);
        Arc::new(ServedUsers::new())
    });
    assert_eq!(loads.get(), 0);
    assert!(Arc::ptr_eq(&kept, &cached));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__gate_cached_users_c81ef268__v2_a_stale_entry_is_reloaded() {
    let held = Mutex::new(Some((100, one_user())));
    let loads = Cell::new(0);
    let fresh = cached_users(&held, 100 + SERVED_TTL_SECS, || {
        loads.set(loads.get() + 1);
        Arc::new(ServedUsers::new())
    });
    assert_eq!(loads.get(), 1);
    assert!(fresh.is_empty());
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__gate_cached_users_c81ef268__v3_no_entry_is_loaded() {
    let held = Mutex::new(None);
    let loads = Cell::new(0);
    let first = cached_users(&held, 100, || {
        loads.set(loads.get() + 1);
        one_user()
    });
    assert_eq!((loads.get(), first.len()), (1, 1));
}

/// A graph whose component `i` depends on `edges[i]`.
fn weighed(edges: &[&[usize]]) -> sluis_core::mcp::graph::Graph {
    use sluis_core::mcp::graph::{Component, Graph};
    Graph {
        components: edges
            .iter()
            .enumerate()
            .map(|(i, deps)| Component {
                registry: sluis_core::registry::Registry::Cargo,
                name: format!("c{i}"),
                version: "1.0.0".to_string(),
                non_registry: false,
                direct: false,
                deps: deps.to_vec(),
            })
            .collect(),
        complete: true,
    }
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__mcp_graph_transitive_fecf2f5a__v1_a_cycle_back_to_itself() {
    // 0 -> 1 -> 0: the way back to 0 is not counted.
    assert_eq!(weighed(&[&[1], &[0]]).transitive(0), 1);
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__mcp_graph_transitive_fecf2f5a__v2_a_component_reached_twice() {
    // 0 -> 1, 2 and both -> 3: 3 is counted once.
    assert_eq!(weighed(&[&[1, 2], &[3], &[3], &[]]).transitive(0), 3);
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__mcp_graph_transitive_fecf2f5a__v3_a_new_component() {
    assert_eq!(weighed(&[&[1], &[2], &[]]).transitive(0), 2);
}

// == policy git: normalize and git_name ==

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__policy_git_normalize_e95c56a4__v1_empty_host() {
    assert!(sluis_core::policy::git::normalize("https:///o/r").is_none());
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__policy_git_normalize_e95c56a4__v2_host_with_a_port() {
    assert!(sluis_core::policy::git::normalize("https://github.com:8443/o/r").is_none());
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__policy_git_normalize_e95c56a4__v3_a_plain_host() {
    assert!(sluis_core::policy::git::normalize("https://github.com/o/r").is_some());
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__policy_git_normalize_14316e00__v1_dotted_owner() {
    assert!(sluis_core::policy::git::normalize("https://github.com/.o/r").is_none());
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__policy_git_normalize_14316e00__v2_dotted_repo() {
    assert!(sluis_core::policy::git::normalize("https://github.com/o/.r").is_none());
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__policy_git_normalize_14316e00__v3_plain_names() {
    assert!(sluis_core::policy::git::normalize("https://github.com/o/r").is_some());
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__policy_git_name_0bb205bc__v1_a_slash_in_the_name() {
    assert!(sluis_core::policy::parse("[[allow_git]]\nowner = \"a/b\"\nreason = \"r\"\n").is_err());
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__policy_git_name_0bb205bc__v2_a_leading_dot() {
    assert!(sluis_core::policy::parse("[[allow_git]]\nowner = \".a\"\nreason = \"r\"\n").is_err());
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__policy_git_name_0bb205bc__v3_a_plain_name() {
    assert!(sluis_core::policy::parse("[[allow_git]]\nowner = \"a\"\nreason = \"r\"\n").is_ok());
}

// == mcp_advise_candidates_7b4b9c0a: risk > 0 || transitive >= 5 ============
// == mcp_advise_reasons_81ae40f8: let Some(k) = known && state is blocked/recalled ==

use super::mcp::{
    answer, call, cargo_lock, clean_proxy, field, list, project, small_blocked_proxy, with_proxy,
};

/// A proxy that holds `big` as released by the server (a known record,
/// no advisories): it has a record, but its risk is still zero.
fn big_released_proxy(path: &str) -> Result<Vec<u8>, String> {
    Ok(answer(path, |purl| {
        if purl.contains("/big@") {
            "{\"known\":{\"state\":\"released\",\"reason\":\"policy\",\"first_seen\":0,\"advisories_then\":[],\"files\":1},\"advisories_now\":[]}".to_string()
        } else {
            "{\"advisories_now\":[]}".to_string()
        }
    }))
}

/// The names of the components `regeneration_candidates` ranks.
fn candidate_names(path: &str, fetch: sluis_core::mcp::review::Fetch) -> Vec<String> {
    let dir = project(path, &[("Cargo.lock", cargo_lock())]);
    let (is_error, doc) = call(&with_proxy(&dir, fetch), "regeneration_candidates", "{}");
    assert!(!is_error);
    list(field(&doc, "candidates"))
        .iter()
        .filter_map(|c| field(c, "name").as_str().map(str::to_string))
        .collect()
}

/// The reasons `regeneration_candidates` gives for `name`, if it is ranked.
fn reasons_of(path: &str, fetch: sluis_core::mcp::review::Fetch, name: &str) -> Vec<String> {
    let dir = project(path, &[("Cargo.lock", cargo_lock())]);
    let (_, doc) = call(&with_proxy(&dir, fetch), "regeneration_candidates", "{}");
    list(field(&doc, "candidates"))
        .iter()
        .find(|c| field(c, "name").as_str() == Some(name))
        .map(|c| {
            list(field(c, "reasons"))
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__mcp_advise_candidates_7b4b9c0a__v1_risk_without_size() {
    // risk > 0 holds; the component pulls in fewer than five others.
    let names = candidate_names("mcdc-guard-v1", small_blocked_proxy);
    assert!(names.iter().any(|n| n == "small"));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__mcp_advise_candidates_7b4b9c0a__v2_no_risk_but_large() {
    // risk is zero; the component pulls in five others, so it is still ranked.
    let names = candidate_names("mcdc-guard-v2", clean_proxy);
    assert!(names.iter().any(|n| n == "big"));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__mcp_advise_candidates_7b4b9c0a__v3_no_risk_and_small() {
    // risk is zero and the component is small: not ranked.
    let names = candidate_names("mcdc-guard-v3", clean_proxy);
    assert!(!names.iter().any(|n| n == "small"));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__mcp_advise_reasons_81ae40f8__v1_no_server_record() {
    // known is None: no state reason is given.
    let reasons = reasons_of("mcdc-reasons-v1", clean_proxy, "big");
    assert!(!reasons.iter().any(|r| r.contains("the server holds")));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__mcp_advise_reasons_81ae40f8__v2_server_holds_blocked() {
    // known is Some and the state is blocked: the reason is given.
    let reasons = reasons_of("mcdc-reasons-v2", small_blocked_proxy, "small");
    assert!(
        reasons
            .iter()
            .any(|r| r == "the server holds this version as blocked")
    );
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__mcp_advise_reasons_81ae40f8__v3_server_record_not_blocked() {
    // known is Some but the state is released: no state reason.
    let reasons = reasons_of("mcdc-reasons-v3", big_released_proxy, "big");
    assert!(!reasons.iter().any(|r| r.contains("the server holds")));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__gitmirror_wanted_commits_95ab56d8__v1_a_new_want() {
    let line = |t: &str| format!("{:04x}{t}", t.len().saturating_add(4));
    let a = "a".repeat(40);
    assert_eq!(
        sluis_core::gitmirror::wanted_commits(line(&format!("want {a}\n")).as_bytes()),
        vec![a]
    );
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__gitmirror_wanted_commits_95ab56d8__v2_a_want_already_seen() {
    let line = |t: &str| format!("{:04x}{t}", t.len().saturating_add(4));
    let a = "a".repeat(40);
    let body = format!(
        "{}{}",
        line(&format!("want {a}\n")),
        line(&format!("want {a}\n"))
    );
    assert_eq!(
        sluis_core::gitmirror::wanted_commits(body.as_bytes()),
        vec![a]
    );
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__gitmirror_wanted_commits_95ab56d8__v3_not_a_want() {
    let line = |t: &str| format!("{:04x}{t}", t.len().saturating_add(4));
    assert!(sluis_core::gitmirror::wanted_commits(line("done\n").as_bytes()).is_empty());
}

// The window guard in `Limiter::allowed` (#476): `now >= start && elapsed < window`.

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__ratelimit_allowed_28fea3a3__v1_in_window_and_not_before_it() {
    let limiter = sluis_core::ratelimit::Limiter::new(1, 600);
    assert!(limiter.allow("k", 1000));
    assert!(!limiter.allowed("k", 1001));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__ratelimit_allowed_28fea3a3__v2_clock_behind_the_window_start() {
    let limiter = sluis_core::ratelimit::Limiter::new(1, 600);
    assert!(limiter.allow("k", 5000));
    assert!(limiter.allowed("k", 100));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__ratelimit_allowed_28fea3a3__v3_window_has_passed() {
    let limiter = sluis_core::ratelimit::Limiter::new(1, 600);
    assert!(limiter.allow("k", 1000));
    assert!(limiter.allowed("k", 1600));
}
