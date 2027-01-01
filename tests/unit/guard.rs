//! Local protection's parts (#41, #496): the Host check, the token a
//! server's listener on loopback requires, and the token file. The proxy
//! itself asks no program on the machine for a token.

use sluis_core::guard::{
    Guard, check_host, host_is_loopback, load_or_create, read_token, redact_path_token,
};
use sluis_core::http::request::RequestHead;
use sluis_core::registry::Registry;
use std::os::unix::fs::PermissionsExt;

const TOKEN: &str = "5e11755e11755e11755e11755e11755e11755e11755e11755e11755e11755e11";

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn request(path: &str, headers: &[(&str, &str)]) -> RequestHead {
    RequestHead {
        method: "GET".to_string(),
        path: path.to_string(),
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    }
}

#[test]
fn only_loopback_hosts_pass() {
    for host in ["127.0.0.1", "127.0.0.1:7271", "localhost", "LocalHost:80"] {
        assert!(host_is_loopback(&request("/", &[("Host", host)])), "{host}");
    }
    for host in [
        "attacker.example",
        "attacker.example:7271",
        "127.0.0.1.attacker.example",
        "localhost.attacker.example",
        "localhost:abc",
        "[::1]:7271",
        "10.0.0.1",
        "",
    ] {
        assert!(
            !host_is_loopback(&request("/", &[("Host", host)])),
            "{host}"
        );
    }
    assert!(!host_is_loopback(&request("/", &[])), "no Host at all");
}

#[test]
fn the_proxy_s_guard_needs_loopback_and_no_token() {
    for host in ["127.0.0.1:7271", "localhost"] {
        for token in [None, Some("")] {
            let headers: Vec<(&str, &str)> =
                [Some(("Host", host)), token.map(|t| ("Authorization", t))]
                    .into_iter()
                    .flatten()
                    .collect();
            assert!(
                check_host(&request("/cargo/index/config.json", &headers)).is_ok(),
                "{headers:?}"
            );
            assert!(
                check_host(&request("/npm/left-pad", &headers)).is_ok(),
                "{headers:?}"
            );
        }
    }
    for headers in [
        vec![("Host", "attacker.example")],
        vec![("Host", "attacker.example"), ("Authorization", TOKEN)],
        Vec::new(),
    ] {
        let refusal = check_host(&request("/npm/left-pad", &headers));
        assert!(
            matches!(refusal, Err(r) if r.status == 421),
            "{headers:?} must be refused"
        );
    }
    // Two `Host` headers: which host the client meant is not knowable (RFC
    // 9112), so 400, even with loopback first.
    for headers in [
        vec![("Host", "127.0.0.1"), ("Host", "attacker.example")],
        vec![("Host", "attacker.example"), ("Host", "127.0.0.1")],
    ] {
        let refusal = check_host(&request("/npm/left-pad", &headers));
        assert!(
            matches!(refusal, Err(r) if r.status == 400),
            "{headers:?} must be refused"
        );
    }
}

#[test]
fn a_stale_path_token_is_replaced_before_anything_sees_it() {
    // Settings written before #496 put the token, still the live credential,
    // in Go's path and cargo's git path. It is replaced, never logged.
    let stale = format!("/go/{TOKEN}/a.io/m/@v/list");
    let redacted = redact_path_token(request(&stale, &[("Host", "127.0.0.1")]));
    assert_eq!(redacted.path, "/go/stale-token/a.io/m/@v/list");
    assert!(!redacted.path.contains(TOKEN));

    let git = format!("/git/{TOKEN}/github.com/o/r/info/refs?service=git-upload-pack");
    let redacted = redact_path_token(request(&git, &[]));
    assert_eq!(
        redacted.path,
        "/git/stale-token/github.com/o/r/info/refs?service=git-upload-pack"
    );
    assert!(!redacted.path.contains(TOKEN));

    // Anything else comes back unchanged, the near misses included.
    for path in [
        "/go/a.io/m/@v/list",
        "/git/github.com/o/r/info/refs?service=git-upload-pack",
        "/npm/left-pad",
        "/go",
        &format!("/go/{}g/a.io/m/@v/list", &TOKEN[..63]),
        &format!("/go/{TOKEN}x/a.io/m/@v/list"),
        "/go/not-a-token-at-all-just-a-module-name/a.io/m/@v/list",
    ] {
        assert_eq!(
            redact_path_token(request(path, &[])).path,
            path,
            "{path} must come back as it came"
        );
    }
}

#[test]
fn a_server_s_listener_wants_the_token_raw() {
    let guard = Guard::new(TOKEN.to_string());
    let host = ("Host", "127.0.0.1:7271");
    assert!(
        guard
            .check(&request("/npm/ms", &[host, ("Authorization", TOKEN)]), None)
            .is_ok()
    );

    let bearer = format!("Bearer {TOKEN}");
    for auth in [None, Some("wrong"), Some(&bearer), Some(&TOKEN[1..])] {
        let headers: Vec<(&str, &str)> = [Some(host), auth.map(|a| ("Authorization", a))]
            .into_iter()
            .flatten()
            .collect();
        let Err(refusal) = guard.check(&request("/npm/ms", &headers), Some(Registry::Npm)) else {
            unreachable!("{auth:?} must be refused");
        };
        assert_eq!(refusal.status, 401, "{auth:?}");
        let body = String::from_utf8_lossy(&refusal.body);
        assert!(body.starts_with("{\"error\":"), "npm gets JSON: {body}");
        assert!(!body.contains(TOKEN));
    }
}

#[test]
fn a_server_s_listener_refuses_a_foreign_host_before_the_token() {
    let guard = Guard::new(TOKEN.to_string());
    let refusal = guard.check(
        &request(
            "/npm/ms",
            &[("Host", "attacker.example"), ("Authorization", TOKEN)],
        ),
        None,
    );
    assert!(matches!(refusal, Err(r) if r.status == 421));
    let refusal = guard.check(
        &request(
            "/npm/ms",
            &[("Host", "127.0.0.1"), ("Host", "attacker.example")],
        ),
        None,
    );
    assert!(matches!(refusal, Err(r) if r.status == 400));
}

#[test]
fn the_token_is_created_once_user_only_and_reused() {
    let dir =
        ok(std::env::temp_dir().canonicalize()).join(format!("sluis-token-{}", std::process::id()));
    let path = dir.join("sluis").join("token");
    let first = ok(load_or_create(&path));
    assert_eq!(first.len(), 64);
    assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(
        ok(std::fs::metadata(&path)).permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(ok(load_or_create(&path)), first, "the same token next time");
    assert_eq!(ok(read_token(&path)), Some(first));

    // A file that isn't a token is never used as one, nor overwritten.
    ok(std::fs::write(&path, "not a token"));
    assert_eq!(ok(read_token(&path)), None);
    assert!(load_or_create(&path).is_err());
    assert_eq!(ok(std::fs::read_to_string(&path)), "not a token");
    ok(std::fs::remove_dir_all(&dir));
}
