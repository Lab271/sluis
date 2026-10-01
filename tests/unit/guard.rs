//! Local protection's parts (E2-S6, #41): the Host check, the token check,
//! and the token file.

use sluis_core::guard::{Guard, TOKEN_FREE_PATH, host_is_loopback, load_or_create, read_token};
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

/// Standard padded base64, for building `Basic` credentials.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let sextet = |n: u32, shift: u32| {
        char::from(
            ALPHABET
                .get(((n >> shift) & 0x3f) as usize)
                .copied()
                .unwrap_or(b'A'),
        )
    };
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let at = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let n = (at(0) << 16) | (at(1) << 8) | at(2);
        out.push(sextet(n, 18));
        out.push(sextet(n, 12));
        out.push(if chunk.len() > 1 { sextet(n, 6) } else { '=' });
        out.push(if chunk.len() > 2 { sextet(n, 0) } else { '=' });
    }
    out
}

#[test]
fn uv_and_pip_present_the_token_as_a_basic_password() {
    let guard = Guard::new(TOKEN.to_string());
    let host = ("Host", "127.0.0.1:7271");
    let basic = |pair: &str| format!("Basic {}", base64(pair.as_bytes()));
    for user in ["__token__", "sluis", ""] {
        let auth = basic(&format!("{user}:{TOKEN}"));
        assert!(
            guard
                .check(
                    &request("/pypi/simple/ms/", &[host, ("Authorization", &auth)]),
                    None
                )
                .is_ok(),
            "{user:?}"
        );
    }
    for auth in [
        basic("__token__:wrong"),
        // The token as the user name, not the password.
        basic(&format!("{TOKEN}:")),
        basic(TOKEN),
        format!("Basic {TOKEN}"),
        "Basic !!!!".to_string(),
        format!(
            "Basic {}",
            base64(format!("__token__:{TOKEN}").as_bytes())
                .get(1..)
                .unwrap_or("")
        ),
    ] {
        let refused = guard.check(
            &request("/pypi/simple/ms/", &[host, ("Authorization", &auth)]),
            Some(Registry::Pypi),
        );
        assert!(refused.is_err(), "{auth:?} must be refused");
    }
}

#[test]
fn the_guard_wants_the_token_raw_or_as_a_bearer() {
    let guard = Guard::new(TOKEN.to_string());
    let host = ("Host", "127.0.0.1:7271");
    assert!(
        guard
            .check(&request("/npm/ms", &[host, ("Authorization", TOKEN)]), None)
            .is_ok()
    );
    let bearer = format!("Bearer {TOKEN}");
    assert!(
        guard
            .check(
                &request("/npm/ms", &[host, ("Authorization", &bearer)]),
                None
            )
            .is_ok()
    );

    for auth in [None, Some("wrong"), Some("Bearer wrong"), Some(&TOKEN[1..])] {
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
fn config_json_needs_no_token_but_every_path_needs_loopback() {
    let guard = Guard::new(TOKEN.to_string());
    assert!(
        guard
            .check(&request(TOKEN_FREE_PATH, &[("Host", "localhost")]), None)
            .is_ok()
    );
    let foreign = guard.check(
        &request(
            TOKEN_FREE_PATH,
            &[("Host", "attacker.example"), ("Authorization", TOKEN)],
        ),
        None,
    );
    assert!(matches!(foreign, Err(r) if r.status == 421));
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

#[test]
fn the_token_free_path_is_exactly_cargo_s_config_json_route() {
    use sluis_core::registry::cargo::{Route, route};
    let Some((registry, rest)) = Registry::from_path(TOKEN_FREE_PATH) else {
        unreachable!("{TOKEN_FREE_PATH} must be a registry path");
    };
    assert_eq!(registry, Registry::Cargo);
    assert_eq!(
        route(rest),
        Some(Route::Config),
        "only config.json goes without a token"
    );
}
