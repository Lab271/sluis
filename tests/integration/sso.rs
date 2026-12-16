//! Okta sign-in in front of the server's web page (#236): a stand-in
//! identity provider on the loopback, the real server, a browser's steps.

use crate::dev::{XdgSandbox, ok, spawn_server};
use crate::web::web_port;
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use sluis_core::hash::to_base64;
use sluis_core::http::Limits;
use sluis_core::http::response::{Response, read_response};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

const CLIENT: &str = "client-1";
const SECRET: &str = "s3cret-value";

fn b64url(bytes: &[u8]) -> String {
    to_base64(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

/// What the stand-in identity provider will say about the next person.
struct Person {
    groups: &'static str,
    nonce: String,
}

fn now() -> u64 {
    ok(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)).as_secs()
}

fn id_token(issuer: &str, person: &Person) -> String {
    let der = include_bytes!("../fixtures/sso-test-key.pk8");
    let pair = ok(RsaKeyPair::from_pkcs8(der).map_err(|e| e.to_string()));
    let head = b64url(br#"{"alg":"RS256","kid":"k1"}"#);
    let claims = format!(
        "{{\"iss\":\"{issuer}\",\"aud\":\"{CLIENT}\",\"exp\":{},\"nonce\":\"{}\",\"sub\":\"u1\",\"groups\":{}}}",
        now().saturating_add(300),
        person.nonce,
        person.groups
    );
    let body = b64url(claims.as_bytes());
    let mut sig = vec![0u8; pair.public().modulus_len()];
    ok(pair
        .sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            format!("{head}.{body}").as_bytes(),
            &mut sig,
        )
        .map_err(|e| e.to_string()));
    format!("{head}.{body}.{}", b64url(&sig))
}

/// The stand-in provider: discovery, keys, and a token endpoint that checks
/// the client's Basic credentials. Returns its issuer.
fn identity_provider(person: Arc<Mutex<Person>>, token_calls: Arc<Mutex<Vec<String>>>) -> String {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    let issuer = format!("http://127.0.0.1:{port}/oauth2/default");
    let served_issuer = issuer.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(ok(stream.try_clone()));
            let mut line = String::new();
            ok(reader.read_line(&mut line));
            let mut length = 0usize;
            let mut authorization = String::new();
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) <= 2 {
                    break;
                }
                let lower = header.to_ascii_lowercase();
                if let Some(v) = lower.strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap_or(0);
                }
                if lower.starts_with("authorization:") {
                    authorization = header.trim().to_string();
                }
            }
            let mut body = vec![0u8; length];
            ok(reader.read_exact(&mut body));
            let base = format!("http://127.0.0.1:{port}");
            let answer = if line.contains("openid-configuration") {
                format!(
                    "{{\"issuer\":\"{served_issuer}\",\"authorization_endpoint\":\"{base}/authorize\",\"token_endpoint\":\"{base}/token\",\"jwks_uri\":\"{base}/keys\",\"end_session_endpoint\":\"{base}/logout\"}}"
                )
            } else if line.contains("/keys") {
                let der = include_bytes!("../fixtures/sso-test-key.pk8");
                let pair = ok(RsaKeyPair::from_pkcs8(der).map_err(|e| e.to_string()));
                let parts: ring::rsa::PublicKeyComponents<Vec<u8>> = pair.public().into();
                format!(
                    "{{\"keys\":[{{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"k1\",\"n\":\"{}\",\"e\":\"{}\"}}]}}",
                    b64url(&parts.n),
                    b64url(&parts.e)
                )
            } else if line.contains("/token") {
                if let Ok(mut c) = token_calls.lock() {
                    c.push(format!(
                        "{authorization}|{}",
                        String::from_utf8_lossy(&body)
                    ));
                }
                let person = ok(person.lock().map_err(|e| e.to_string()));
                format!("{{\"id_token\":\"{}\"}}", id_token(&served_issuer, &person))
            } else {
                String::new()
            };
            let mut stream = stream;
            ok(write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            ));
        }
    });
    issuer
}

fn get(port: u16, path: &str, cookie: Option<&str>) -> Response {
    let mut stream = ok(TcpStream::connect(("127.0.0.1", port)));
    let cookie = cookie.map_or(String::new(), |c| format!("Cookie: {c}\r\n"));
    ok(stream.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{cookie}Connection: close\r\n\r\n")
            .as_bytes(),
    ));
    ok(read_response(
        &mut BufReader::new(stream),
        &Limits::standard(),
        false,
    ))
}

fn post(port: u16, path: &str, cookie: &str, origin: &str) -> Response {
    post_with(port, path, cookie, &format!("Origin: {origin}\r\n"))
}

/// A POST with the given header lines (each ending in CRLF).
fn post_with(port: u16, path: &str, cookie: &str, extra: &str) -> Response {
    let mut stream = ok(TcpStream::connect(("127.0.0.1", port)));
    ok(stream.write_all(
        format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {cookie}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    ));
    ok(read_response(
        &mut BufReader::new(stream),
        &Limits::standard(),
        false,
    ))
}

/// The `name=value` of a cookie the response sets.
fn set_cookie(r: &Response, name: &str) -> Option<String> {
    r.headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .find_map(|(_, v)| {
            v.strip_prefix(name)
                .and_then(|rest| rest.strip_prefix('='))
                .map(|rest| format!("{name}={}", rest.split(';').next().unwrap_or("")))
        })
}

/// The whole `Set-Cookie` line of a cookie the response sets.
fn set_cookie_line(r: &Response, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    r.headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .find(|(_, v)| v.starts_with(&prefix))
        .map(|(_, v)| v.clone())
}

/// That the response clears the sign-in's state cookie (#300).
fn assert_state_cleared(r: &Response) {
    let line = set_cookie_line(r, "sluis_sso_state").unwrap_or_default();
    assert!(
        line.starts_with("sluis_sso_state=;") && line.contains("Max-Age=0"),
        "{line}"
    );
}

fn param(url: &str, key: &str) -> String {
    url.split(&format!("{key}="))
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .unwrap_or("")
        .to_string()
}

/// A server with Okta sign-in against the stand-in; returns its web port.
fn server_with_sso(
    tag: &str,
    person: Arc<Mutex<Person>>,
    calls: Arc<Mutex<Vec<String>>>,
) -> (crate::dev::Spawned, u16, XdgSandbox) {
    server_with_sso_args(tag, person, calls, &[])
}

/// [`server_with_sso`] with more arguments to the server (an upstream).
fn server_with_sso_args(
    tag: &str,
    person: Arc<Mutex<Person>>,
    calls: Arc<Mutex<Vec<String>>>,
    args: &[String],
) -> (crate::dev::Spawned, u16, XdgSandbox) {
    let issuer = identity_provider(person, calls);
    let xdg = XdgSandbox::new(tag);
    let config = xdg.root.join("xdg-config/sluis");
    ok(std::fs::write(
        config.join("sso-client-secret"),
        format!("{SECRET}\n"),
    ));
    ok(std::fs::set_permissions(
        config.join("sso-client-secret"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    ));
    let toml = config.join("server.toml");
    let mut text = ok(std::fs::read_to_string(&toml));
    text.push_str(&format!(
        "sso-issuer = \"{issuer}\"\nsso-client-id = \"{CLIENT}\"\nsso-client-secret-file = \"sso-client-secret\"\nsso-redirect-url = \"http://127.0.0.1/sso/callback\"\n"
    ));
    ok(std::fs::write(&toml, text));
    let server = spawn_server(&xdg, args);
    let port = web_port(&server);
    (server, port, xdg)
}

/// The browser's steps: start, learn the nonce, tell the provider, come back.
fn sign_in(port: u16, person: &Mutex<Person>) -> Response {
    let start = get(port, "/sso/login", None);
    assert_eq!(start.status, 303);
    let to = start.header("location").unwrap_or("").to_string();
    assert!(to.contains("code_challenge_method=S256"), "{to}");
    let state_cookie = set_cookie(&start, "sluis_sso_state").unwrap_or_default();
    assert!(state_cookie.starts_with("sluis_sso_state="));
    // Over loopback http the names stay plain and the cookie has no `Secure`
    // (a browser refuses a `__Host-` cookie without it); the state cookie
    // sits at the root, where a `__Host-` one must.
    let line = set_cookie_line(&start, "sluis_sso_state").unwrap_or_default();
    assert!(
        line.contains("Path=/;") && !line.contains("Secure"),
        "{line}"
    );
    assert!(set_cookie_line(&start, "__Host-sluis_sso_state").is_none());
    ok(person.lock().map_err(|e| e.to_string())).nonce = param(&to, "nonce");
    get(
        port,
        &format!("/sso/callback?code=abc&state={}", param(&to, "state")),
        Some(&state_cookie),
    )
}

#[test]
fn an_admin_signs_in_sees_the_screens_and_signs_out() {
    let person = Arc::new(Mutex::new(Person {
        groups: "[\"sluis-admins\"]",
        nonce: String::new(),
    }));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let (_server, port, _xdg) =
        server_with_sso("sso-admin", Arc::clone(&person), Arc::clone(&calls));
    // Nobody gets in without signing in.
    for path in ["/", "/served", "/query"] {
        let r = get(port, path, None);
        assert_eq!(r.status, 303, "{path}");
        assert_eq!(r.header("location"), Some("/sso/login"));
    }
    for path in ["/stats.json", "/served.json", "/query.json"] {
        assert_eq!(get(port, path, None).status, 401, "{path}");
    }
    let stray = get(port, "/sso/callback?code=x&state=y", None);
    assert_eq!(stray.status, 403);
    assert_state_cleared(&stray);
    assert_eq!(
        get(
            port,
            "/sso/callback?code=x&state=y",
            Some("sluis_session=zzz")
        )
        .status,
        403
    );
    let back = sign_in(port, &person);
    assert_eq!(back.status, 303, "{}", String::from_utf8_lossy(&back.body));
    assert_eq!(back.header("location"), Some("/"));
    // The state is spent: the browser drops its cookie rather than keeping it.
    assert_state_cleared(&back);
    assert!(set_cookie_line(&back, "__Host-sluis_session").is_none());
    let session = set_cookie(&back, "sluis_session").unwrap_or_default();
    assert!(session.len() > "sluis_session=".len());
    let cookie_line = back
        .headers
        .iter()
        .find(|(_, v)| v.starts_with("sluis_session="))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    assert!(cookie_line.contains("HttpOnly") && cookie_line.contains("SameSite=Lax"));
    for path in ["/", "/served", "/query", "/stats.json"] {
        assert_eq!(get(port, path, Some(&session)).status, 200, "{path}");
    }
    // The secret went in Basic auth, never in the form.
    let seen = ok(calls.lock().map_err(|e| e.to_string())).clone();
    let (auth, form) = seen
        .first()
        .cloned()
        .unwrap_or_default()
        .split_once('|')
        .map(|(a, f)| (a.to_string(), f.to_string()))
        .unwrap_or_default();
    assert!(
        auth.to_ascii_lowercase()
            .starts_with("authorization: basic "),
        "{auth}"
    );
    assert!(
        !form.contains(SECRET) && form.contains("code_verifier="),
        "{form}"
    );
    // A write with a foreign Origin is refused; the right one signs out.
    assert_eq!(
        post(port, "/sso/logout", &session, "http://evil.example").status,
        403
    );
    // Pages send no-referrer, so their own forms carry `Origin: null`: that
    // alone is refused, with the browser's same-origin mark it is accepted
    // and a cross-site mark is refused.
    assert_eq!(post(port, "/sso/logout", &session, "null").status, 403);
    let cross = "Origin: null\r\nSec-Fetch-Site: cross-site\r\n";
    assert_eq!(post_with(port, "/sso/logout", &session, cross).status, 403);
    assert_eq!(get(port, "/", Some(&session)).status, 200);
    let own = "Origin: null\r\nSec-Fetch-Site: same-origin\r\n";
    let out = post_with(port, "/sso/logout", &session, own);
    assert_eq!(out.status, 303);
    // The provider's own session ends too: sent to its end-session endpoint
    // with the ID token, and back to the signed-out page.
    let to = out.header("location").unwrap_or("");
    assert!(
        to.starts_with(&format!(
            "http://127.0.0.1:{}/logout?id_token_hint=",
            port_of(to)
        )),
        "{to}"
    );
    assert!(to.contains("post_logout_redirect_uri="), "{to}");
    assert!(to.contains("signed-out"), "{to}");
    // The old cookie is dead server-side, whatever the browser does with it.
    assert_eq!(get(port, "/", Some(&session)).status, 303);
}

#[test]
fn someone_outside_the_admin_group_is_refused() {
    let person = Arc::new(Mutex::new(Person {
        groups: "[\"frank-admins\"]",
        nonce: String::new(),
    }));
    let (_server, port, _xdg) =
        server_with_sso("sso-outsider", Arc::clone(&person), Arc::default());
    let back = sign_in(port, &person);
    assert_eq!(back.status, 403);
    assert!(set_cookie(&back, "sluis_session").is_none());
    // A refused sign-in does not leave its state cookie for ten minutes.
    assert_state_cleared(&back);
    assert_eq!(get(port, "/", None).status, 303);
}

/// A request with one extra header line, to a refused sign-in: its log line
/// names the client that sent it.
fn refused_callback(port: u16, forwarded: &str) -> Response {
    let mut stream = ok(TcpStream::connect(("127.0.0.1", port)));
    ok(stream.write_all(
        format!(
            "GET /sso/callback?code=x&state=y HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: {forwarded}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    ));
    ok(read_response(
        &mut BufReader::new(stream),
        &Limits::standard(),
        false,
    ))
}

/// The `peer=` of the `sso-refused` line the server logged, if any.
fn refused_peer(server: &crate::dev::Spawned) -> Option<String> {
    let lines = server.log.lock().map(|log| log.clone()).unwrap_or_default();
    lines
        .iter()
        .find(|l| l.contains("event=sso-refused"))
        .and_then(|l| l.split(" peer=").nth(1))
        .map(|rest| {
            rest.split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches('"')
                .to_string()
        })
}

/// #451: the balancer's `X-Forwarded-For` names the client in the log only
/// when the peer is in the trusted network; from anywhere else it is ignored.
#[test]
fn a_forwarded_client_is_logged_only_from_the_trusted_network() {
    let admins = Arc::new(Mutex::new(Person {
        groups: "[\"sluis-admins\"]",
        nonce: String::new(),
    }));
    let trusted = ["--web-trusted-proxy".to_string(), "127.0.0.0/8".to_string()];
    let (server, port, _xdg) =
        server_with_sso_args("sso-trusted", Arc::clone(&admins), Arc::default(), &trusted);
    assert_eq!(refused_callback(port, "198.51.100.7").status, 403);
    assert_eq!(refused_peer(&server).as_deref(), Some("198.51.100.7"));

    let other = ["--web-trusted-proxy".to_string(), "10.0.0.0/8".to_string()];
    let (server, port, _xdg) =
        server_with_sso_args("sso-untrusted", admins, Arc::default(), &other);
    assert_eq!(refused_callback(port, "198.51.100.7").status, 403);
    assert_eq!(refused_peer(&server).as_deref(), Some("127.0.0.1"));
}

/// #358: a monitor has no session. `/ready` and `/health` answer before the
/// sign-in check, as the same JSON with no cookie, while the page is still
/// behind it.
#[test]
fn the_probes_answer_without_a_session() {
    let person = Arc::new(Mutex::new(Person {
        groups: "[\"sluis-admins\"]",
        nonce: String::new(),
    }));
    let (_server, port, _xdg) = server_with_sso("sso-ready", person, Arc::default());
    assert_eq!(get(port, "/", None).status, 303);
    let ready = get(port, "/ready", None);
    assert_eq!(
        ready.status,
        200,
        "{}",
        String::from_utf8_lossy(&ready.body)
    );
    assert_eq!(ready.body, b"{\"status\":\"ready\"}");
    assert!(ready.header("set-cookie").is_none());
    assert_eq!(get(port, "/ready?probe=1", None).status, 200);
    assert_eq!(get(port, "/health", None).status, 200);
    assert_eq!(get(port, "/readyz", None).status, 303);
}

#[test]
fn a_server_without_sso_keeps_the_page_as_before() {
    let server = spawn_server(&XdgSandbox::new("sso-off"), &[]);
    let port = web_port(&server);
    assert_eq!(get(port, "/", None).status, 200);
    assert_eq!(get(port, "/sso/login", None).status, 404);
}

#[test]
fn a_missing_secret_file_stops_the_start() {
    let xdg = XdgSandbox::new("sso-nosecret");
    let toml = xdg.root.join("xdg-config/sluis/server.toml");
    let mut text = ok(std::fs::read_to_string(&toml));
    text.push_str("sso-issuer = \"https://idp.test\"\nsso-client-id = \"c\"\nsso-client-secret-file = \"missing\"\nsso-redirect-url = \"https://s.test/sso/callback\"\n");
    ok(std::fs::write(&toml, text));
    let out = ok(std::process::Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args([
            "server",
            "--web",
            "127.0.0.1:0",
            "--listen",
            "127.0.0.1:0",
            "--control",
            "127.0.0.1:0",
        ])
        .envs(xdg.env())
        .output());
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("sso-client-secret-file"));
}

#[test]
fn a_world_readable_secret_file_stops_the_start() {
    let xdg = XdgSandbox::new("sso-openmode");
    let config = xdg.root.join("xdg-config/sluis");
    let secret = config.join("sso-client-secret");
    ok(std::fs::write(&secret, "s3cret\n"));
    ok(std::fs::set_permissions(
        &secret,
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    ));
    let toml = config.join("server.toml");
    let mut text = ok(std::fs::read_to_string(&toml));
    text.push_str("sso-issuer = \"https://idp.test\"\nsso-client-id = \"c\"\nsso-client-secret-file = \"sso-client-secret\"\nsso-redirect-url = \"https://s.test/sso/callback\"\n");
    ok(std::fs::write(&toml, text));
    let out = ok(std::process::Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args([
            "server",
            "--web",
            "127.0.0.1:0",
            "--listen",
            "127.0.0.1:0",
            "--control",
            "127.0.0.1:0",
        ])
        .envs(xdg.env())
        .output());
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("chmod 600"));
}

/// The port an absolute `http://127.0.0.1:PORT/...` address names.
fn port_of(url: &str) -> u16 {
    url.trim_start_matches("http://127.0.0.1:")
        .split('/')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or_default()
}

/// A form `POST` as the browser sends it from the admin's own page.
fn post_form(port: u16, path: &str, cookie: &str, form: &str) -> Response {
    let mut stream = ok(TcpStream::connect(("127.0.0.1", port)));
    ok(stream.write_all(
        format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {cookie}\r\nOrigin: null\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
            form.len()
        )
        .as_bytes(),
    ));
    ok(read_response(
        &mut BufReader::new(stream),
        &Limits::standard(),
        false,
    ))
}

#[test]
fn an_admin_fetches_and_vets_a_version_the_server_has_not_seen() {
    let upstream = crate::upstream_server::UpstreamServer::start();
    let person = Arc::new(Mutex::new(Person {
        groups: "[\"sluis-admins\"]",
        nonce: String::new(),
    }));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let (_server, port, _xdg) = server_with_sso_args(
        "sso-fetch",
        Arc::clone(&person),
        calls,
        &crate::split::upstream_args(&upstream),
    );
    let back = sign_in(port, &person);
    let session = set_cookie(&back, "sluis_session").unwrap_or_default();
    let token = sluis_core::web::admin_form_token(session.split_once('=').map_or("", |s| s.1));
    let page = "/admin/explain?eco=npm&package=ms&version=2.1.3";
    let before = get(port, page, Some(&session));
    let said = String::from_utf8_lossy(&before.body).into_owned();
    assert!(said.contains("not been asked for yet"), "{said}");
    assert!(said.contains("Fetch and vet"), "{said}");

    let form = format!("form={token}&eco=npm&package=ms&version=2.1.3&reason=needed+for+a+build");
    let done = post_form(port, "/admin/fetch", &session, &form);
    assert_eq!(done.status, 303, "{}", String::from_utf8_lossy(&done.body));
    let after = get(port, page, Some(&session));
    let said = String::from_utf8_lossy(&after.body).into_owned();
    assert!(!said.contains("not been asked for yet"), "{said}");
    assert!(
        said.contains("quarantined") || said.contains("released"),
        "{said}"
    );
    // A second press finds a record: the page was stale.
    let again = post_form(port, "/admin/fetch", &session, &form);
    assert_eq!(again.status, 409);
    // Without the form token nothing is fetched.
    let bare = post_form(
        port,
        "/admin/fetch",
        &session,
        "form=x&eco=npm&package=ms&version=9.9.9&reason=r",
    );
    assert_eq!(bare.status, 403);
}
