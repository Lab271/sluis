//! The enrollment routes of the control plane (#139), without sockets: who
//! may redeem an invitation, what they get, and who may renew.

use crate::tmp::TempDir;
use sluis_core::control::{ControlPlane, ENROLL_CA_PATH, ENROLL_PATH, RELOAD_PATH, RENEW_PATH};
use sluis_core::enroll::{DEFAULT_TTL_SECONDS, Enrollments};
use sluis_core::enroller::Enroller;
use sluis_core::http::request::RequestHead;
use sluis_core::http::response::Response;
use sluis_core::http::server::{Peer, Request};
use sluis_core::json::{self, Value};
use sluis_core::protocol::PROTOCOL_HEADER;
use sluis_core::x509::{Ca, ENROLLED_DAYS, certificate_fingerprint, new_request};
use std::net::SocketAddr;
use std::sync::Arc;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

struct Server {
    _dir: TempDir,
    plane: ControlPlane,
    enroller: Arc<Enroller>,
    root: Ca,
    /// The signing CA's certificate and key, to load a second copy.
    signer_pem: (String, String),
}

fn server(tag: &str) -> Server {
    let dir = TempDir::new(tag);
    let now = sluis_core::clock::now_unix();
    let root = ok(Ca::generate("sluis root", now));
    let signer = ok(root.issue_intermediate("sluis enrollment", now));
    let signer_pem = signer.certificate_pem();
    let signer_files = (signer_pem.clone(), signer.key_pem());
    let enroller = Arc::new(Enroller::new(
        ok(Enrollments::open(&dir.path().join("enroll"))),
        (signer, signer_pem),
        root.certificate_pem(),
        "ab".repeat(32),
    ));
    Server {
        _dir: dir,
        plane: ControlPlane::new().with_enrollment(Arc::clone(&enroller)),
        enroller,
        root,
        signer_pem: signer_files,
    }
}

fn peer(ip: &str, subject: Option<&str>) -> Peer {
    let addr: SocketAddr = ok(format!("{ip}:40000").parse());
    Peer {
        addr: Some(addr),
        client: subject.map(|name| sluis_core::identity::ClientCert {
            fingerprint: format!("{:0>64}", name.len()),
            name: Some(name.to_string()),
            ..Default::default()
        }),
        enrolment_id: None,
    }
}

fn call(server: &Server, method: &str, path: &str, peer: Peer, body: &str) -> Response {
    server.plane.handle(Request {
        head: RequestHead {
            method: method.to_string(),
            path: path.to_string(),
            headers: vec![(PROTOCOL_HEADER.to_string(), "1".to_string())],
        },
        body: body.as_bytes().to_vec(),
        peer,
    })
}

fn mint(server: &Server, name: &str) -> String {
    ok(server.enroller.enrollments().mint(
        name,
        "admin",
        (sluis_core::clock::now_unix(), DEFAULT_TTL_SECONDS),
        false,
    ))
}

fn redemption(secret: &str, csr: &str) -> String {
    format!(
        "{{\"secret\":{},\"csr\":{}}}",
        json::quote(secret),
        json::quote(csr)
    )
}

fn csr() -> String {
    ok(new_request("CERTIFICATE REQUEST")).1
}

fn redeem(server: &Server, ip: &str, secret: &str) -> Response {
    call(
        server,
        "POST",
        ENROLL_PATH,
        peer(ip, None),
        &redemption(secret, &csr()),
    )
}

fn answer(response: &Response) -> Value {
    ok(json::parse(&response.body))
}

fn string(value: &Value, name: &str) -> String {
    value
        .get(name)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

#[test]
fn the_root_ca_is_public_and_matches_the_fingerprint_an_invitation_carries() {
    let server = server("enroller-ca");
    let response = call(&server, "GET", ENROLL_CA_PATH, peer("192.0.2.1", None), "");
    assert_eq!(response.status, 200);
    let pem = String::from_utf8_lossy(&response.body).to_string();
    assert_eq!(
        certificate_fingerprint(&pem),
        Some(server.root.fingerprint())
    );
}

#[test]
fn a_stranger_with_the_secret_gets_a_certificate_a_chain_and_the_server_key() {
    let server = server("enroller-redeem");
    let secret = mint(&server, "build-agent-7");
    let response = redeem(&server, "192.0.2.1", &secret);
    assert_eq!(
        response.status,
        200,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    let body = answer(&response);
    assert_eq!(string(&body, "name"), "build-agent-7");
    assert!(string(&body, "certificate").contains("BEGIN CERTIFICATE"));
    assert!(string(&body, "chain").contains("BEGIN CERTIFICATE"));
    assert_eq!(string(&body, "ca"), server.root.certificate_pem());
    assert_eq!(string(&body, "snapshot-key"), "ab".repeat(32));
    // Recorded: one live enrollment holding the one certificate.
    let client = ok(server
        .enroller
        .enrollments()
        .client("build-agent-7")
        .ok_or("none"));
    assert!(client.live);
    assert_eq!(client.certificates.len(), 1);
    let expires = client.certificates.first().map_or(0, |c| c.expires);
    let now = sluis_core::clock::now_unix();
    assert!((expires - now - ENROLLED_DAYS * 86_400).abs() < 60);
}

#[test]
fn a_secret_works_once_and_every_refusal_reads_the_same() {
    let server = server("enroller-once");
    let secret = mint(&server, "alice");
    assert_eq!(redeem(&server, "192.0.2.1", &secret).status, 200);
    let replay = redeem(&server, "192.0.2.1", &secret);
    let guess = redeem(&server, "192.0.2.1", &"cd".repeat(32));
    let junk = redeem(&server, "192.0.2.1", "not a secret");
    assert_eq!(replay.status, 403);
    assert_eq!((guess.status, junk.status), (403, 403));
    assert_eq!(replay.body, guess.body);
    assert_eq!(replay.body, junk.body);
}

#[test]
fn a_malformed_request_does_not_use_up_the_invitation() {
    let server = server("enroller-keeps");
    let secret = mint(&server, "alice");
    for body in [
        String::new(),
        "{}".to_string(),
        redemption(&secret, "not a request"),
        format!("{{\"secret\":{}}}", json::quote(&secret)),
    ] {
        let response = call(&server, "POST", ENROLL_PATH, peer("192.0.2.1", None), &body);
        assert_eq!(response.status, 400, "{body}");
    }
    assert_eq!(redeem(&server, "192.0.2.1", &secret).status, 200);
}

#[test]
fn guessing_one_invitation_is_throttled_per_invitation() {
    let server = server("enroller-throttle");
    let guess = "cd".repeat(32);
    let statuses: Vec<u16> = (0..12)
        .map(|_| redeem(&server, "192.0.2.9", &guess).status)
        .collect();
    assert_eq!(statuses.iter().filter(|s| **s == 403).count(), 10);
    assert_eq!(statuses.iter().filter(|s| **s == 429).count(), 2);
    // A right secret is unaffected.
    let secret = mint(&server, "alice");
    assert_eq!(redeem(&server, "192.0.2.10", &secret).status, 200);
}

#[test]
fn clients_behind_one_address_do_not_throttle_each_other() {
    // Behind the edge's NLB every client shows the balancer's address (#476).
    let server = server("enroller-shared-address");
    let guess = "cd".repeat(32);
    for _ in 0..11 {
        redeem(&server, "10.20.0.1", &guess);
    }
    assert_eq!(redeem(&server, "10.20.0.1", &guess).status, 429);
    let secret = mint(&server, "alice");
    assert_eq!(redeem(&server, "10.20.0.1", &secret).status, 200);
}

#[test]
fn failed_redemptions_across_invitations_hit_a_global_ceiling() {
    let server = server("enroller-ceiling");
    // A hundred distinct guesses each name an invitation of their own, so
    // none of them is throttled on its own: only the overall ceiling holds.
    let statuses: Vec<u16> = (1..=101u32)
        .map(|n| redeem(&server, "10.20.0.1", &format!("{n:064x}")).status)
        .collect();
    assert_eq!(statuses.iter().filter(|s| **s == 403).count(), 100);
    assert_eq!(statuses.last(), Some(&429));
    // A correct secret is refused for now too, while the ceiling holds.
    let secret = mint(&server, "alice");
    assert_eq!(redeem(&server, "192.0.2.10", &secret).status, 429);
}

#[test]
fn a_name_is_taken_once() {
    let server = server("enroller-taken");
    let first = mint(&server, "alice");
    assert_eq!(redeem(&server, "192.0.2.1", &first).status, 200);
    assert!(
        server
            .enroller
            .enrollments()
            .mint(
                "alice",
                "admin",
                (sluis_core::clock::now_unix(), 600),
                false
            )
            .is_err()
    );
}

#[test]
fn an_enrolled_client_renews_with_its_certificate_and_only_while_live() {
    let server = server("enroller-renew");
    let secret = mint(&server, "alice");
    assert_eq!(redeem(&server, "192.0.2.1", &secret).status, 200);
    let renew = |subject: Option<&str>| {
        call(
            &server,
            "POST",
            RENEW_PATH,
            peer("192.0.2.1", subject),
            &format!("{{\"csr\":{}}}", json::quote(&csr())),
        )
    };
    let renewed = renew(Some("alice"));
    assert_eq!(renewed.status, 200);
    assert_eq!(string(&answer(&renewed), "name"), "alice");
    let client = ok(server.enroller.enrollments().client("alice").ok_or("none"));
    assert_eq!(client.certificates.len(), 2);
    // No certificate, a stranger's name, a revoked client: none renews.
    assert_eq!(renew(None).status, 401);
    assert_eq!(renew(Some("mallory")).status, 403);
    ok(server
        .enroller
        .enrollments()
        .revoke("alice", sluis_core::clock::now_unix()));
    assert_eq!(renew(Some("alice")).status, 403);
}

#[test]
fn with_enrollment_on_every_other_route_needs_a_certificate() {
    let server = server("enroller-subject");
    // Renewal is the one route beyond the two open ones here.
    let body = format!("{{\"csr\":{}}}", json::quote(&csr()));
    assert_eq!(
        call(&server, "POST", RENEW_PATH, peer("192.0.2.1", None), &body).status,
        401
    );
    // Reload isn't switched on in this plane, so it doesn't exist at all.
    assert_eq!(
        call(
            &server,
            "POST",
            RELOAD_PATH,
            peer("192.0.2.1", Some("a")),
            ""
        )
        .status,
        404
    );
}

#[test]
fn routes_take_their_method_and_a_bounded_body() {
    let server = server("enroller-shape");
    let stranger = || peer("192.0.2.1", None);
    assert_eq!(
        call(&server, "POST", ENROLL_CA_PATH, stranger(), "").status,
        405
    );
    assert_eq!(
        call(&server, "GET", ENROLL_PATH, stranger(), "").status,
        405
    );
    assert_eq!(
        call(&server, "GET", RENEW_PATH, peer("192.0.2.1", Some("a")), "").status,
        405
    );
    let big = "x".repeat(5000);
    assert_eq!(
        call(&server, "POST", ENROLL_PATH, stranger(), &big).status,
        413
    );
}

#[test]
fn without_enrollment_these_routes_do_not_exist() {
    let plane = ControlPlane::new();
    for path in [ENROLL_CA_PATH, ENROLL_PATH, RENEW_PATH] {
        let response = plane.handle(Request {
            head: RequestHead {
                method: "POST".to_string(),
                path: path.to_string(),
                headers: vec![(PROTOCOL_HEADER.to_string(), "1".to_string())],
            },
            body: Vec::new(),
            peer: peer("192.0.2.1", None),
        });
        assert_eq!(response.status, 404, "{path}");
    }
}

/// What a client keeps after enrolling: leaf then intermediate, and its key.
fn enrolled_client(
    server: &Server,
    dir: &std::path::Path,
    name: &str,
    root_pem_path: &std::path::Path,
) -> sluis_core::http::tls::TlsClient {
    use sluis_core::http::tls::{ClientFiles, TlsClient};
    let (key_pem, request) = ok(new_request("CERTIFICATE REQUEST"));
    let secret = mint(server, name);
    let response = call(
        server,
        "POST",
        ENROLL_PATH,
        peer("192.0.2.1", None),
        &redemption(&secret, &request),
    );
    assert_eq!(response.status, 200);
    let body = answer(&response);
    let cert = dir.join(format!("{name}.pem"));
    let key = dir.join(format!("{name}.key"));
    ok(std::fs::write(
        &cert,
        format!("{}{}", string(&body, "certificate"), string(&body, "chain")),
    ));
    ok(std::fs::write(&key, key_pem));
    ok(TlsClient::with_pinned_ca(&ClientFiles {
        server_ca: root_pem_path.to_path_buf(),
        cert,
        key,
    }))
}

#[test]
fn an_enrolled_client_is_served_until_revoked_and_the_crl_takes_effect_live() {
    use sluis_core::enroller::{crl_path, write_crl};
    use sluis_core::http::Limits;
    use sluis_core::http::client::fetch_via;
    use sluis_core::http::server::{serve_tls, text as plain};
    use sluis_core::http::tls::{ServerFiles, TlsServer};
    let server = server("enroller-handshake");
    let dir = server._dir.path().to_path_buf();
    let now = sluis_core::clock::now_unix();
    let tls_server = ok(server.root.issue_server(&["127.0.0.1".to_string()], now));
    let files = ServerFiles {
        cert: dir.join("server.pem"),
        key: dir.join("server.key"),
        client_ca: dir.join("ca.pem"),
        client_crl: crl_path(&dir),
    };
    ok(std::fs::write(&files.cert, tls_server.certificate_pem));
    ok(std::fs::write(&files.key, tls_server.key_pem));
    ok(std::fs::write(
        &files.client_ca,
        server.root.certificate_pem(),
    ));
    let root_crl = dir.join("root.crl");
    ok(std::fs::write(
        &root_crl,
        ok(server.root.empty_crl_pem(now)),
    ));
    let signer = ok(Ca::load(&server.signer_pem.0, &server.signer_pem.1));
    ok(write_crl(
        server.enroller.enrollments(),
        &signer,
        (&root_crl, &files.client_crl),
        now,
    ));
    let alice = enrolled_client(&server, &dir, "alice", &files.client_ca);
    let bob = enrolled_client(&server, &dir, "bob", &files.client_ca);
    let tls = Arc::new(ok(TlsServer::load(files.clone())));
    let socket = ok(std::net::TcpListener::bind("127.0.0.1:0"));
    let port = ok(socket.local_addr()).port();
    std::thread::spawn(move || {
        serve_tls(
            socket,
            Limits::standard(),
            true,
            tls,
            |_| {},
            |req| plain(200, "OK", req.peer.subject().unwrap_or_default()),
        )
    });
    let get = |client| {
        fetch_via(
            Some(client),
            "127.0.0.1",
            port,
            "/x",
            &[],
            &Limits::standard(),
        )
        .map(|r| String::from_utf8_lossy(&r.body).to_string())
    };
    assert_eq!(ok(get(&alice)), "alice");
    assert_eq!(ok(get(&bob)), "bob");
    // Revoke alice: once the CRL is rewritten she is refused in the
    // handshake, bob is not, and nobody restarted anything.
    ok(server.enroller.enrollments().revoke("alice", now));
    ok(write_crl(
        server.enroller.enrollments(),
        &signer,
        (&root_crl, &files.client_crl),
        now + 1,
    ));
    assert!(get(&alice).is_err());
    assert_eq!(ok(get(&bob)), "bob");
}
