//! Renewing a certificate held in memory (#338), against a real control
//! plane over mTLS. The clock is the only thing faked: the days that pass
//! between an enrollment and its renewal at half of its seven.

use crate::tmp::TempDir;
use sluis_core::control::{ControlPlane, ENROLL_PATH};
use sluis_core::enroll::{DEFAULT_TTL_SECONDS, Enrollments};
use sluis_core::enrolled::{Enrolled, parse_issued, redemption_body};
use sluis_core::enroller::{Enroller, crl_path, write_crl};
use sluis_core::http::Limits;
use sluis_core::http::client::fetch_via;
use sluis_core::http::request::RequestHead;
use sluis_core::http::server::{Peer, Request, serve_tls, text as plain};
use sluis_core::http::tls::{ServerFiles, TlsClient, TlsServer};
use sluis_core::protocol::{PROTOCOL_HEADER, PROTOCOL_VERSION};
use sluis_core::renewal::{Look, look};
use sluis_core::x509::{Ca, new_request};
use std::sync::Arc;

const DAY: i64 = 86_400;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn now() -> i64 {
    sluis_core::clock::now_unix()
}

/// The clock, `days` from now.
fn on(days: i64) -> i64 {
    now().saturating_add(days.saturating_mul(DAY))
}

fn one_day_on() -> i64 {
    on(1)
}

fn four_days_on() -> i64 {
    on(4)
}

fn eleven_days_on() -> i64 {
    on(11)
}

/// A control plane that enrolls and renews, served over mTLS on a loopback
/// port, and a client enrolled with it that keeps everything in memory.
struct World {
    _dir: TempDir,
    enroller: Arc<Enroller>,
    root: String,
    port: u16,
    tls: TlsClient,
    record: Enrolled,
}

fn world(tag: &str) -> World {
    let dir = TempDir::new(tag);
    let start = now();
    let root = ok(Ca::generate("sluis root", start));
    let signer = ok(root.issue_intermediate("sluis enrollment", start));
    let signer_pem = signer.certificate_pem();
    let signer_again = ok(Ca::load(&signer_pem, &signer.key_pem()));
    let enroller = Arc::new(Enroller::new(
        ok(Enrollments::open(&dir.path().join("enroll"))),
        (signer, signer_pem),
        root.certificate_pem(),
        "ab".repeat(32),
    ));
    let plane = Arc::new(ControlPlane::new().with_enrollment(Arc::clone(&enroller)));

    let server = ok(root.issue_server(&["127.0.0.1".to_string()], start));
    let files = ServerFiles {
        cert: dir.path().join("server.pem"),
        key: dir.path().join("server.key"),
        client_ca: dir.path().join("ca.pem"),
        client_crl: crl_path(dir.path()),
    };
    ok(std::fs::write(&files.cert, server.certificate_pem));
    ok(std::fs::write(&files.key, server.key_pem));
    ok(std::fs::write(&files.client_ca, root.certificate_pem()));
    let root_crl = dir.path().join("root.crl");
    ok(std::fs::write(&root_crl, ok(root.empty_crl_pem(start))));
    ok(write_crl(
        enroller.enrollments(),
        &signer_again,
        (&root_crl, &files.client_crl),
        start,
    ));
    let tls_server = Arc::new(ok(TlsServer::load(files)));
    let socket = ok(std::net::TcpListener::bind("127.0.0.1:0"));
    let port = ok(socket.local_addr()).port();
    let served = Arc::clone(&plane);
    std::thread::spawn(move || {
        serve_tls(
            socket,
            Limits::standard(),
            true,
            tls_server,
            |_| {},
            move |req| {
                if req.head.path == "/whoami" {
                    return plain(
                        200,
                        "OK",
                        &req.peer.client.and_then(|c| c.serial).unwrap_or_default(),
                    );
                }
                served.handle(req)
            },
        )
    });

    // Enroll the way `sluis login` does, but keep the result in memory. The
    // redemption takes no client certificate, so it doesn't go over the mTLS
    // socket here.
    let secret = ok(enroller.enrollments().mint(
        "build-agent",
        "admin",
        (start, DEFAULT_TTL_SECONDS),
        false,
    ));
    let (key, csr) = ok(new_request("sluis client"));
    let response = plane.handle(Request {
        head: RequestHead {
            method: "POST".to_string(),
            path: ENROLL_PATH.to_string(),
            headers: vec![(PROTOCOL_HEADER.to_string(), PROTOCOL_VERSION.to_string())],
        },
        body: redemption_body(&secret, &csr).into_bytes(),
        peer: Peer {
            addr: Some(ok("192.0.2.1:40000".parse())),
            ..Peer::default()
        },
    });
    assert_eq!(
        response.status,
        200,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    let issued = ok(parse_issued(&response.body));
    let tls = ok(TlsClient::with_pem(
        &root.certificate_pem(),
        &format!("{}{}", issued.certificate, issued.chain),
        &key,
    ));
    World {
        _dir: dir,
        enroller,
        root: root.certificate_pem(),
        port,
        tls,
        record: Enrolled {
            control: format!("https://127.0.0.1:{port}"),
            name: issued.name,
            issued: start,
            expires: issued.expires,
            attempt: 0,
            failure: String::new(),
        },
    }
}

/// The serial of the certificate `tls` presents, as the server sees it.
fn serial(world: &World) -> String {
    let response = ok(fetch_via(
        Some(&world.tls),
        "127.0.0.1",
        world.port,
        "/whoami",
        &[],
        &Limits::standard(),
    ));
    String::from_utf8_lossy(&response.body).to_string()
}

#[test]
fn before_half_of_its_life_a_certificate_is_left_alone() {
    let mut world = world("renewal-early");
    let before = serial(&world);
    assert!(!before.is_empty());
    let record = world.record.clone();
    let seen = look(&world.tls, &world.root, &mut world.record, one_day_on);
    // Due in three and a half days: look again in an hour, the longest wait.
    assert_eq!(seen, Look::Waiting(3600));
    assert_eq!(world.record, record);
    assert_eq!(serial(&world), before);
}

#[test]
fn after_half_of_its_life_it_is_renewed_in_memory_and_the_next_connection_uses_it() {
    let mut world = world("renewal-due");
    let before = serial(&world);
    let due = world.record.renew_at();
    let seen = look(&world.tls, &world.root, &mut world.record, four_days_on);
    assert_eq!(seen, Look::Renewed);
    // A different certificate, on the same client, from the next connection.
    let after = serial(&world);
    assert!(!after.is_empty());
    assert_ne!(after, before);
    // The record follows it: issued when the clock said, due later than before.
    assert!(world.record.issued >= four_days_on().saturating_sub(5));
    assert!(world.record.renew_at() > due);
    assert_eq!(world.record.name, "build-agent");
    // And it is not due again straight away.
    let again = look(&world.tls, &world.root, &mut world.record, four_days_on);
    assert!(matches!(again, Look::Waiting(_)), "{again:?}");
    assert_eq!(serial(&world), after);
}

#[test]
fn the_renewed_certificate_renews_again() {
    let mut world = world("renewal-twice");
    let first = serial(&world);
    assert_eq!(
        look(&world.tls, &world.root, &mut world.record, four_days_on),
        Look::Renewed
    );
    let second = serial(&world);
    // A week later, the second certificate is due too.
    assert_eq!(
        look(&world.tls, &world.root, &mut world.record, eleven_days_on),
        Look::Renewed
    );
    let third = serial(&world);
    assert_ne!(first, second);
    assert_ne!(second, third);
    assert_ne!(first, third);
}

#[test]
fn a_refused_renewal_fails_and_leaves_the_certificate_in_force() {
    let mut world = world("renewal-refused");
    let before = serial(&world);
    let record = world.record.clone();
    // The server forgets the client (revoked, the CRL not yet rewritten): it
    // still connects, but the renewal is refused.
    ok(world.enroller.enrollments().revoke("build-agent", now()));
    let seen = look(&world.tls, &world.root, &mut world.record, four_days_on);
    match seen {
        Look::Failed(why) => assert!(why.contains("403"), "{why}"),
        other => unreachable!("expected a refusal, got {other:?}"),
    }
    // Nothing changed: the old certificate and its record stay, to retry.
    assert_eq!(world.record, record);
    assert_eq!(serial(&world), before);
}
