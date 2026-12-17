//! Every request is identified by what it presented, never by the address
//! it came from (#472, ADR-0036): a machine by its certificate fingerprint,
//! the CA's fingerprint and its enrolment; a human by the Okta `sub` and
//! the session; else anonymous.

use crate::tmp::TempDir;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use sluis_core::enroll::{DEFAULT_TTL_SECONDS, Enrollments, Held};
use sluis_core::http::Limits;
use sluis_core::http::client::fetch_via;
use sluis_core::http::server::{serve_tls, text};
use sluis_core::http::tls::{ClientFiles, ServerFiles, TlsClient, TlsNote, TlsServer, client_cert};
use sluis_core::identity::{ClientCert, Human, Identity};
use sluis_core::json::{Value, parse};
use sluis_core::logs::{Log, SyncPolicy};
use sluis_core::x509::{Ca, Issued, pem};
use std::net::TcpListener;
use std::path::Path;
use std::sync::{Arc, Mutex};

const NOW: i64 = 1_800_000_000;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn now() -> i64 {
    sluis_core::clock::now_unix()
}

fn field(v: &Value, name: &str) -> Option<String> {
    v.get(name).and_then(Value::as_str).map(str::to_string)
}

fn as_object(fields: Vec<(String, Value)>) -> Value {
    Value::Object(fields)
}

/// The columns every kind writes, in order.
const COLUMNS: [&str; 8] = [
    "identity-kind",
    "name",
    "cert-fingerprint",
    "issuer-fingerprint",
    "enrolment-id",
    "cert-serial",
    "okta-sub",
    "session-id",
];

#[test]
fn every_kind_writes_the_same_columns_and_no_address() {
    let machine = Identity::Machine {
        cert: ClientCert {
            fingerprint: "f".repeat(64),
            issuer_fingerprint: Some("c".repeat(64)),
            name: Some("build-1".to_string()),
            serial: Some("0a".to_string()),
        },
        enrolment_id: Some("e-1".to_string()),
    };
    let human = Identity::Human(Human {
        sub: "okta|sub-1".to_string(),
        session_id: "0123456789abcdef".to_string(),
    });
    let local = Identity::Local("ilja".to_string());
    let cases = [
        (&machine, "machine", "build-1"),
        (&human, "human", "okta|sub-1"),
        (&local, "local", "ilja"),
        (&Identity::Anonymous, "anonymous", ""),
    ];
    for (identity, kind, name) in cases {
        let fields = identity.fields();
        let keys: Vec<&str> = fields.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, COLUMNS, "{kind}");
        let row = as_object(fields);
        assert_eq!(identity.kind(), kind);
        assert_eq!(field(&row, "identity-kind").as_deref(), Some(kind));
        assert_eq!(field(&row, "name").unwrap_or_default(), name);
        assert!(row.get("peer").is_none() && row.get("who").is_none());
    }
    let row = as_object(machine.fields());
    assert_eq!(field(&row, "cert-fingerprint"), Some("f".repeat(64)));
    assert_eq!(field(&row, "issuer-fingerprint"), Some("c".repeat(64)));
    assert_eq!(field(&row, "enrolment-id").as_deref(), Some("e-1"));
    assert_eq!(field(&row, "cert-serial").as_deref(), Some("0a"));
    assert_eq!(row.get("okta-sub"), Some(&Value::Null));
    let row = as_object(human.fields());
    assert_eq!(field(&row, "okta-sub").as_deref(), Some("okta|sub-1"));
    assert_eq!(
        field(&row, "session-id").as_deref(),
        Some("0123456789abcdef")
    );
    assert_eq!(row.get("cert-fingerprint"), Some(&Value::Null));
    let row = as_object(Identity::Anonymous.fields());
    assert!(
        COLUMNS[1..]
            .iter()
            .all(|k| row.get(k) == Some(&Value::Null))
    );
}

#[test]
fn a_session_id_names_the_session_and_not_the_token() {
    let id = sluis_core::sso::session_id("secret-session-token");
    assert_eq!(id.len(), 16);
    assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(!id.contains("secret"));
    assert_eq!(id, sluis_core::sso::session_id("secret-session-token"));
    assert_ne!(id, sluis_core::sso::session_id("another-token"));
}

/// A client key (PKCS #8 PEM) and its public point.
fn client_key() -> (String, Vec<u8>) {
    let rng = SystemRandom::new();
    let document = ok(EcdsaKeyPair::generate_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        &rng,
    ));
    let pair = ok(EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        document.as_ref(),
        &rng,
    ));
    (
        pem("PRIVATE KEY", document.as_ref()),
        pair.public_key().as_ref().to_vec(),
    )
}

fn der(certificate_pem: &str) -> CertificateDer<'static> {
    ok(CertificateDer::from_pem_slice(certificate_pem.as_bytes()))
}

/// A server of `ca` in `dir`, its CRL revoking what `store` revoked.
fn server_files(dir: &Path, ca: &Ca, store: &Enrollments) -> ServerFiles {
    let server = ok(ca.issue_server(&["127.0.0.1".to_string()], now()));
    let files = ServerFiles {
        cert: dir.join("server.pem"),
        key: dir.join("server.key"),
        client_ca: dir.join("ca.pem"),
        client_crl: dir.join("ca.crl"),
    };
    ok(std::fs::write(&files.cert, server.certificate_pem));
    ok(std::fs::write(&files.key, server.key_pem));
    ok(std::fs::write(&files.client_ca, ca.certificate_pem()));
    let crl = ok(ca.crl_pem(now(), 1, &store.revoked(now())));
    ok(std::fs::write(&files.client_crl, crl));
    files
}

/// Enrol `name` in `store` and issue it a certificate of `ca`, recorded as
/// the enroller records it. The client presenting it pins `server_ca`.
fn enrolled(dir: &Path, store: &Enrollments, ca: &Ca, name: &str) -> (Issued, TlsClient) {
    let secret = ok(store.mint(name, "admin", (NOW, DEFAULT_TTL_SECONDS), false));
    let redeemed = ok(store.redeem(&secret, NOW));
    ok(store.claim(&redeemed, NOW));
    let (key_pem, point) = client_key();
    let issued = ok(ca.issue_enrolled(name, &point, now(), 7));
    let held = Held {
        serial: issued.serial.clone(),
        expires: now().saturating_add(7 * 86_400),
        fingerprint: Some(issued.fingerprint.clone()),
        issuer_fingerprint: Some(ca.fingerprint()),
    };
    ok(store.issued(name, held, NOW));
    ok(std::fs::write(dir.join("ca.pem"), ca.certificate_pem()));
    let (cert, key) = (
        dir.join(format!("{name}.pem")),
        dir.join(format!("{name}.key")),
    );
    ok(std::fs::write(&cert, &issued.certificate_pem));
    ok(std::fs::write(&key, key_pem));
    let tls = ok(TlsClient::with_pinned_ca(&ClientFiles {
        server_ca: dir.join("ca.pem"),
        cert,
        key,
    }));
    (issued, tls)
}

/// A listener that answers each request with the identity fields it would
/// log, keeping the TLS notes.
fn listen(files: ServerFiles, store: Enrollments) -> (u16, Arc<Mutex<Vec<TlsNote>>>) {
    let tls = Arc::new(ok(TlsServer::load(files)).with_enrollments(store));
    let socket = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(socket.local_addr()).port();
    let notes = Arc::new(Mutex::new(Vec::new()));
    let heard = Arc::clone(&notes);
    std::thread::spawn(move || {
        serve_tls(
            socket,
            Limits::standard(),
            true,
            tls,
            move |note| ok(heard.lock()).push(note),
            |req| {
                text(
                    200,
                    "OK",
                    &as_object(req.peer.identity().fields()).to_json(),
                )
            },
        )
    });
    (port, notes)
}

fn ask(tls: &TlsClient, port: u16) -> Result<Value, String> {
    let response = fetch_via(Some(tls), "127.0.0.1", port, "/", &[], &Limits::standard())
        .map_err(|e| format!("{e:?}"))?;
    let body = String::from_utf8_lossy(&response.body).to_string();
    assert!(!body.contains("127.0.0.1"), "{body}");
    parse(&response.body).map_err(|e| format!("{e:?}"))
}

/// Both mTLS listeners (7272 and 7273) are `serve_tls` with the enrolments
/// (`server_tls` in the CLI): what one names, the other names alike.
#[test]
fn a_machine_is_named_by_fingerprint_issuer_and_enrolment_as_its_record_holds() {
    let dir = TempDir::new("identity-machine");
    let store = ok(Enrollments::open(&dir.path().join("enroll")));
    let ca = ok(Ca::generate("sluis CA", now()));
    let files = server_files(dir.path(), &ca, &store);
    let (issued, tls) = enrolled(dir.path(), &store, &ca, "build-1");
    let (port, _) = listen(files, store.clone());
    let row = ok(ask(&tls, port));
    let record = ok(store.client("build-1").ok_or("no record"));
    let held = ok(record.certificates.first().ok_or("no certificate"));
    assert_eq!(field(&row, "identity-kind").as_deref(), Some("machine"));
    assert_eq!(field(&row, "name").as_deref(), Some("build-1"));
    assert_eq!(
        field(&row, "cert-fingerprint"),
        Some(issued.fingerprint.clone())
    );
    assert_eq!(field(&row, "cert-fingerprint"), held.fingerprint);
    assert_eq!(field(&row, "issuer-fingerprint"), Some(ca.fingerprint()));
    assert_eq!(field(&row, "issuer-fingerprint"), held.issuer_fingerprint);
    assert_eq!(
        field(&row, "enrolment-id"),
        Some(record.enrolment_id.clone())
    );
    assert_eq!(field(&row, "cert-serial"), Some(issued.serial));
}

#[test]
fn a_certificate_not_on_record_is_a_machine_without_an_enrolment() {
    let dir = TempDir::new("identity-unenrolled");
    let store = ok(Enrollments::open(&dir.path().join("enroll")));
    let ca = ok(Ca::generate("sluis CA", now()));
    let files = server_files(dir.path(), &ca, &store);
    let (_, tls) = enrolled(dir.path(), &store, &ca, "build-1");
    // Another server's store has never heard of it.
    let elsewhere = ok(Enrollments::open(&dir.path().join("elsewhere")));
    let (port, _) = listen(files, elsewhere);
    let row = ok(ask(&tls, port));
    assert_eq!(field(&row, "identity-kind").as_deref(), Some("machine"));
    assert_eq!(field(&row, "cert-fingerprint").map(|f| f.len()), Some(64));
    assert_eq!(row.get("enrolment-id"), Some(&Value::Null));
}

#[test]
fn a_revoked_certificate_is_logged_with_its_fingerprint_and_the_record_keeps_the_revocation() {
    let dir = TempDir::new("identity-revoked");
    let store = ok(Enrollments::open(&dir.path().join("enroll")));
    let ca = ok(Ca::generate("sluis CA", now()));
    let (issued, tls) = enrolled(dir.path(), &store, &ca, "build-1");
    assert_eq!(store.revoke("build-1", NOW), Ok(1));
    let files = server_files(dir.path(), &ca, &store);
    let (port, notes) = listen(files, store.clone());
    assert!(ask(&tls, port).is_err());
    let started = std::time::Instant::now();
    let refused = loop {
        let found = ok(notes.lock()).iter().find_map(|n| match n {
            TlsNote::Handshake {
                reason,
                client,
                enrolment_id,
                ..
            } => Some((reason.clone(), client.clone(), enrolment_id.clone())),
            TlsNote::Files(_) => None,
        });
        if let Some(found) = found {
            break found;
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let record = ok(store.client("build-1").ok_or("no record"));
    let (reason, client, enrolment) = refused;
    assert_eq!(reason, "revoked");
    let client = ok(client.ok_or("no certificate in the note"));
    assert_eq!(client.fingerprint, issued.fingerprint);
    assert_eq!(client.issuer_fingerprint, Some(ca.fingerprint()));
    assert_eq!(client.name.as_deref(), Some("build-1"));
    assert_eq!(enrolment, Some(record.enrolment_id));
    assert_eq!(record.revoked, Some(NOW));
    assert!(!record.live);
}

#[test]
fn a_serial_reused_under_another_ca_is_another_certificate() {
    let (_, point) = client_key();
    let first = ok(Ca::generate("sluis CA", now()));
    let second = ok(Ca::generate("sluis CA", now()));
    let (a, b) = (
        ok(first.issue_enrolled("build-1", &point, now(), 7)),
        ok(second.issue_enrolled("build-1", &point, now(), 7)),
    );
    let trusted = [
        der(&first.certificate_pem()),
        der(&second.certificate_pem()),
    ];
    let of =
        |issued: &Issued| ok(client_cert(&[der(&issued.certificate_pem)], &trusted).ok_or("none"));
    let (a_cert, b_cert) = (of(&a), of(&b));
    // Same name, same key, both CAs called the same: told apart by the
    // fingerprints of the certificate and of the CA that issued it.
    assert_eq!(a_cert.fingerprint, a.fingerprint);
    assert_ne!(a_cert.fingerprint, b_cert.fingerprint);
    assert_eq!(a_cert.issuer_fingerprint, Some(first.fingerprint()));
    assert_eq!(b_cert.issuer_fingerprint, Some(second.fingerprint()));
    // The issuer is found by its subject, so a CA it doesn't trust is none.
    let only_second = [der(&second.certificate_pem())];
    let stranger = client_cert(&[der(&a.certificate_pem)], &only_second);
    assert_eq!(stranger.map(|c| c.issuer_fingerprint), Some(None));

    // A record holding serial 0a from one CA does not take another CA's 0a.
    let dir = TempDir::new("identity-serial-reuse");
    let store = ok(Enrollments::open(&dir.path().join("enroll")));
    let secret = ok(store.mint("build-1", "admin", (NOW, DEFAULT_TTL_SECONDS), false));
    ok(store.claim(&ok(store.redeem(&secret, NOW)), NOW));
    let held = Held {
        serial: "0a".to_string(),
        expires: NOW.saturating_add(86_400),
        fingerprint: Some(a_cert.fingerprint.clone()),
        issuer_fingerprint: a_cert.issuer_fingerprint.clone(),
    };
    ok(store.issued("build-1", held, NOW));
    let presented = |cert: &ClientCert| ClientCert {
        serial: Some("0a".to_string()),
        ..cert.clone()
    };
    assert!(store.enrolment_of(&presented(&a_cert)).is_some());
    assert_eq!(store.enrolment_of(&presented(&b_cert)), None);
}

#[test]
fn renewal_keeps_the_enrolment_and_enrolling_again_retires_it() {
    let dir = TempDir::new("identity-renewal");
    let store = ok(Enrollments::open(&dir.path().join("enroll")));
    let secret = ok(store.mint("build-1", "admin", (NOW, DEFAULT_TTL_SECONDS), false));
    ok(store.claim(&ok(store.redeem(&secret, NOW)), NOW));
    let first = ok(store.client("build-1").ok_or("no record")).enrolment_id;
    assert_eq!(first.len(), 36, "{first}");
    for (serial, fingerprint) in [("01", "a"), ("02", "b"), ("03", "c")] {
        let held = Held {
            serial: serial.to_string(),
            expires: NOW.saturating_add(86_400),
            fingerprint: Some(fingerprint.repeat(64)),
            issuer_fingerprint: None,
        };
        ok(store.issued("build-1", held, NOW));
        let record = ok(store.client("build-1").ok_or("no record"));
        assert_eq!(record.enrolment_id, first, "renewed to {serial}");
    }
    // Each renewed certificate maps to the one enrolment.
    for fingerprint in ["a", "c"] {
        let cert = ClientCert {
            fingerprint: fingerprint.repeat(64),
            name: Some("build-1".to_string()),
            ..ClientCert::default()
        };
        assert_eq!(store.enrolment_of(&cert), Some(first.clone()));
    }

    assert_eq!(store.revoke("build-1", NOW), Ok(3));
    let again = ok(store.mint("build-1", "admin", (NOW, DEFAULT_TTL_SECONDS), true));
    ok(store.claim(&ok(store.redeem(&again, NOW)), NOW));
    let second = ok(store.client("build-1").ok_or("no record")).enrolment_id;
    assert_ne!(second, first);
    let retired = ok(store.retired(&first).ok_or("not retired"));
    assert_eq!(retired.name, "build-1");
    assert_eq!(retired.revoked, Some(NOW));
    assert_eq!(retired.certificates.len(), 3);
    assert!(store.retired("../clients/build-1").is_none());
}

#[test]
fn a_record_from_before_the_enrolment_id_gets_a_stable_one() {
    let dir = TempDir::new("identity-legacy");
    let store = ok(Enrollments::open(&dir.path().join("enroll")));
    let legacy = r#"{"name":"old-1","live":true,"invitation":"abc123","enrolled":1,"renewed":2,"serials":[{"serial":"0b","expires":9}]}"#;
    ok(std::fs::write(
        dir.path().join("enroll/clients/old-1.json"),
        legacy,
    ));
    let id = ok(store.client("old-1").ok_or("no record")).enrolment_id;
    assert_eq!(id.len(), 36, "{id}");
    assert_eq!(
        store.client("old-1").map(|c| c.enrolment_id),
        Some(id.clone())
    );
    // A legacy certificate, without a recorded fingerprint, matches by serial.
    let cert = ClientCert {
        fingerprint: "d".repeat(64),
        name: Some("old-1".to_string()),
        serial: Some("0b".to_string()),
        ..ClientCert::default()
    };
    assert_eq!(store.enrolment_of(&cert), Some(id));
}

#[test]
fn the_users_of_a_component_are_counted_by_enrolment() {
    let dir = TempDir::new("identity-served-users");
    let log = ok(Log::open(dir.path(), "downloads", SyncPolicy::Every));
    let purl = "pkg:cargo/rand@0.9.5";
    let row = |fields: &[(&str, &str)]| {
        let mut row = vec![("purl".to_string(), Value::String(purl.to_string()))];
        row.extend(
            fields
                .iter()
                .map(|(k, v)| (k.to_string(), Value::String(v.to_string()))),
        );
        row
    };
    // One enrolment over two renewed certificates; a second machine; a row
    // from before #472 that only has a name.
    ok(log.append(row(&[("enrolment-id", "e-1"), ("cert-fingerprint", "f1")])));
    ok(log.append(row(&[("enrolment-id", "e-1"), ("cert-fingerprint", "f2")])));
    ok(log.append(row(&[("cert-fingerprint", "f3")])));
    ok(log.append(row(&[("who", "alice")])));
    let users = sluis_core::review::served_users(Some(&log));
    let mut seen: Vec<&String> = ok(users.get(purl).ok_or("none")).iter().collect();
    seen.sort();
    assert_eq!(seen, ["alice", "e-1", "f3"]);
}
