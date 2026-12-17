//! mTLS on a sluis server's listeners (E8-S1, #141; ADR-0007): a client
//! without a certificate from sluis's CA, or with a revoked one, fails the
//! handshake and reaches no handler; a new CRL takes effect without a
//! restart. The certificates are fixtures (`tools/mtls-fixtures.sh`).

use sluis_core::http::Limits;
use sluis_core::http::client::{FetchError, fetch_plain, fetch_via, post_via};
use sluis_core::http::server::{serve_tls, text};
use sluis_core::http::tls::{ClientFiles, Refresh, ServerFiles, TlsClient, TlsNote, TlsServer};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/mtls")
        .join(name)
}

fn server_files(crl: &Path) -> ServerFiles {
    ServerFiles {
        cert: fixture("server.pem"),
        key: fixture("server.key"),
        client_ca: fixture("ca.pem"),
        client_crl: crl.to_path_buf(),
    }
}

/// A client of sluis's CA presenting `name`'s certificate.
fn client(name: &str) -> TlsClient {
    ok(TlsClient::with_pinned_ca(&ClientFiles {
        server_ca: fixture("ca.pem"),
        cert: fixture(&format!("{name}.pem")),
        key: fixture(&format!("{name}.key")),
    }))
}

/// A listener on a free port that answers everything `200 hello` and counts
/// the requests that reached it, with every note it made.
struct Listener {
    port: u16,
    handled: Arc<AtomicUsize>,
    notes: Arc<Mutex<Vec<TlsNote>>>,
}

impl Listener {
    /// The notes about the TLS files.
    fn file_notes(&self) -> Vec<Refresh> {
        ok(self.notes.lock())
            .iter()
            .filter_map(|n| match n {
                TlsNote::Files(r) => Some(r.clone()),
                TlsNote::Handshake { .. } => None,
            })
            .collect()
    }

    /// The refused handshakes reported: reason and how many were left out.
    fn refusals(&self) -> Vec<(String, u64)> {
        ok(self.notes.lock())
            .iter()
            .filter_map(|n| match n {
                TlsNote::Handshake {
                    peer,
                    reason,
                    left_out,
                    ..
                } => {
                    assert!(peer.starts_with("127.0.0.1:"), "{peer}");
                    Some((reason.clone(), *left_out))
                }
                TlsNote::Files(_) => None,
            })
            .collect()
    }

    /// Wait until `count` refusals have been reported (the note comes from
    /// the connection's thread, after the client saw the refusal).
    fn await_refusals(&self, count: usize) -> Vec<(String, u64)> {
        let started = std::time::Instant::now();
        while self.refusals().len() < count {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "{:?}",
                self.refusals()
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        self.refusals()
    }
}

fn listener(crl: &Path) -> Listener {
    listener_reporting_every(crl, std::time::Duration::from_secs(60))
}

fn listener_reporting_every(crl: &Path, every: std::time::Duration) -> Listener {
    let tls = Arc::new(ok(TlsServer::load(server_files(crl))).with_report_interval(every));
    let socket = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(socket.local_addr()).port();
    let handled = Arc::new(AtomicUsize::new(0));
    let notes = Arc::new(Mutex::new(Vec::new()));
    let (count, heard) = (Arc::clone(&handled), Arc::clone(&notes));
    std::thread::spawn(move || {
        serve_tls(
            socket,
            Limits::standard(),
            true,
            tls,
            move |note| ok(heard.lock()).push(note),
            move |_req| {
                count.fetch_add(1, Ordering::SeqCst);
                text(200, "OK", "hello\n")
            },
        )
    });
    Listener {
        port,
        handled,
        notes,
    }
}

fn get(tls: &TlsClient, port: u16, path: &str) -> Result<u16, FetchError> {
    fetch_via(Some(tls), "127.0.0.1", port, path, &[], &Limits::standard()).map(|r| r.status)
}

#[test]
fn a_client_of_the_ca_is_answered() {
    let server = listener(&fixture("ca.crl"));
    assert_eq!(ok(get(&client("client"), server.port, "/npm/ms")), 200);
    // By name as well as by address: the server certificate covers both.
    let by_name = fetch_via(
        Some(&client("client")),
        "localhost",
        server.port,
        "/npm/ms",
        &[],
        &Limits::standard(),
    );
    assert_eq!(ok(by_name).status, 200);
    let posted = post_via(
        Some(&client("client")),
        "127.0.0.1",
        server.port,
        "/control/v1/audit-log",
        &[],
        b"{}",
        &Limits::standard(),
    );
    assert_eq!(ok(posted).status, 200);
    assert_eq!(server.handled.load(Ordering::SeqCst), 3);
}

/// A listener whose handler answers who the request came from.
fn who_listener(tls: bool) -> u16 {
    let socket = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(socket.local_addr()).port();
    let answer = |req: sluis_core::http::server::Request| {
        text(200, "OK", req.peer.subject().unwrap_or("anonymous"))
    };
    if tls {
        let server = Arc::new(ok(TlsServer::load(server_files(&fixture("ca.crl")))));
        std::thread::spawn(move || {
            serve_tls(socket, Limits::standard(), false, server, |_| {}, answer)
        });
    } else {
        std::thread::spawn(move || {
            sluis_core::http::server::serve_with(socket, Limits::standard(), false, answer)
        });
    }
    port
}

#[test]
fn a_request_carries_its_certificate_name_never_its_address() {
    // Over mTLS: the common name of the client certificate (the gate's
    // `downloads` log records it, ADR-0023).
    let port = who_listener(true);
    let over_tls = ok(fetch_via(
        Some(&client("client")),
        "127.0.0.1",
        port,
        "/",
        &[],
        &Limits::standard(),
    ));
    assert_eq!(String::from_utf8_lossy(&over_tls.body), "client");
    // Plain HTTP: no certificate, so anonymous; the address is never the
    // caller's name (#472).
    let port = who_listener(false);
    let plain = ok(fetch_plain(
        "127.0.0.1",
        port,
        "/",
        &[],
        &Limits::standard(),
    ));
    assert_eq!(String::from_utf8_lossy(&plain.body), "anonymous");
}

#[test]
fn the_common_name_is_read_from_der_and_nothing_else_is_trusted() {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    use sluis_core::http::tls::subject_common_name;
    for (file, name) in [("client.pem", "client"), ("server.pem", "server")] {
        let der = ok(CertificateDer::from_pem_file(fixture(file)));
        assert_eq!(subject_common_name(der.as_ref()).as_deref(), Some(name));
        // Every truncation of it, and garbage, gives no name and no panic.
        for cut in 0..der.len() {
            let _ = subject_common_name(der.get(..cut).unwrap_or(&[]));
        }
    }
    assert_eq!(subject_common_name(b""), None);
    assert_eq!(
        subject_common_name(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]),
        None
    );
    assert_eq!(subject_common_name(&[0x30, 0x02, 0x30, 0x00]), None);
}

#[test]
fn no_client_cert_refused() {
    let server = listener(&fixture("ca.crl"));
    // A TLS client that trusts the server but has no certificate of its own.
    let mut roots = rustls::RootCertStore::empty();
    let ca = ok(std::fs::read_to_string(fixture("ca.pem")));
    let der = ok(rustls::pki_types::pem::PemObject::from_pem_slice(
        ca.as_bytes(),
    ));
    ok(roots.add(der));
    let config = ok(rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions())
    .with_root_certificates(roots)
    .with_no_client_auth();
    let name = ok(rustls::pki_types::ServerName::try_from("localhost"));
    let conn = ok(rustls::ClientConnection::new(Arc::new(config), name));
    let sock = ok(TcpStream::connect(("127.0.0.1", server.port)));
    let mut stream = rustls::StreamOwned::new(conn, sock);
    // TLS 1.3: the client's side of the handshake completes before the
    // server has judged it, so the refusal arrives as the first read.
    let sent =
        stream.write_all(b"GET /cargo/index/config.json HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let mut answer = Vec::new();
    let read = stream.read_to_end(&mut answer);
    assert!(
        sent.is_err() || read.is_err(),
        "refused in the handshake, got {}",
        String::from_utf8_lossy(&answer)
    );
    assert!(answer.is_empty());
    assert_eq!(server.handled.load(Ordering::SeqCst), 0);
}

#[test]
fn anonymous_metadata_refused() {
    // Plain HTTP to the TLS port: not even cargo's config.json, which
    // layer 3 answers without a token, gets an answer here.
    let server = listener(&fixture("ca.crl"));
    let r = fetch_plain(
        "127.0.0.1",
        server.port,
        "/cargo/index/config.json",
        &[],
        &Limits::standard(),
    );
    assert!(r.is_err(), "{r:?}");
    assert_eq!(server.handled.load(Ordering::SeqCst), 0);
}

#[test]
fn a_revoked_certificate_is_refused() {
    let server = listener(&fixture("ca.crl"));
    assert!(get(&client("revoked"), server.port, "/npm/ms").is_err());
    assert_eq!(server.handled.load(Ordering::SeqCst), 0);
}

#[test]
fn a_certificate_from_another_ca_is_refused() {
    let server = listener(&fixture("ca.crl"));
    let stranger = ok(TlsClient::with_pinned_ca(&ClientFiles {
        server_ca: fixture("ca.pem"),
        cert: fixture("stranger.pem"),
        key: fixture("stranger.key"),
    }));
    assert!(get(&stranger, server.port, "/npm/ms").is_err());
    assert_eq!(server.handled.load(Ordering::SeqCst), 0);
}

fn fixture_text(name: &str) -> String {
    ok(std::fs::read_to_string(fixture(name)))
}

/// A client built from PEM text, as a `--no-cache` proxy has it after
/// enrolling (#338), is as good as one built from the files.
#[test]
fn a_client_from_pem_text_is_accepted_like_one_from_files() {
    let server = listener(&fixture("ca.crl"));
    let from_text = ok(TlsClient::with_pem(
        &fixture_text("ca.pem"),
        &fixture_text("client.pem"),
        &fixture_text("client.key"),
    ));
    assert_eq!(ok(get(&from_text, server.port, "/npm/ms")), 200);
    let stranger = ok(TlsClient::with_pem(
        &fixture_text("ca.pem"),
        &fixture_text("stranger.pem"),
        &fixture_text("stranger.key"),
    ));
    assert!(get(&stranger, server.port, "/npm/ms").is_err());
}

#[test]
fn pem_text_without_a_ca_a_certificate_or_a_key_is_refused() {
    let (ca, cert, key) = (
        fixture_text("ca.pem"),
        fixture_text("client.pem"),
        fixture_text("client.key"),
    );
    assert!(TlsClient::with_pem("", &cert, &key).is_err());
    assert!(TlsClient::with_pem(&ca, "", &key).is_err());
    assert!(TlsClient::with_pem(&ca, &cert, "").is_err());
    // A key that is not the certificate's is refused when the client is built.
    assert!(TlsClient::with_pem(&ca, &cert, &fixture_text("stranger.key")).is_err());
}

/// A renewed certificate reaches every clone of the client at its next
/// connection, with no file involved (#338).
#[test]
fn replacing_the_certificate_reaches_every_clone() {
    let server = listener(&fixture("ca.crl"));
    let held = client("revoked");
    let clone = held.clone();
    assert!(get(&held, server.port, "/npm/ms").is_err());
    held.replace(&client("client"));
    assert_eq!(ok(get(&held, server.port, "/npm/ms")), 200);
    assert_eq!(ok(get(&clone, server.port, "/npm/ms")), 200);
}

#[test]
fn the_client_refuses_a_server_its_ca_did_not_sign() {
    // The downstream pins sluis's CA: a server certificate from any other
    // CA, public ones included, is refused (#208 adds the public option).
    let server = listener(&fixture("ca.crl"));
    let pinned_elsewhere = ok(TlsClient::with_pinned_ca(&ClientFiles {
        server_ca: fixture("other-ca.pem"),
        cert: fixture("client.pem"),
        key: fixture("client.key"),
    }));
    assert!(get(&pinned_elsewhere, server.port, "/npm/ms").is_err());
    assert!(get(&ok(TlsClient::with_mozilla_roots()), server.port, "/npm/ms").is_err());
    assert_eq!(server.handled.load(Ordering::SeqCst), 0);
}

#[test]
fn a_new_crl_takes_effect_without_a_restart() {
    let dir = std::env::temp_dir().join(format!("sluis-mtls-crl-{}", std::process::id()));
    ok(std::fs::create_dir_all(&dir));
    let crl = dir.join("client.crl");
    ok(std::fs::copy(fixture("empty.crl"), &crl));
    let server = listener(&crl);
    assert_eq!(ok(get(&client("revoked"), server.port, "/npm/ms")), 200);

    ok(std::fs::copy(fixture("ca.crl"), &crl));
    assert!(get(&client("revoked"), server.port, "/npm/ms").is_err());
    assert_eq!(ok(get(&client("client"), server.port, "/npm/ms")), 200);

    // A CRL that doesn't load leaves the one in force, and says so.
    ok(std::fs::write(&crl, "not a CRL\n"));
    assert!(get(&client("revoked"), server.port, "/npm/ms").is_err());
    let notes = server.file_notes();
    assert_eq!(notes.first(), Some(&Refresh::Loaded));
    assert!(
        matches!(notes.get(1), Some(Refresh::Refused(why)) if why.contains("no CRL")),
        "{notes:?}"
    );
    ok(std::fs::remove_dir_all(&dir));
}

#[test]
fn a_server_without_its_files_does_not_start() {
    let missing = ServerFiles {
        client_crl: fixture("absent.crl"),
        ..server_files(&fixture("ca.crl"))
    };
    let error = ok(TlsServer::load(missing).map(|_| ()).err().ok_or("loaded"));
    assert!(error.contains("absent.crl"), "{error}");
    // A CA certificate is not a CRL.
    assert!(TlsServer::load(server_files(&fixture("ca.pem"))).is_err());
}

#[test]
fn a_trickled_handshake_is_cut_off_in_time() {
    // Each byte arrives within the per-read timeout, so only a deadline on
    // the whole handshake stops the client holding the connection.
    let tls = Arc::new(ok(TlsServer::load(server_files(&fixture("ca.crl")))));
    let socket = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(socket.local_addr()).port();
    let limits = Limits {
        io_timeout: std::time::Duration::from_millis(400),
        ..Limits::standard()
    };
    std::thread::spawn(move || {
        serve_tls(
            socket,
            limits,
            false,
            tls,
            |_| {},
            |_req| text(200, "OK", "hello\n"),
        )
    });
    let mut sock = ok(TcpStream::connect(("127.0.0.1", port)));
    // A handshake record that announces 512 bytes, then sends them slowly.
    ok(sock.write_all(&[0x16, 0x03, 0x01, 0x02, 0x00]));
    let started = std::time::Instant::now();
    let mut closed = false;
    while started.elapsed() < std::time::Duration::from_secs(3) {
        std::thread::sleep(std::time::Duration::from_millis(150));
        if sock.write_all(&[0x01]).is_err() {
            closed = true;
            break;
        }
    }
    assert!(closed, "the server kept a trickled handshake open for 3 s");
}

#[test]
fn a_refused_handshake_is_reported_with_its_reason() {
    let server = listener(&fixture("ca.crl"));
    assert!(get(&client("revoked"), server.port, "/npm/ms").is_err());
    assert_eq!(server.await_refusals(1), vec![("revoked".to_string(), 0)]);

    let other = listener(&fixture("ca.crl"));
    let stranger = ok(TlsClient::with_pinned_ca(&ClientFiles {
        server_ca: fixture("ca.pem"),
        cert: fixture("stranger.pem"),
        key: fixture("stranger.key"),
    }));
    assert!(get(&stranger, other.port, "/npm/ms").is_err());
    assert_eq!(other.await_refusals(1), vec![("unknown CA".to_string(), 0)]);
}

#[test]
fn a_flood_of_refusals_from_one_peer_is_reported_once_per_interval() {
    let every = std::time::Duration::from_millis(500);
    let server = listener_reporting_every(&fixture("ca.crl"), every);
    let started = std::time::Instant::now();
    for _ in 0..200 {
        assert!(get(&client("revoked"), server.port, "/npm/ms").is_err());
    }
    // However long the flood took, at most one line per interval, plus the first.
    let windows = started.elapsed().as_millis() / every.as_millis() + 1;
    let reported = server.await_refusals(1);
    assert!(
        reported.len() as u128 <= windows,
        "{} lines",
        reported.len()
    );
    // After the interval, the next one says how many were left out: every
    // refusal is either reported or counted in a later report.
    std::thread::sleep(every);
    assert!(get(&client("revoked"), server.port, "/npm/ms").is_err());
    let accounted = || {
        let all = server.refusals();
        all.len() + all.iter().map(|(_, n)| *n as usize).sum::<usize>()
    };
    let waiting = std::time::Instant::now();
    while accounted() < 201 && waiting.elapsed() < std::time::Duration::from_secs(5) {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(accounted(), 201, "{:?}", server.refusals());
}

#[test]
fn a_refused_crl_is_reported_again_until_it_is_fixed() {
    let dir = std::env::temp_dir().join(format!("sluis-mtls-rereport-{}", std::process::id()));
    ok(std::fs::create_dir_all(&dir));
    let crl = dir.join("client.crl");
    ok(std::fs::copy(fixture("ca.crl"), &crl));
    let every = std::time::Duration::from_millis(300);
    let server = listener_reporting_every(&crl, every);
    ok(std::fs::write(&crl, "not a CRL\n"));
    let refused = |server: &Listener| {
        server
            .file_notes()
            .iter()
            .filter(|n| matches!(n, Refresh::Refused(_)))
            .count()
    };
    assert_eq!(ok(get(&client("client"), server.port, "/npm/ms")), 200);
    // Within the interval: reported once.
    assert_eq!(ok(get(&client("client"), server.port, "/npm/ms")), 200);
    assert_eq!(refused(&server), 1);
    // After it: again, while the file is still broken.
    std::thread::sleep(every);
    assert_eq!(ok(get(&client("client"), server.port, "/npm/ms")), 200);
    assert_eq!(refused(&server), 2);
    // Fixed: loaded, and no more reports.
    ok(std::fs::copy(fixture("empty.crl"), &crl));
    assert_eq!(ok(get(&client("client"), server.port, "/npm/ms")), 200);
    std::thread::sleep(every);
    assert_eq!(ok(get(&client("client"), server.port, "/npm/ms")), 200);
    assert_eq!(refused(&server), 2);
    assert_eq!(server.file_notes().last(), Some(&Refresh::Loaded));
    ok(std::fs::remove_dir_all(&dir));
}

/// The log store's HTTPS transport (ADR-0023) carries db-core's S3 exchange
/// over sluis's own TLS client: against an mTLS listener of the test CA, a
/// request arrives whole and its answer comes back.
#[test]
fn the_log_store_speaks_s3_over_sluis_tls() {
    use db_core::storage::ingest::store::s3::{Endpoint, HttpRequest, Transport};
    use sluis_core::objstore::Https;
    let tls = Arc::new(ok(TlsServer::load(server_files(&fixture("ca.crl")))));
    let socket = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(socket.local_addr()).port();
    std::thread::spawn(move || {
        serve_tls(
            socket,
            Limits::standard(),
            true,
            tls,
            |_| {},
            |req| {
                let body = format!(
                    "{} {} {} {}",
                    req.head.method,
                    req.head.path,
                    req.body.len(),
                    req.peer.subject().unwrap_or_default()
                );
                text(200, "OK", &body)
            },
        )
    });
    let https = Https::new(client("client"));
    let request = HttpRequest {
        method: "PUT".to_string(),
        endpoint: Endpoint {
            https: true,
            host: "127.0.0.1".to_string(),
            port,
        },
        target: "/bucket/served/manifest.json".to_string(),
        headers: vec![("x-amz-content-sha256".to_string(), "UNSIGNED".to_string())],
        body: b"{\"v\":1}".to_vec(),
    };
    let response = ok(https.send(&request));
    assert_eq!(response.status, 200);
    assert_eq!(
        String::from_utf8_lossy(&response.body),
        "PUT /bucket/served/manifest.json 7 client"
    );
    // A server the client's roots don't vouch for is an error, not an answer.
    let stranger = Https::new(ok(TlsClient::with_mozilla_roots()));
    assert!(stranger.send(&request).is_err());
}
