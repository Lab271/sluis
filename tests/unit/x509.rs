//! The X.509 certificates and CRL sluis writes itself (ADR-0020, #267): a
//! real mTLS handshake accepts what they produce (webpki is the judge), and
//! where `openssl` is installed it agrees.

use crate::tmp::TempDir;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use sluis_core::http::Limits;
use sluis_core::http::client::{FetchError, fetch_via};
use sluis_core::http::server::{serve_tls, text};
use sluis_core::http::tls::{ClientFiles, ServerFiles, TlsClient, TlsServer};
use sluis_core::x509::{CLIENT_DAYS, Ca, SERVER_DAYS, pem};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

const NOW: i64 = 1_800_000_000; // 2027-01-15

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn names(hosts: &[&str]) -> Vec<String> {
    hosts.iter().map(|h| h.to_string()).collect()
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

/// What `sluis server init-tls` writes, for `hosts`, in `dir`.
fn write_server_files(dir: &Path, ca: &Ca, hosts: &[&str]) -> ServerFiles {
    let server = ok(ca.issue_server(&names(hosts), unix_now()));
    let files = ServerFiles {
        cert: dir.join("server.pem"),
        key: dir.join("server.key"),
        client_ca: dir.join("ca.pem"),
        client_crl: dir.join("ca.crl"),
    };
    ok(std::fs::write(&files.cert, server.certificate_pem));
    ok(std::fs::write(&files.key, server.key_pem));
    ok(std::fs::write(&files.client_ca, ca.certificate_pem()));
    ok(std::fs::write(
        &files.client_crl,
        ok(ca.empty_crl_pem(unix_now())),
    ));
    files
}

/// The real clock: webpki checks validity against it.
fn unix_now() -> i64 {
    sluis_core::clock::now_unix()
}

/// A client of `ca` named `who`, with its files in `dir`; it pins `server_ca`.
fn client(dir: &Path, ca: &Ca, server_ca: &Path, who: &str) -> TlsClient {
    let (key_pem, point) = client_key();
    let cert = dir.join(format!("{who}.pem"));
    let key = dir.join(format!("{who}.key"));
    ok(std::fs::write(
        &cert,
        ok(ca.issue_client(who, &point, unix_now())),
    ));
    ok(std::fs::write(&key, key_pem));
    ok(TlsClient::with_pinned_ca(&ClientFiles {
        server_ca: server_ca.to_path_buf(),
        cert,
        key,
    }))
}

fn serve(files: ServerFiles) -> u16 {
    let tls = Arc::new(ok(TlsServer::load(files)));
    let socket = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(socket.local_addr()).port();
    std::thread::spawn(move || {
        serve_tls(
            socket,
            Limits::standard(),
            true,
            tls,
            |_| {},
            |_req| text(200, "OK", "hello\n"),
        )
    });
    port
}

fn get(tls: &TlsClient, host: &str, port: u16) -> Result<u16, FetchError> {
    fetch_via(Some(tls), host, port, "/x", &[], &Limits::standard()).map(|r| r.status)
}

#[test]
fn a_server_with_the_generated_files_serves_a_client_of_the_same_ca() {
    let dir = TempDir::new("x509-serve");
    let ca = ok(Ca::generate("sluis CA", unix_now()));
    let files = write_server_files(dir.path(), &ca, &["localhost", "127.0.0.1"]);
    let port = serve(files.clone());
    let alice = client(dir.path(), &ca, &files.client_ca, "alice");
    // By address (an iPAddress name) and by name (a dNSName).
    assert_eq!(ok(get(&alice, "127.0.0.1", port)), 200);
    assert_eq!(ok(get(&alice, "localhost", port)), 200);
}

#[test]
fn a_client_of_another_ca_is_refused() {
    let dir = TempDir::new("x509-stranger");
    let ca = ok(Ca::generate("sluis CA", unix_now()));
    let files = write_server_files(dir.path(), &ca, &["127.0.0.1"]);
    let port = serve(files.clone());
    let other = ok(Ca::generate("sluis CA", unix_now()));
    // The same subject name, another key: the signature is what's checked.
    let stranger = client(dir.path(), &other, &files.client_ca, "stranger");
    assert!(get(&stranger, "127.0.0.1", port).is_err());
}

#[test]
fn a_server_certificate_for_other_names_is_refused() {
    let dir = TempDir::new("x509-names");
    let ca = ok(Ca::generate("sluis CA", unix_now()));
    let files = write_server_files(dir.path(), &ca, &["sluis.example.org"]);
    let port = serve(files.clone());
    let alice = client(dir.path(), &ca, &files.client_ca, "alice");
    assert!(get(&alice, "127.0.0.1", port).is_err());
}

#[test]
fn a_server_needs_a_name_and_each_name_must_be_one() {
    let ca = ok(Ca::generate("sluis CA", NOW));
    assert!(ca.issue_server(&[], NOW).is_err());
    for bad in [
        "",
        "has space",
        "a..b",
        "-a.example",
        "a.example.",
        "ex!ample",
        "*",
    ] {
        assert!(ca.issue_server(&names(&[bad]), NOW).is_err(), "{bad:?}");
    }
    let long = "a".repeat(65);
    assert!(ca.issue_server(&names(&[&long]), NOW).is_err());
    for good in [
        "localhost",
        "10.0.0.1",
        "::1",
        "2001:db8::7",
        "*.build.example.org",
        "sluis-1.example.org",
    ] {
        assert!(ca.issue_server(&names(&[good]), NOW).is_ok(), "{good:?}");
    }
}

#[test]
fn a_client_key_is_a_p256_point() {
    let ca = ok(Ca::generate("sluis CA", NOW));
    assert!(ca.issue_client("alice", &[], NOW).is_err());
    assert!(ca.issue_client("alice", &[4; 64], NOW).is_err());
    assert!(ca.issue_client("alice", &[2; 65], NOW).is_err());
    let (_, point) = client_key();
    assert!(ca.issue_client("alice", &point, NOW).is_ok());
    let long = "a".repeat(65);
    assert!(ca.issue_client(&long, &point, NOW).is_err());
}

#[test]
fn pem_lines_are_64_characters_at_most() {
    let text = pem("CERTIFICATE", &[7u8; 200]);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.first(), Some(&"-----BEGIN CERTIFICATE-----"));
    assert_eq!(lines.last(), Some(&"-----END CERTIFICATE-----"));
    assert!(lines.iter().all(|line| line.len() <= 64), "{lines:?}");
    assert_eq!(pem("X", &[]), "-----BEGIN X-----\n-----END X-----\n");
}

/// The DER inside a PEM.
fn der_of(pem_text: &str) -> Vec<u8> {
    let body: String = pem_text
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    ok(sluis_core::hash::from_base64(&body).ok_or("not base64"))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn times_from_2050_are_generalized() {
    // 2060-01-01T00:00:00Z.
    let later = 2_840_140_800;
    let early = ok(Ca::generate("sluis CA", NOW)).certificate_pem();
    assert!(contains(&der_of(&early), b"\x17\x0d2701"), "UTCTime");
    let late = ok(Ca::generate("sluis CA", later)).certificate_pem();
    assert!(contains(&der_of(&late), b"\x18\x0f2059"), "GeneralizedTime");
}

fn openssl(dir: &Path, args: &[&str]) -> Option<std::process::Output> {
    Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .ok()
}

#[test]
fn openssl_agrees_where_it_is_installed() {
    let dir = TempDir::new("x509-openssl");
    let ca = ok(Ca::generate("sluis CA", unix_now()));
    write_server_files(dir.path(), &ca, &["sluis.example.org", "10.1.2.3"]);
    let Some(version) = openssl(dir.path(), &["version"]) else {
        return; // not installed: the handshake tests above are the judge
    };
    assert!(version.status.success());
    let run = |args: &[&str]| {
        let out = ok(openssl(dir.path(), args).ok_or("no openssl"));
        let said = String::from_utf8_lossy(&out.stdout).to_string()
            + &String::from_utf8_lossy(&out.stderr);
        (out.status.success(), said)
    };
    // The chain, with the CRL checked.
    ok(std::fs::write(
        dir.path().join("ca+crl.pem"),
        ok(std::fs::read_to_string(dir.path().join("ca.pem")))
            + &ok(std::fs::read_to_string(dir.path().join("ca.crl"))),
    ));
    let (verified, said) = run(&[
        "verify",
        "-crl_check",
        "-CAfile",
        "ca+crl.pem",
        "server.pem",
    ]);
    assert!(verified, "{said}");
    let (parsed, said) = run(&["crl", "-in", "ca.crl", "-noout", "-text"]);
    assert!(parsed && said.contains("No Revoked Certificates"), "{said}");
    let (parsed, said) = run(&["x509", "-in", "server.pem", "-noout", "-text"]);
    assert!(
        parsed
            && said.contains("DNS:sluis.example.org, IP Address:10.1.2.3")
            && said.contains("TLS Web Server Authentication")
            && said.contains("CA:FALSE"),
        "{said}"
    );
    let (parsed, said) = run(&["x509", "-in", "ca.pem", "-noout", "-text"]);
    assert!(
        parsed && said.contains("CA:TRUE") && said.contains("Certificate Sign, CRL Sign"),
        "{said}"
    );
    // The lifetime is bounded: valid for a year less a day, not for a year
    // and a day.
    let seconds = |days: i64| (days * 86_400).to_string();
    let (still_valid, _) = run(&[
        "x509",
        "-in",
        "server.pem",
        "-noout",
        "-checkend",
        &seconds(SERVER_DAYS - 1),
    ]);
    let (too_long, _) = run(&[
        "x509",
        "-in",
        "server.pem",
        "-noout",
        "-checkend",
        &seconds(SERVER_DAYS + 1),
    ]);
    assert!(still_valid && !too_long);
}

#[test]
fn a_client_certificate_lasts_30_days_at_most() {
    let dir = TempDir::new("x509-client");
    let ca = ok(Ca::generate("sluis CA", unix_now()));
    let (_, point) = client_key();
    ok(std::fs::write(
        dir.path().join("c.pem"),
        ok(ca.issue_client("alice", &point, unix_now())),
    ));
    let Some(_) = openssl(dir.path(), &["version"]) else {
        return;
    };
    let seconds = |days: i64| (days * 86_400).to_string();
    let check = |days: i64| {
        ok(openssl(
            dir.path(),
            &[
                "x509",
                "-in",
                "c.pem",
                "-noout",
                "-checkend",
                &seconds(days),
            ],
        )
        .ok_or("no openssl"))
        .status
        .success()
    };
    assert_eq!(CLIENT_DAYS, 30);
    assert!(check(CLIENT_DAYS - 1));
    assert!(!check(CLIENT_DAYS + 1));
}
