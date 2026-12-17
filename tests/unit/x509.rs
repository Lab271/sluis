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
use sluis_core::x509::{
    CLIENT_DAYS, Ca, ENROLLED_DAYS, MAX_REQUEST, Revoked, SERVER_DAYS, certificate_fingerprint,
    new_request, parse_request, pem, pem_der,
};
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

/// The public point of a PKCS #8 key (PEM).
fn point_of_key(key_pem: &str) -> Vec<u8> {
    let rng = SystemRandom::new();
    let document = ok(pem_der(key_pem, "PRIVATE KEY").ok_or("no key"));
    ok(EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        &document,
        &rng,
    ))
    .public_key()
    .as_ref()
    .to_vec()
}

/// A request in PEM from DER.
fn request_pem(der: &[u8]) -> String {
    pem("CERTIFICATE REQUEST", der)
}

#[test]
fn a_request_yields_the_key_it_was_signed_with() {
    let (key_pem, request) = ok(new_request("alice-laptop"));
    assert_eq!(ok(parse_request(&request)), point_of_key(&key_pem));
}

#[test]
fn a_request_changed_anywhere_is_refused() {
    let (_, request) = ok(new_request("alice-laptop"));
    let der = ok(pem_der(&request, "CERTIFICATE REQUEST").ok_or("no der"));
    assert!(parse_request(&request).is_ok());
    for at in 0..der.len() {
        let mut changed = der.clone();
        if let Some(byte) = changed.get_mut(at) {
            *byte ^= 0x01;
        }
        assert!(parse_request(&request_pem(&changed)).is_err(), "byte {at}");
    }
}

#[test]
fn a_request_cut_short_or_padded_is_refused() {
    let (_, request) = ok(new_request("alice-laptop"));
    let der = ok(pem_der(&request, "CERTIFICATE REQUEST").ok_or("no der"));
    for end in 0..der.len() {
        let cut = der.get(..end).unwrap_or(&[]);
        assert!(parse_request(&request_pem(cut)).is_err(), "cut at {end}");
    }
    let mut padded = der.clone();
    padded.push(0);
    assert!(parse_request(&request_pem(&padded)).is_err());
    let big = vec![0x30u8; MAX_REQUEST + 1];
    assert!(parse_request(&request_pem(&big)).is_err());
    assert!(parse_request("").is_err());
    assert!(parse_request("not pem").is_err());
    // Another kind of PEM block isn't a request.
    assert!(parse_request(&pem("CERTIFICATE", &der)).is_err());
}

#[test]
fn a_request_with_an_indefinite_or_padded_length_is_refused() {
    // SEQUENCE, indefinite length; SEQUENCE with a long form for 5.
    for der in [
        vec![0x30, 0x80, 0x00, 0x00],
        vec![0x30, 0x81, 0x05, 1, 2, 3, 4, 5],
        vec![0x30, 0x84, 0, 0, 0, 5, 1, 2, 3, 4, 5],
    ] {
        assert!(parse_request(&request_pem(&der)).is_err(), "{der:?}");
    }
}

#[test]
fn a_ca_reloaded_from_its_files_issues_certificates_the_same_server_accepts() {
    let dir = TempDir::new("x509-load");
    let ca = ok(Ca::generate("sluis CA", unix_now()));
    let files = write_server_files(dir.path(), &ca, &["127.0.0.1"]);
    let port = serve(files.clone());
    let again = ok(Ca::load(&ca.certificate_pem(), &ca.key_pem()));
    assert_eq!(again.fingerprint(), ca.fingerprint());
    let bob = client(dir.path(), &again, &files.client_ca, "bob");
    assert_eq!(ok(get(&bob, "127.0.0.1", port)), 200);
}

#[test]
fn a_ca_key_that_is_not_the_certificates_is_refused() {
    let one = ok(Ca::generate("sluis CA", NOW));
    let other = ok(Ca::generate("sluis CA", NOW));
    assert!(Ca::load(&one.certificate_pem(), &other.key_pem()).is_err());
    assert!(Ca::load("", &one.key_pem()).is_err());
    assert!(Ca::load(&one.certificate_pem(), "").is_err());
    assert!(Ca::load(&one.key_pem(), &one.certificate_pem()).is_err());
}

#[test]
fn the_fingerprint_is_the_sha256_of_the_certificate() {
    let ca = ok(Ca::generate("sluis CA", NOW));
    let expected = sluis_core::hash::Sha256::of(&der_of(&ca.certificate_pem()));
    assert_eq!(ca.fingerprint(), expected.hex());
    assert_eq!(
        certificate_fingerprint(&ca.certificate_pem()),
        Some(ca.fingerprint())
    );
    assert_eq!(certificate_fingerprint("nothing"), None);
}

#[test]
fn an_enrolled_certificate_lasts_days_within_bounds_and_names_its_serial() {
    let ca = ok(Ca::generate("sluis CA", NOW));
    let (_, point) = client_key();
    assert_eq!(ENROLLED_DAYS, 7);
    let one = ok(ca.issue_enrolled("alice", &point, NOW, ENROLLED_DAYS));
    let two = ok(ca.issue_enrolled("alice", &point, NOW, ENROLLED_DAYS));
    assert_eq!(one.serial.len(), 32);
    assert_ne!(one.serial, two.serial);
    // The serial is in the certificate.
    let serial = ok(sluis_core::hash::from_hex_bytes(&one.serial).ok_or("hex"));
    assert!(contains(&der_of(&one.certificate_pem), &serial));
    assert!(ca.issue_enrolled("alice", &point, NOW, 0).is_err());
    assert!(
        ca.issue_enrolled("alice", &point, NOW, CLIENT_DAYS + 1)
            .is_err()
    );
}

/// Server files whose client trust is `root` only. Its CRL file holds the
/// root's CRL (for the intermediate) followed by `crl` (for the clients):
/// a listener checks every certificate of the chain.
fn server_files_trusting(dir: &Path, root: &Ca, crl: &str) -> ServerFiles {
    let files = write_server_files(dir, root, &["127.0.0.1"]);
    ok(std::fs::write(&files.client_crl, crls(root, crl)));
    files
}

fn crls(root: &Ca, clients: &str) -> String {
    ok(root.empty_crl_pem(unix_now())) + clients
}

/// A client of `signer` whose certificate chain is the certificate and
/// `chain`; it returns the client and its certificate's serial.
fn chained_client(dir: &Path, signer: &Ca, chain: &str, server_ca: &Path) -> (TlsClient, String) {
    let (key_pem, point) = client_key();
    let issued = ok(signer.issue_enrolled("carol", &point, unix_now(), ENROLLED_DAYS));
    let cert = dir.join("carol.pem");
    let key = dir.join("carol.key");
    ok(std::fs::write(&cert, issued.certificate_pem + chain));
    ok(std::fs::write(&key, key_pem));
    let tls = ok(TlsClient::with_pinned_ca(&ClientFiles {
        server_ca: server_ca.to_path_buf(),
        cert,
        key,
    }));
    (tls, issued.serial)
}

#[test]
fn a_client_of_the_intermediate_ca_is_accepted_by_a_server_that_trusts_the_root() {
    let dir = TempDir::new("x509-chain");
    let root = ok(Ca::generate("sluis root", unix_now()));
    let intermediate = ok(root.issue_intermediate("sluis clients", unix_now()));
    let crl = ok(intermediate.empty_crl_pem(unix_now()));
    let files = server_files_trusting(dir.path(), &root, &crl);
    let port = serve(files.clone());
    let (carol, _) = chained_client(
        dir.path(),
        &intermediate,
        &intermediate.certificate_pem(),
        &files.client_ca,
    );
    assert_eq!(ok(get(&carol, "127.0.0.1", port)), 200);
    // Without the intermediate in its chain, the server can't build one.
    let (alone, _) = chained_client(dir.path(), &intermediate, "", &files.client_ca);
    assert!(get(&alone, "127.0.0.1", port).is_err());
}

#[test]
fn the_intermediate_cannot_sign_another_ca_and_is_not_the_root() {
    let dir = TempDir::new("x509-pathlen");
    let root = ok(Ca::generate("sluis root", unix_now()));
    let intermediate = ok(root.issue_intermediate("sluis clients", unix_now()));
    assert_ne!(root.fingerprint(), intermediate.fingerprint());
    // A server that trusts the root refuses a client of a CA the
    // intermediate made: its path length is 0.
    let sub = ok(intermediate.issue_intermediate("sneaky", unix_now()));
    let crl = ok(sub.empty_crl_pem(unix_now()));
    let files = server_files_trusting(dir.path(), &root, &crl);
    let port = serve(files.clone());
    let chain = intermediate.certificate_pem() + &sub.certificate_pem();
    let (dave, _) = chained_client(dir.path(), &sub, &chain, &files.client_ca);
    assert!(get(&dave, "127.0.0.1", port).is_err());
}

#[test]
fn a_revoked_serial_is_refused_and_another_is_not() {
    let dir = TempDir::new("x509-revoke");
    let root = ok(Ca::generate("sluis root", unix_now()));
    let intermediate = ok(root.issue_intermediate("sluis clients", unix_now()));
    let chain = intermediate.certificate_pem();
    // Issue two before the server starts, revoke one.
    let files = server_files_trusting(dir.path(), &root, "");
    let (revoked_client, revoked_serial) =
        chained_client(dir.path(), &intermediate, &chain, &files.client_ca);
    let (kept_client, _) = chained_client(dir.path(), &intermediate, &chain, &files.client_ca);
    let crl = ok(intermediate.crl_pem(
        unix_now(),
        2,
        &[Revoked {
            serial: revoked_serial,
            at: unix_now(),
        }],
    ));
    ok(std::fs::write(&files.client_crl, crls(&root, &crl)));
    let port = serve(files);
    assert!(get(&revoked_client, "127.0.0.1", port).is_err());
    assert_eq!(ok(get(&kept_client, "127.0.0.1", port)), 200);
}

#[test]
fn a_crl_names_what_it_revokes_and_refuses_a_bad_serial() {
    let dir = TempDir::new("x509-crl");
    let ca = ok(Ca::generate("sluis CA", unix_now()));
    let (_, point) = client_key();
    let issued = ok(ca.issue_enrolled("erin", &point, unix_now(), ENROLLED_DAYS));
    let revoked = [Revoked {
        serial: issued.serial.clone(),
        at: unix_now(),
    }];
    let crl = ok(ca.crl_pem(unix_now(), 300, &revoked));
    assert!(
        ca.crl_pem(
            unix_now(),
            1,
            &[Revoked {
                serial: "zz".to_string(),
                at: NOW,
            }]
        )
        .is_err()
    );
    ok(std::fs::write(dir.path().join("ca.crl"), &crl));
    ok(std::fs::write(
        dir.path().join("ca.pem"),
        ca.certificate_pem(),
    ));
    let Some(_) = openssl(dir.path(), &["version"]) else {
        return;
    };
    let out = ok(openssl(dir.path(), &["crl", "-in", "ca.crl", "-noout", "-text"]).ok_or("no"));
    let said = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "{said}");
    assert!(said.contains(&issued.serial.to_uppercase()), "{said}");
    assert!(
        said.contains("CRL Number") && said.contains("300"),
        "{said}"
    );
}

#[test]
fn the_server_sees_the_name_and_serial_of_the_certificate_a_client_presented() {
    use sluis_core::http::tls::certificate_serial;
    let dir = TempDir::new("x509-serial");
    let ca = ok(Ca::generate("sluis CA", unix_now()));
    let files = write_server_files(dir.path(), &ca, &["127.0.0.1"]);
    let tls = Arc::new(ok(TlsServer::load(files.clone())));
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
                let who = req.peer.subject().unwrap_or_default().to_string();
                let serial = req.peer.client.and_then(|c| c.serial).unwrap_or_default();
                text(200, "OK", &format!("{who} {serial}"))
            },
        )
    });
    let (key_pem, point) = client_key();
    let issued = ok(ca.issue_enrolled("alice", &point, unix_now(), ENROLLED_DAYS));
    // The serial read back from the certificate is the one it was issued under.
    let der = ok(pem_der(&issued.certificate_pem, "CERTIFICATE").ok_or("pem"));
    assert_eq!(certificate_serial(&der), Some(issued.serial.clone()));
    assert_eq!(certificate_serial(b""), None);
    assert_eq!(certificate_serial(&[0x30, 0x02, 0x30, 0x00]), None);
    let (cert, key) = (dir.path().join("alice.pem"), dir.path().join("alice.key"));
    ok(std::fs::write(&cert, &issued.certificate_pem));
    ok(std::fs::write(&key, key_pem));
    let alice = ok(TlsClient::with_pinned_ca(&ClientFiles {
        server_ca: files.client_ca.clone(),
        cert,
        key,
    }));
    let response = ok(fetch_via(
        Some(&alice),
        "127.0.0.1",
        port,
        "/x",
        &[],
        &Limits::standard(),
    ));
    assert_eq!(
        String::from_utf8_lossy(&response.body),
        format!("alice {}", issued.serial)
    );
}
