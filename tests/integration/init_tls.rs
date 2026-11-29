//! `sluis server init-tls` (#267): the CA, the server certificate, its key and
//! an empty CRL in one directory, the CA key apart from them. A server
//! started from the output listens beyond loopback, and a client certificate
//! from the same CA is accepted.

use crate::dev::{XdgSandbox, ok, spawn_proxy, spawn_server_at};
use crate::harness::get;
use crate::split::upstream_args;
use crate::upstream_server::{CARGO_CRATE, UpstreamServer, fixture};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use sluis_core::x509::{Ca, pem};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn free_port() -> u16 {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    ok(listener.local_addr()).port()
}

fn sluis(args: &[&str], xdg: &XdgSandbox) -> std::process::Output {
    ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(args)
        .envs(xdg.env())
        .output())
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn mode(path: &Path) -> u32 {
    ok(std::fs::metadata(path)).permissions().mode() & 0o777
}

/// `server.toml` for the four files in `dir`.
fn tls_config(dir: &Path) -> String {
    let at = |name: &str| dir.join(name).display().to_string();
    format!(
        "metadata-ttl-secs = 0\ntls-cert = \"{}\"\ntls-key = \"{}\"\nclient-ca = \"{}\"\nclient-crl = \"{}\"\n",
        at("server.pem"),
        at("server.key"),
        at("ca.pem"),
        at("ca.crl"),
    )
}

fn write_config(xdg: &XdgSandbox, config: &str) {
    ok(std::fs::write(
        xdg.root.join("xdg-config/sluis/server.toml"),
        config,
    ));
}

#[test]
fn init_tls_writes_the_files_and_keeps_the_ca_key_apart() {
    let xdg = XdgSandbox::new("init-tls-files");
    let tls = xdg.root.join("srv/tls");
    let ca_key = xdg.root.join("srv/ca-private/ca.key");
    let tls_arg = tls.display().to_string();
    let out = sluis(
        &[
            "server",
            "init-tls",
            &tls_arg,
            "--name",
            "sluis.example.org",
            "--name",
            "127.0.0.1",
        ],
        &xdg,
    );
    let said = text(&out.stdout);
    assert!(out.status.success(), "{said}{}", text(&out.stderr));
    for name in ["ca.pem", "server.pem", "server.key", "ca.crl"] {
        assert!(tls.join(name).is_file(), "{name}");
    }
    // The CA key is not among the files a server mounts, and is user-only.
    assert!(ca_key.is_file());
    assert!(!tls.join("ca.key").exists());
    assert_eq!(
        (mode(&ca_key), mode(&tls.join("server.key"))),
        (0o600, 0o600)
    );
    // The four keys to paste, the lifetime, and the note about the CA key.
    for key in ["tls-cert", "tls-key", "client-ca", "client-crl"] {
        assert!(
            said.contains(&format!("{key} = \"{}", tls.display())),
            "{said}"
        );
    }
    assert!(said.contains("valid 365 days"), "{said}");
    assert!(said.contains("Keep it OFFLINE"), "{said}");
    assert!(said.contains(&ca_key.display().to_string()), "{said}");

    // The server reads what was written.
    write_config(&xdg, &tls_config(&tls));
    let check = sluis(&["server", "check"], &xdg);
    assert!(
        text(&check.stdout).contains("tls: ok"),
        "{}{}",
        text(&check.stdout),
        text(&check.stderr)
    );
}

#[test]
fn init_tls_never_overwrites_a_key() {
    let xdg = XdgSandbox::new("init-tls-overwrite");
    let tls = xdg.root.join("tls");
    let tls_arg = tls.display().to_string();
    let args = ["server", "init-tls", &tls_arg, "--name", "localhost"];
    assert!(sluis(&args, &xdg).status.success());
    let key = ok(std::fs::read(tls.join("server.key")));
    let ca_key = ok(std::fs::read(xdg.root.join("ca-private/ca.key")));

    let again = sluis(&args, &xdg);
    assert_eq!(again.status.code(), Some(1));
    assert!(
        text(&again.stderr).contains("not overwriting"),
        "{}",
        text(&again.stderr)
    );
    assert_eq!(ok(std::fs::read(tls.join("server.key"))), key);
    assert_eq!(
        ok(std::fs::read(xdg.root.join("ca-private/ca.key"))),
        ca_key
    );

    // A lost server key is not replaced either, nor is a lone CA key.
    ok(std::fs::remove_file(tls.join("server.key")));
    assert_eq!(sluis(&args, &xdg).status.code(), Some(1));
    assert!(!tls.join("server.key").exists());
}

#[test]
fn init_tls_takes_the_ca_key_where_told() {
    let xdg = XdgSandbox::new("init-tls-ca-key");
    let (tls, elsewhere) = (xdg.root.join("tls"), xdg.root.join("vault/key.pem"));
    let out = sluis(
        &[
            "server",
            "init-tls",
            &tls.display().to_string(),
            "--name",
            "localhost",
            "--ca-key",
            &elsewhere.display().to_string(),
        ],
        &xdg,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(elsewhere.is_file());
    assert!(!xdg.root.join("ca-private").exists());
}

#[test]
fn init_tls_refuses_bad_arguments_and_bad_names() {
    let xdg = XdgSandbox::new("init-tls-usage");
    let dir = xdg.root.join("tls").display().to_string();
    for args in [
        vec!["server", "init-tls"],
        vec!["server", "init-tls", &dir],
        vec!["server", "init-tls", &dir, "--name"],
        vec!["server", "init-tls", &dir, "--name", "a", "--bogus"],
        vec!["server", "init-tls", &dir, "other", "--name", "a"],
    ] {
        let out = sluis(&args, &xdg);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert!(text(&out.stderr).contains("usage: sluis server init-tls"));
    }
    let out = sluis(&["server", "init-tls", &dir, "--name", "not a name"], &xdg);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("not a DNS name"),
        "{}",
        text(&out.stderr)
    );
    // Nothing was written for a name that was refused.
    assert!(!xdg.root.join("tls").exists());
    assert!(!xdg.root.join("ca-private").exists());
}

#[test]
fn a_server_from_init_tls_listens_beyond_loopback() {
    let xdg = XdgSandbox::new("init-tls-listen");
    let tls = xdg.root.join("tls");
    let out = sluis(
        &[
            "server",
            "init-tls",
            &tls.display().to_string(),
            "--name",
            "127.0.0.1",
        ],
        &xdg,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    write_config(&xdg, &tls_config(&tls));
    let (listen, control) = (free_port(), free_port());
    // 0.0.0.0 is refused without the four keys; with them it starts.
    let server = spawn_server_at(
        &xdg,
        listen,
        control,
        &[
            "--listen".to_string(),
            format!("0.0.0.0:{listen}"),
            "--control".to_string(),
            format!("0.0.0.0:{control}"),
        ],
    );
    assert_eq!(server.port, listen);
}

/// The same files `init-tls` writes, made in-process so the test holds the CA
/// and can issue a client certificate from it (the command issues none).
#[test]
fn a_client_certificate_from_the_same_ca_is_accepted_beyond_loopback() {
    let upstream = UpstreamServer::start();
    let server_xdg = XdgSandbox::new("init-tls-mtls-server");
    let tls = server_xdg.root.join("tls");
    ok(std::fs::create_dir_all(&tls));
    let now = sluis_core::clock::now_unix();
    let ca = ok(Ca::generate("sluis CA", now));
    let server = ok(ca.issue_server(&["127.0.0.1".to_string()], now));
    ok(std::fs::write(
        tls.join("server.pem"),
        server.certificate_pem,
    ));
    ok(std::fs::write(tls.join("server.key"), server.key_pem));
    ok(std::fs::write(tls.join("ca.pem"), ca.certificate_pem()));
    ok(std::fs::write(
        tls.join("ca.crl"),
        ok(ca.empty_crl_pem(now)),
    ));
    write_config(&server_xdg, &tls_config(&tls));

    // A client key stays with the client; its certificate comes from the CA.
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
    let certificate = ok(ca.issue_client("ci-runner", pair.public_key().as_ref(), now));
    let client_dir = server_xdg.root.join("client");
    ok(std::fs::create_dir_all(&client_dir));
    ok(std::fs::write(client_dir.join("client.pem"), certificate));
    ok(std::fs::write(
        client_dir.join("client.key"),
        pem("PRIVATE KEY", document.as_ref()),
    ));

    let (listen, control) = (free_port(), free_port());
    let mut args = upstream_args(&upstream);
    args.extend([
        "--listen".to_string(),
        format!("0.0.0.0:{listen}"),
        "--control".to_string(),
        format!("0.0.0.0:{control}"),
    ]);
    let _server = spawn_server_at(&server_xdg, listen, control, &args);
    let proxy = spawn_proxy(
        &XdgSandbox::new("init-tls-mtls-proxy"),
        listen,
        &[
            "--server".to_string(),
            format!("https://127.0.0.1:{listen}"),
            "--server-ca".to_string(),
            tls.join("ca.pem").display().to_string(),
            "--client-cert".to_string(),
            client_dir.join("client.pem").display().to_string(),
            "--client-key".to_string(),
            client_dir.join("client.key").display().to_string(),
        ],
    );
    let response = get(proxy.port, "/cargo/dl/cfg-if/1.0.0/download");
    assert_eq!(
        (response.status, response.body),
        (200, fixture(CARGO_CRATE).to_vec())
    );
}
