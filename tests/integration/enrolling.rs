//! `sluis server init-enroll`, `sluis admin enroll` and `revoke` (#139): the
//! operator makes the enrollment CA from the root, hands out an invitation
//! that names the server and the root's fingerprint, and a name can't be
//! invited twice.

use crate::dev::{XdgSandbox, ok, spawn_proxy, spawn_server_at};
use crate::harness::get;
use crate::no_cache::tree;
use crate::split::upstream_args;
use crate::upstream_server::{CARGO_CRATE, UpstreamServer, fixture};
use sluis_core::enroll::Invitation;
use sluis_core::enrolled::Enrolled;
use sluis_core::x509::certificate_fingerprint;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn sluis(args: &[&str], xdg: &XdgSandbox) -> std::process::Output {
    ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(args)
        .envs(xdg.env())
        .output())
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A sandbox with `init-tls` and `init-enroll` run and `server.toml` written.
fn enrolling_server(name: &str) -> (XdgSandbox, std::path::PathBuf) {
    let xdg = XdgSandbox::new(name);
    let tls = xdg.root.join("srv/tls");
    let ca_key = xdg.root.join("srv/ca-private/ca.key");
    let out = sluis(
        &[
            "server",
            "init-tls",
            &tls.display().to_string(),
            "--name",
            "127.0.0.1",
            "--ca-key",
            &ca_key.display().to_string(),
        ],
        &xdg,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let enroll = xdg.root.join("srv/enroll");
    let out = sluis(
        &[
            "server",
            "init-enroll",
            "--root-ca",
            &tls.join("ca.pem").display().to_string(),
            "--root-key",
            &ca_key.display().to_string(),
            "--dir",
            &enroll.display().to_string(),
        ],
        &xdg,
    );
    let said = text(&out.stdout);
    assert!(out.status.success(), "{said}{}", text(&out.stderr));
    assert!(said.contains("enroll-ca = "), "{said}");
    assert!(said.contains("enroll-ca-key = "), "{said}");
    let at = |dir: &Path, file: &str| dir.join(file).display().to_string();
    ok(std::fs::write(
        xdg.root.join("xdg-config/sluis/server.toml"),
        format!(
            "metadata-ttl-secs = 0\ntls-cert = \"{}\"\ntls-key = \"{}\"\nclient-ca = \"{}\"\nclient-crl = \"{}\"\nenroll-ca = \"{}\"\nenroll-ca-key = \"{}\"\n",
            at(&tls, "server.pem"),
            at(&tls, "server.key"),
            at(&tls, "ca.pem"),
            at(&tls, "ca.crl"),
            at(&enroll, "enroll-ca.pem"),
            at(&enroll, "enroll-ca.key"),
        ),
    ));
    (xdg, tls)
}

#[test]
fn init_enroll_keeps_its_key_private_and_never_overwrites() {
    let (xdg, tls) = enrolling_server("enrolling-init");
    let enroll = xdg.root.join("srv/enroll");
    let mode = |path: &Path| ok(std::fs::metadata(path)).permissions().mode() & 0o777;
    assert_eq!(mode(&enroll.join("enroll-ca.key")), 0o600);
    assert_eq!(mode(&enroll), 0o700);
    let again = sluis(
        &[
            "server",
            "init-enroll",
            "--root-ca",
            &tls.join("ca.pem").display().to_string(),
            "--root-key",
            &xdg.root.join("srv/ca-private/ca.key").display().to_string(),
            "--dir",
            &enroll.display().to_string(),
        ],
        &xdg,
    );
    assert!(!again.status.success());
    assert!(text(&again.stderr).contains("not overwriting"));
}

#[test]
fn an_invitation_names_the_server_and_the_roots_fingerprint() {
    let (xdg, tls) = enrolling_server("enrolling-invite");
    let out = sluis(
        &[
            "admin",
            "enroll",
            "--for",
            "alice-laptop",
            "--url",
            "https://sluis.example.org:7273/",
            "--ttl",
            "2h",
        ],
        &xdg,
    );
    let said = text(&out.stdout);
    assert!(out.status.success(), "{said}{}", text(&out.stderr));
    let line = said.lines().next().unwrap_or_default();
    let invitation = ok(Invitation::parse(line).ok_or(format!("not an invitation: {line}")));
    assert_eq!(invitation.url, "https://sluis.example.org:7273");
    let root = ok(std::fs::read_to_string(tls.join("ca.pem")));
    assert_eq!(Some(invitation.fingerprint), certificate_fingerprint(&root));
    assert!(said.contains("120 minutes"), "{said}");
}

#[test]
fn a_name_with_an_open_invitation_is_not_invited_again() {
    let (xdg, _) = enrolling_server("enrolling-twice");
    let args = ["admin", "enroll", "--for", "bob", "--url", "https://h:7273"];
    assert!(sluis(&args, &xdg).status.success());
    let second = sluis(&args, &xdg);
    assert!(!second.status.success());
    assert!(!text(&second.stderr).is_empty());
}

#[test]
fn bad_lifetimes_and_names_are_refused() {
    let (xdg, _) = enrolling_server("enrolling-bad");
    for (name, ttl) in [("carol", "soon"), ("carol", "48h"), ("Carol Smith", "1h")] {
        let out = sluis(
            &[
                "admin",
                "enroll",
                "--for",
                name,
                "--url",
                "https://h:7273",
                "--ttl",
                ttl,
            ],
            &xdg,
        );
        assert!(!out.status.success(), "{name} {ttl}");
    }
}

#[test]
fn revoking_a_name_that_never_enrolled_says_so() {
    let (xdg, _) = enrolling_server("enrolling-revoke");
    let out = sluis(&["admin", "revoke", "nobody"], &xdg);
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("not enrolled"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn without_the_enrollment_keys_there_is_nothing_to_hand_out() {
    let xdg = XdgSandbox::new("enrolling-off");
    ok(std::fs::write(
        xdg.root.join("xdg-config/sluis/server.toml"),
        "metadata-ttl-secs = 0\n",
    ));
    let out = sluis(
        &[
            "admin",
            "enroll",
            "--for",
            "dave",
            "--url",
            "https://h:7273",
        ],
        &xdg,
    );
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("init-enroll"));
}

fn free_port() -> u16 {
    let listener = ok(std::net::TcpListener::bind("127.0.0.1:0"));
    ok(listener.local_addr()).port()
}

fn invite(xdg: &XdgSandbox, name: &str, control: u16) -> String {
    let out = sluis(
        &[
            "admin",
            "enroll",
            "--for",
            name,
            "--url",
            &format!("https://127.0.0.1:{control}"),
        ],
        xdg,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    text(&out.stdout)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string()
}

/// #305: `enroll --list` shows what is on record without the secret, and
/// `--withdraw ID` takes an unused invitation back.
#[test]
fn invitations_are_listed_without_secrets_and_an_unused_one_is_withdrawn() {
    let (xdg, _) = enrolling_server("enrolling-list");
    let code = invite(&xdg, "dev-box", 7273);
    let secret = ok(Invitation::parse(&code).ok_or("not an invitation")).secret;
    let listed = text(&sluis(&["admin", "enroll", "--list"], &xdg).stdout);
    assert!(
        listed.contains("dev-box") && listed.contains("pending"),
        "{listed}"
    );
    assert!(!listed.contains(&secret));
    let id = listed
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string();
    let out = sluis(&["admin", "enroll", "--withdraw", &id], &xdg);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let after = sluis(&["admin", "enroll", "--withdraw", &id], &xdg);
    assert!(!after.status.success());
    assert!(!text(&sluis(&["admin", "enroll", "--list"], &xdg).stdout).contains("pending"));
    // The name can be invited again.
    invite(&xdg, "dev-box", 7273);
}

/// The whole trip: an invitation, `sluis login`, a proxy that uses what the
/// login left, and a revocation that shuts the proxy out.
#[test]
fn login_enrolls_a_proxy_and_revocation_shuts_it_out() {
    let upstream = UpstreamServer::start();
    let (server_xdg, _) = enrolling_server("enrolling-e2e-server");
    let (listen, control) = (free_port(), free_port());
    let mut args = upstream_args(&upstream);
    args.extend([
        "--listen".to_string(),
        format!("127.0.0.1:{listen}"),
        "--control".to_string(),
        format!("127.0.0.1:{control}"),
    ]);
    let _server = spawn_server_at(&server_xdg, listen, control, &args);
    let client = XdgSandbox::new("enrolling-e2e-client");
    let login = |code: &str| sluis(&["login", "--code", code], &client);

    // An invitation naming another CA is refused before the secret is sent.
    let code = invite(&server_xdg, "alice-laptop", control);
    let invitation = ok(Invitation::parse(&code).ok_or("not an invitation"));
    let forged = Invitation {
        fingerprint: "0".repeat(64),
        ..invitation
    };
    let refused = login(&forged.render());
    assert!(!refused.status.success());
    assert!(text(&refused.stderr).contains("not the one the invitation names"));

    // The secret was not spent: the real invitation works, once.
    let done = login(&code);
    assert!(
        done.status.success(),
        "{}{}",
        text(&done.stdout),
        text(&done.stderr)
    );
    assert!(text(&done.stdout).contains("enrolled as alice-laptop"));
    assert!(!login(&code).status.success());
    let clients = text(&sluis(&["admin", "clients"], &server_xdg).stdout);
    assert!(
        clients.contains("alice-laptop") && clients.contains("live"),
        "{clients}"
    );

    // A proxy from the credentials the login wrote needs no flags for them.
    let proxy_args = [
        "--server".to_string(),
        format!("https://127.0.0.1:{listen}"),
    ];
    let proxy = spawn_proxy(&client, listen, &proxy_args);
    let response = get(proxy.port, "/cargo/dl/cfg-if/1.0.0/download");
    assert_eq!(
        (response.status, response.body),
        (200, fixture(CARGO_CRATE).to_vec())
    );

    // Revoked, the same credentials no longer get in.
    let out = sluis(&["admin", "revoke", "alice-laptop"], &server_xdg);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&sluis(&["admin", "clients"], &server_xdg).stdout).contains("revoked"));
    let shut_out = spawn_proxy(&client, listen, &proxy_args);
    assert_ne!(
        get(shut_out.port, "/cargo/dl/cfg-if/1.0.0/download").status,
        200
    );

    // `sluis logout` (#371) refuses while a proxy listens, then forgets the
    // enrollment and says the server still has to revoke.
    let busy = sluis(&["logout", "--port", &proxy.port.to_string()], &client);
    assert_eq!(busy.status.code(), Some(1));
    assert!(text(&busy.stderr).contains("a proxy is listening"));
    assert!(text(&sluis(&["status"], &client).stdout).contains("alice-laptop"));
    let gone = sluis(&["logout", "--port", &free_port().to_string()], &client);
    assert!(gone.status.success(), "{}", text(&gone.stderr));
    assert!(text(&gone.stdout).contains("removed"));
    assert!(text(&gone.stdout).contains("sluis admin revoke alice-laptop"));
    assert!(text(&sluis(&["status"], &client).stdout).contains("not enrolled"));
    let again = sluis(&["logout", "--port", &free_port().to_string()], &client);
    assert!(text(&again.stdout).contains("nothing to remove"));
    assert_eq!(
        sluis(&["logout", "--port", "x"], &client).status.code(),
        Some(2)
    );
}

/// An enrolled machine's `sluis proxy` with no `--server` (what `brew services`
/// runs) uses the enrolled server's host on the gate port 7272 (#364).
#[test]
fn a_proxy_without_server_uses_the_enrolled_one() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    let upstream = UpstreamServer::start();
    let (server_xdg, _) = enrolling_server("enrolled-default-server");
    let (listen, control) = (free_port(), free_port());
    let mut args = upstream_args(&upstream);
    args.extend([
        "--listen".to_string(),
        format!("127.0.0.1:{listen}"),
        "--control".to_string(),
        format!("127.0.0.1:{control}"),
    ]);
    let _server = spawn_server_at(&server_xdg, listen, control, &args);
    let client = XdgSandbox::new("enrolled-default-client");
    let code = invite(&server_xdg, "carol-laptop", control);
    assert!(sluis(&["login", "--code", &code], &client).status.success());

    let mut child = ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(["proxy", "--port", "0"])
        .envs(client.env())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn());
    let lines = BufReader::new(ok(child.stdout.take().ok_or("no stdout")));
    let found = lines
        .lines()
        .map_while(Result::ok)
        .find(|l| l.contains("using the enrolled server"));
    ok(child.kill());
    ok(child.wait());
    assert_eq!(
        found.as_deref(),
        Some("sluis proxy: no --server, using the enrolled server https://127.0.0.1:7272")
    );
}

/// `sluis proxy --enroll-token` enrolls, then serves with the certificate it
/// got (#310); a restart with the same, now spent, token still starts.
#[test]
fn a_proxy_enrolls_itself_with_a_token_and_restarts_with_the_same_one() {
    let upstream = UpstreamServer::start();
    let (server_xdg, _) = enrolling_server("enroll-token-server");
    let (listen, control) = (free_port(), free_port());
    let mut args = upstream_args(&upstream);
    args.extend([
        "--listen".to_string(),
        format!("127.0.0.1:{listen}"),
        "--control".to_string(),
        format!("127.0.0.1:{control}"),
    ]);
    let _server = spawn_server_at(&server_xdg, listen, control, &args);
    let client = XdgSandbox::new("enroll-token-client");
    let code = invite(&server_xdg, "ci-runner", control);
    let proxy_args = [
        "--server".to_string(),
        format!("https://127.0.0.1:{listen}"),
        "--enroll-token".to_string(),
        code,
    ];
    let first = spawn_proxy(&client, listen, &proxy_args);
    let path = "/cargo/dl/cfg-if/1.0.0/download";
    assert_eq!(get(first.port, path).status, 200);
    drop(first);
    let again = spawn_proxy(&client, listen, &proxy_args);
    assert_eq!(get(again.port, path).status, 200);
}

/// `--no-cache --enroll-token` (#338): the proxy enrolls, serves over mTLS with
/// the certificate it got, and keeps the key, the certificate, the CA and the
/// server's key in memory: nothing new under its data, state or cache
/// directories (a build's `RUN` would commit them into the image).
#[test]
fn a_no_cache_proxy_enrolls_in_memory_and_writes_nothing() {
    let upstream = UpstreamServer::start();
    let (server_xdg, _) = enrolling_server("enroll-memory-server");
    let (listen, control) = (free_port(), free_port());
    let mut args = upstream_args(&upstream);
    args.extend([
        "--listen".to_string(),
        format!("127.0.0.1:{listen}"),
        "--control".to_string(),
        format!("127.0.0.1:{control}"),
    ]);
    let _server = spawn_server_at(&server_xdg, listen, control, &args);
    let client = XdgSandbox::without_advisories("enroll-memory-client");
    let before = tree(&client.root);
    let code = invite(&server_xdg, "build-runner", control);
    let proxy = spawn_proxy(
        &client,
        listen,
        &[
            "--no-cache".to_string(),
            "--server".to_string(),
            format!("https://127.0.0.1:{listen}"),
            "--enroll-token".to_string(),
            code,
        ],
    );
    let path = "/cargo/dl/cfg-if/1.0.0/download";
    assert_eq!(get(proxy.port, path).status, 200);
    assert_eq!(get(proxy.port, path).status, 200);
    assert_eq!(tree(&client.root), before);
}

/// A certificate half way through its life is renewed by the proxy at its
/// start: new files, a new record, and the proxy keeps serving.
#[test]
fn a_proxy_renews_a_certificate_that_is_half_way_through_its_life() {
    let upstream = UpstreamServer::start();
    let (server_xdg, _) = enrolling_server("enrolling-renew-server");
    let (listen, control) = (free_port(), free_port());
    let mut args = upstream_args(&upstream);
    args.extend([
        "--listen".to_string(),
        format!("127.0.0.1:{listen}"),
        "--control".to_string(),
        format!("127.0.0.1:{control}"),
    ]);
    let _server = spawn_server_at(&server_xdg, listen, control, &args);
    let client = XdgSandbox::new("enrolling-renew-client");
    let done = sluis(
        &["login", "--code", &invite(&server_xdg, "bob-ci", control)],
        &client,
    );
    assert!(done.status.success(), "{}", text(&done.stderr));

    // Say it was issued a week ago, so half its life is gone.
    let dir = client.root.join("xdg-data/sluis");
    let record = ok(std::fs::read(dir.join("enrolled.json")));
    let record = ok(Enrolled::from_json(&record).ok_or("record"));
    let now = sluis_core::clock::now_unix();
    let aged = Enrolled {
        issued: now - 6 * 86_400,
        expires: now + 86_400,
        ..record
    };
    ok(std::fs::write(dir.join("enrolled.json"), aged.to_json()));
    let before = ok(std::fs::read(dir.join("client.pem")));

    let proxy = spawn_proxy(
        &client,
        listen,
        &[
            "--server".to_string(),
            format!("https://127.0.0.1:{listen}"),
        ],
    );
    let mut renewed = false;
    for _ in 0..50 {
        let record = ok(std::fs::read(dir.join("enrolled.json")));
        if ok(Enrolled::from_json(&record).ok_or("record")).issued > now - 86_400 {
            renewed = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(renewed, "the record was not renewed");
    assert_ne!(ok(std::fs::read(dir.join("client.pem"))), before);
    let response = get(proxy.port, "/cargo/dl/cfg-if/1.0.0/download");
    assert_eq!(response.status, 200);
}

/// `sluis renew` does not wait for half the certificate's life: a fresh one
/// is replaced at once, and the command says when the new one expires.
#[test]
fn renew_replaces_the_certificate_now_and_says_when_it_expires() {
    let upstream = UpstreamServer::start();
    let (server_xdg, _) = enrolling_server("enrolling-renew-now-server");
    let (listen, control) = (free_port(), free_port());
    let mut args = upstream_args(&upstream);
    args.extend([
        "--listen".to_string(),
        format!("127.0.0.1:{listen}"),
        "--control".to_string(),
        format!("127.0.0.1:{control}"),
    ]);
    let _server = spawn_server_at(&server_xdg, listen, control, &args);
    let client = XdgSandbox::new("enrolling-renew-now-client");
    let done = sluis(
        &["login", "--code", &invite(&server_xdg, "bob-now", control)],
        &client,
    );
    assert!(done.status.success(), "{}", text(&done.stderr));
    let dir = client.root.join("xdg-data/sluis");
    let before = ok(std::fs::read(dir.join("client.pem")));

    let out = sluis(&["renew"], &client);
    let said = text(&out.stdout);
    assert!(out.status.success(), "{said}{}", text(&out.stderr));
    assert!(said.contains("certificate expires"), "{said}");
    assert!(said.contains("last renewal: ok"), "{said}");
    assert_ne!(ok(std::fs::read(dir.join("client.pem"))), before);
}
