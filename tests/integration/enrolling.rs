//! `sluis server init-enroll`, `sluis admin enroll` and `revoke` (#139): the
//! operator makes the enrollment CA from the root, hands out an invitation
//! that names the server and the root's fingerprint, and a name can't be
//! invited twice.

use crate::dev::{XdgSandbox, ok};
use sluis_core::enroll::Invitation;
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
