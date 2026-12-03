//! `sluis login --code INVITATION` (#139): trade a one-time invitation for a
//! short-lived client certificate, and everything else a proxy needs to
//! trust the server: its CA and its snapshot key. The proxy renews the
//! certificate itself, half way through its life.

use super::layers::{client_files, fail};
use sluis_core::control::{ENROLL_CA_PATH, ENROLL_PATH, RENEW_PATH};
use sluis_core::enroll::Invitation;
use sluis_core::enrolled::{
    Enrolled, Issued, RECORD_FILE, parse_issued, redemption_body, refusal, renewal_body,
};
use sluis_core::fsutil::{create_private_dir, write_atomic};
use sluis_core::http::client::{fetch, post_via};
use sluis_core::http::limits::Limits;
use sluis_core::http::tls::{ClientFiles, TlsClient};
use sluis_core::oplog::{self, Layer, Level};
use sluis_core::upstream::Origin;
use sluis_core::x509::{certificate_fingerprint, new_request};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

const USAGE: &str = "usage: sluis login --code INVITATION   (- reads it from stdin;
       without --code, $SLUIS_INVITE)";

/// An invitation as given on a command line: the text itself, `-` for stdin
/// (argv shows in `ps`), or `env` for $SLUIS_INVITE.
#[mvl::partial]
#[mvl::effect(Env, Console)]
pub fn invitation_from(value: &str) -> Result<String, String> {
    match value {
        "-" => {
            let mut text = String::new();
            std::io::stdin()
                .take(4096)
                .read_to_string(&mut text)
                .map_err(|e| format!("cannot read stdin: {e}"))?;
            Ok(text)
        }
        "env" => std::env::var("SLUIS_INVITE").map_err(|_| "$SLUIS_INVITE is not set".to_string()),
        text => Ok(text.to_string()),
    }
}

/// The invitation: `--code VALUE`, `--code -` for stdin, or $SLUIS_INVITE.
#[mvl::partial]
#[mvl::effect(Env, Console)]
fn invitation_text(args: &[String]) -> Result<String, String> {
    match args {
        [flag, value] if flag == "--code" => invitation_from(value),
        [] => invitation_from("env").map_err(|_| format!("no invitation given\n{USAGE}")),
        _ => Err(USAGE.to_string()),
    }
}

/// Run `sluis login`; `args` follow `login`.
#[mvl::partial]
#[mvl::effect(Console, Env, Fs, Clock, Net)]
pub fn command(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let text = match invitation_text(args) {
        Ok(text) => text,
        Err(e) => return fail(&mut stderr, "sluis login", &e, 2),
    };
    match enroll(&text) {
        Ok((_, lines)) => {
            for line in lines {
                println!("{line}");
            }
            0
        }
        Err(e) => fail(&mut stderr, "sluis login", &e, 1),
    }
}

/// The headers every control-plane request carries.
#[mvl::total]
fn headers() -> Vec<(String, String)> {
    vec![
        (
            sluis_core::protocol::PROTOCOL_HEADER.to_string(),
            sluis_core::protocol::PROTOCOL_VERSION.to_string(),
        ),
        ("Content-Type".to_string(), "application/json".to_string()),
    ]
}

/// Fetch the CA from the server on a connection that can't be trusted yet,
/// and take it only if it is the one the invitation names. The secret is
/// not sent until then, and never over that connection.
#[mvl::partial]
#[mvl::effect(Net)]
fn fetch_root(invitation: &Invitation, origin: &Origin) -> Result<String, String> {
    let tls = TlsClient::unverified()?;
    let response = fetch(
        &tls,
        &origin.host,
        origin.port,
        ENROLL_CA_PATH,
        &headers(),
        &Limits::standard(),
    )
    .map_err(|e| format!("cannot reach {}: {e:?}", invitation.url))?;
    if response.status != 200 {
        return Err(format!(
            "{} answers {} {}: does it have enrollment on?",
            invitation.url, response.status, response.reason
        ));
    }
    let root = String::from_utf8(response.body).map_err(|_| "the CA is not text".to_string())?;
    if certificate_fingerprint(&root).as_deref() != Some(invitation.fingerprint.as_str()) {
        return Err(
            "the server's CA is not the one the invitation names; the secret was not sent"
                .to_string(),
        );
    }
    Ok(root)
}

/// Redeem the invitation over a connection pinned to `root`: a new key,
/// and what the server issued for its request.
#[mvl::partial]
#[mvl::effect(Net)]
fn redeem(
    invitation: &Invitation,
    origin: &Origin,
    root: &str,
) -> Result<(String, Issued), String> {
    let (key, csr) = new_request("sluis client")?;
    let tls = TlsClient::trusting(root)?;
    let response = post_via(
        Some(&tls),
        &origin.host,
        origin.port,
        ENROLL_PATH,
        &headers(),
        redemption_body(&invitation.secret, &csr).as_bytes(),
        &Limits::standard(),
    )
    .map_err(|e| format!("cannot reach {}: {e:?}", invitation.url))?;
    if response.status != 200 {
        return Err(format!("{} ({})", refusal(&response.body), response.status));
    }
    Ok((key, parse_issued(&response.body)?))
}

/// Keep what an enrollment gave: the key first (a certificate is useless
/// without it), then the CA, the certificate, the record and the server's
/// snapshot key. Returns the credentials directory.
#[mvl::partial]
#[mvl::effect(Fs, Env, Clock)]
fn store(control: &str, root: &str, key: &str, issued: &Issued) -> Result<PathBuf, String> {
    let files = client_files(None, None, None)?;
    let dir = parent(&files.cert)?;
    let record = Enrolled {
        control: control.to_string(),
        name: issued.name.clone(),
        issued: sluis_core::clock::now_unix(),
        expires: issued.expires,
        attempt: 0,
        failure: String::new(),
    };
    write(&files.key, key)?;
    write(&files.server_ca, root)?;
    write(
        &files.cert,
        &format!("{}{}", issued.certificate, issued.chain),
    )?;
    write(&dir.join(RECORD_FILE), &record.to_json())?;
    let state = sluis_core::dirs::state_dir()
        .ok_or_else(|| "$HOME is not set; no place for sluis's state".to_string())?;
    create_private_dir(&state).map_err(|e| format!("{}: {e}", state.display()))?;
    write(&state.join("server.pub"), &issued.snapshot_key)?;
    Ok(dir)
}

#[mvl::partial]
#[mvl::effect(Fs, Env, Clock, Net)]
pub fn enroll(text: &str) -> Result<(Origin, Vec<String>), String> {
    let invitation = Invitation::parse(text)
        .ok_or("not an invitation: sluis-invite:URL#FINGERPRINT:SECRET".to_string())?;
    let origin = Origin::parse(&invitation.url)?;
    if !origin.tls {
        return Err("an invitation names an https server".to_string());
    }
    let root = fetch_root(&invitation, &origin)?;
    let (key, issued) = redeem(&invitation, &origin, &root)?;
    let dir = store(&invitation.url, &root, &key, &issued)?;
    let lines = vec![
        format!("enrolled as {}", issued.name),
        format!("  credentials in {}", dir.display()),
        "  the proxy renews its certificate half way through its life".to_string(),
    ];
    Ok((origin, lines))
}

#[mvl::total]
fn parent(path: &Path) -> Result<PathBuf, String> {
    path.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| format!("{} has no directory", path.display()))
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn write(path: &Path, text: &str) -> Result<(), String> {
    write_atomic(path, text.as_bytes()).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// The record of an enrollment, if the default credentials came from one.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn enrolled(files: &ClientFiles) -> Option<(Enrolled, PathBuf)> {
    let dir = files.cert.parent()?;
    let path = dir.join(RECORD_FILE);
    let record = Enrolled::from_json(&std::fs::read(&path).ok()?)?;
    Some((record, path))
}

/// Renew now: a new key, a new certificate over the one in force, and
/// `tls` takes it up for its next connection.
#[mvl::partial]
#[mvl::effect(Fs, Net, Clock)]
fn renew_once(
    tls: &TlsClient,
    files: &ClientFiles,
    (record, path): &(Enrolled, PathBuf),
) -> Result<(), String> {
    let origin = Origin::parse(&record.control)?;
    let (key, csr) = new_request("sluis client")?;
    let response = post_via(
        Some(tls),
        &origin.host,
        origin.port,
        RENEW_PATH,
        &headers(),
        renewal_body(&csr).as_bytes(),
        &Limits::standard(),
    )
    .map_err(|e| format!("cannot reach {}: {e:?}", record.control))?;
    if response.status != 200 {
        return Err(format!("{} ({})", refusal(&response.body), response.status));
    }
    let issued = parse_issued(&response.body)?;
    write(&files.key, &key)?;
    write(
        &files.cert,
        &format!("{}{}", issued.certificate, issued.chain),
    )?;
    let renewed = Enrolled {
        issued: sluis_core::clock::now_unix(),
        expires: issued.expires,
        attempt: sluis_core::clock::now_unix(),
        failure: String::new(),
        ..record.clone()
    };
    write(path, &renewed.to_json())?;
    tls.reload(files)
}

/// Keep the certificate current, in a thread of its own: renew when half its
/// life is gone, and try again every ten minutes while that fails. Nothing
/// to do for certificates that weren't enrolled for.
#[mvl::partial]
#[mvl::effect(Console, Fs, Net, Clock)]
pub fn spawn_renewal(tls: TlsClient, files: ClientFiles) {
    if enrolled(&files).is_none() {
        return;
    }
    std::thread::spawn(move || {
        loop {
            let wait = match enrolled(&files) {
                Some(current) => {
                    let due = current.0.renew_at();
                    let now = sluis_core::clock::now_unix();
                    if now >= due {
                        match renew_once(&tls, &files, &current) {
                            Ok(()) => {
                                oplog::emit(
                                    Level::Info,
                                    Layer::Three,
                                    "cert-renewed",
                                    &[("name", current.0.name.clone())],
                                );
                                0
                            }
                            Err(why) => {
                                // Best effort: the failure is logged either way.
                                let failed = Enrolled {
                                    attempt: now,
                                    failure: why.clone(),
                                    ..current.0.clone()
                                };
                                write(&current.1, &failed.to_json()).ok();
                                oplog::emit(
                                    Level::Warn,
                                    Layer::Three,
                                    "cert-renew-failed",
                                    &[("reason", why)],
                                );
                                600
                            }
                        }
                    } else {
                        u64::try_from(due.saturating_sub(now))
                            .unwrap_or(600)
                            .min(3600)
                    }
                }
                None => 3600,
            };
            std::thread::sleep(Duration::from_secs(wait));
        }
    });
}
