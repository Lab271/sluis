//! `sluis login --code INVITATION` (#139): trade a one-time invitation for a
//! short-lived client certificate, and everything else a proxy needs to
//! trust the server: its CA and its snapshot key. The proxy renews the
//! certificate itself, half way through its life.

use super::layers::{client_files, fail};
use sluis_core::control::{ENROLL_CA_PATH, ENROLL_PATH};
use sluis_core::enroll::Invitation;
use sluis_core::enrolled::{Enrolled, Issued, RECORD_FILE, parse_issued, redemption_body, refusal};
use sluis_core::fsutil::{create_private_dir, write_atomic};
use sluis_core::http::client::{fetch, post_via};
use sluis_core::http::limits::Limits;
use sluis_core::http::tls::{ClientFiles, TlsClient};
use sluis_core::oplog::{self, Layer, Level};
use sluis_core::renewal::{Look, headers, look, request as request_renewal, until};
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
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
            0
        }
        Err(e) => fail(&mut stderr, "sluis login", &e, 1),
    }
}

/// Run `sluis renew`: renew this machine's certificate now, without waiting
/// for the proxy to do it half way through its life. A running proxy reads
/// its certificate at start, so it has to be restarted to use this one.
#[mvl::partial]
#[mvl::effect(Console, Env, Fs, Clock, Net)]
pub fn renew_command(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    if !args.is_empty() {
        return fail(&mut stderr, "sluis renew", "takes no arguments", 2);
    }
    let files = match client_files(None, None, None) {
        Ok(files) => files,
        Err(e) => return fail(&mut stderr, "sluis renew", &e, 1),
    };
    let Some(current) = enrolled(&files) else {
        return fail(
            &mut stderr,
            "sluis renew",
            "not enrolled (run `sluis login`)",
            1,
        );
    };
    let result =
        TlsClient::with_pinned_ca(&files).and_then(|tls| renew_once(&tls, &files, &current));
    if let Err(e) = result {
        let now = sluis_core::clock::now_unix();
        let hint = if current.0.expires <= now {
            " (the certificate has expired: ask for a new invitation and run `sluis login`)"
        } else {
            ""
        };
        return fail(&mut stderr, "sluis renew", &format!("{e}{hint}"), 1);
    }
    let lines = enrolled(&files).map_or_else(Vec::new, |(record, _)| {
        record.describe(sluis_core::clock::now_unix())
    });
    for line in lines {
        println!("{line}");
    }
    0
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

/// What an enrollment gave, before anything is kept: for a `--no-cache`
/// proxy that is all of it, held in memory (#338).
#[derive(Debug, Clone)]
pub struct Credentials {
    /// The control plane the invitation named: where to renew.
    pub control: String,
    /// The server's CA, the one the invitation's fingerprint names.
    pub root: String,
    /// The new private key (PEM).
    pub key: String,
    pub issued: Issued,
}

impl Credentials {
    /// The certificate and the chain behind it, as one PEM text.
    #[mvl::total]
    fn certificate_chain(&self) -> String {
        format!("{}{}", self.issued.certificate, self.issued.chain)
    }
}

/// Trade the invitation for credentials, writing nothing.
#[mvl::partial]
#[mvl::effect(Net)]
pub fn redeem_invitation(text: &str) -> Result<Credentials, String> {
    let invitation = Invitation::parse(text)
        .ok_or("not an invitation: sluis-invite:URL#FINGERPRINT:SECRET".to_string())?;
    let origin = Origin::parse(&invitation.url)?;
    if !origin.tls {
        return Err("an invitation names an https server".to_string());
    }
    let root = fetch_root(&invitation, &origin)?;
    let (key, issued) = redeem(&invitation, &origin, &root)?;
    Ok(Credentials {
        control: invitation.url,
        root,
        key,
        issued,
    })
}

#[mvl::partial]
#[mvl::effect(Fs, Env, Clock, Net)]
pub fn enroll(text: &str) -> Result<Vec<String>, String> {
    let credentials = redeem_invitation(text)?;
    let dir = store(
        &credentials.control,
        &credentials.root,
        &credentials.key,
        &credentials.issued,
    )?;
    Ok(vec![
        format!("enrolled as {}", credentials.issued.name),
        format!("  credentials in {}", dir.display()),
        "  the proxy renews its certificate half way through its life".to_string(),
    ])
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
    let (key, issued) = request_renewal(tls, &record.control)?;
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

/// Log how a renewal went, and say how long to wait before the next look:
/// none after a success (the new certificate sets the next time), ten
/// minutes after a failure.
#[mvl::partial]
#[mvl::effect(Console)]
fn renewed(result: Result<(), String>, name: &str) -> u64 {
    match result {
        Ok(()) => {
            oplog::emit(
                Level::Info,
                Layer::Three,
                "cert-renewed",
                &[("name", name.to_string())],
            );
            0
        }
        Err(why) => {
            oplog::emit(
                Level::Warn,
                Layer::Three,
                "cert-renew-failed",
                &[("reason", why)],
            );
            600
        }
    }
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
                        let result = renew_once(&tls, &files, &current);
                        if let Err(why) = &result {
                            // Best effort: the failure is logged either way.
                            let failed = Enrolled {
                                attempt: now,
                                failure: why.clone(),
                                ..current.0.clone()
                            };
                            write(&current.1, &failed.to_json()).ok();
                        }
                        renewed(result, &current.0.name)
                    } else {
                        until(due, now)
                    }
                }
                None => 3600,
            };
            std::thread::sleep(Duration::from_secs(wait));
        }
    });
}

/// The TLS client for credentials held in memory.
#[mvl::partial]
pub fn memory_client(credentials: &Credentials) -> Result<TlsClient, String> {
    TlsClient::with_pem(
        &credentials.root,
        &credentials.certificate_chain(),
        &credentials.key,
    )
}

/// [`spawn_renewal`] for credentials held in memory (`--no-cache`, #338): the
/// thread keeps the record itself, and a renewed key and certificate go into
/// `tls` and nowhere else.
#[mvl::partial]
#[mvl::effect(Console, Net, Clock)]
pub fn spawn_memory_renewal(tls: TlsClient, credentials: Credentials) {
    std::thread::spawn(move || {
        let mut record = Enrolled {
            control: credentials.control.clone(),
            name: credentials.issued.name.clone(),
            issued: sluis_core::clock::now_unix(),
            expires: credentials.issued.expires,
            attempt: 0,
            failure: String::new(),
        };
        loop {
            let wait = match look(
                &tls,
                &credentials.root,
                &mut record,
                sluis_core::clock::now_unix,
            ) {
                Look::Waiting(seconds) => seconds,
                Look::Renewed => renewed(Ok(()), &record.name),
                Look::Failed(why) => renewed(Err(why), &record.name),
            };
            std::thread::sleep(Duration::from_secs(wait));
        }
    });
}
