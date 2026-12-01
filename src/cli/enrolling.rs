//! Enrollment by one-time code, from the operator's side (#139):
//! `sluis server init-enroll` makes the intermediate CA the server signs
//! clients with, `sluis admin enroll` hands out an invitation and
//! `sluis admin revoke` takes a client's certificates out of use.

use super::layers::{fail, load_config, local_user};
use sluis_core::enroll::{DEFAULT_TTL_SECONDS, Enrollments, Invitation};
use sluis_core::enroller::{crl_path, load_signer, revoke_and_publish, state_dir};
use sluis_core::fsutil::{create_private_dir, write_atomic};
use sluis_core::serverconfig::ServerConfig;
use sluis_core::time::format_rfc3339;
use sluis_core::x509::{Ca, certificate_fingerprint};
use std::path::{Path, PathBuf};

/// What the arguments after `enroll`, `revoke` or `init-enroll` say.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub name: Option<String>,
    pub ttl: Option<String>,
    pub url: Option<String>,
    pub config: Option<PathBuf>,
    pub root_ca: Option<PathBuf>,
    pub root_key: Option<PathBuf>,
    pub dir: Option<PathBuf>,
    pub reenroll: bool,
    pub list: bool,
    pub withdraw: Option<String>,
    pub positional: Vec<String>,
}

#[mvl::total]
pub fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut out = Args::default();
    let mut awaiting: Option<&str> = None;
    for arg in args {
        match awaiting.take() {
            Some("--for") => out.name = Some(arg.clone()),
            Some("--ttl") => out.ttl = Some(arg.clone()),
            Some("--url") => out.url = Some(arg.clone()),
            Some("--withdraw") => out.withdraw = Some(arg.clone()),
            Some("--config") => out.config = Some(PathBuf::from(arg)),
            Some("--root-ca") => out.root_ca = Some(PathBuf::from(arg)),
            Some("--root-key") => out.root_key = Some(PathBuf::from(arg)),
            Some(_) => out.dir = Some(PathBuf::from(arg)),
            None => match arg.as_str() {
                "--reenroll" | "--list" => {
                    out.reenroll |= arg == "--reenroll";
                    out.list |= arg == "--list";
                }
                flag @ ("--for" | "--ttl" | "--url" | "--config" | "--root-ca" | "--root-key"
                | "--dir" | "--withdraw") => awaiting = Some(flag),
                other if other.starts_with('-') => return Err(format!("unknown flag {other}")),
                other => out.positional.push(other.to_string()),
            },
        }
    }
    match awaiting {
        Some(flag) => Err(format!("{flag} needs a value")),
        None => Ok(out),
    }
}

/// A lifetime in seconds: `90`, `90s`, `30m`, `6h` or `1d`.
#[mvl::total]
pub fn parse_ttl(text: &str) -> Result<i64, String> {
    let bad = || format!("--ttl {text}: a number of seconds, or with s, m, h or d after it");
    let (digits, unit) = match text.char_indices().last() {
        Some((at, c)) if c.is_ascii_alphabetic() => (text.get(..at).unwrap_or(""), c),
        _ => (text, 's'),
    };
    let count: i64 = digits.parse().map_err(|_| bad())?;
    let factor = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        _ => return Err(bad()),
    };
    count.checked_mul(factor).ok_or_else(bad)
}

/// `sluis server init-enroll --root-ca FILE --root-key FILE --dir DIR`:
/// make the intermediate CA and say which lines go in `server.toml`. The
/// root key is only read here, so this can run where the root key lives
/// and only `DIR` need reach the server.
#[mvl::partial]
#[mvl::effect(Console, Fs, Clock)]
pub fn init(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let name = "sluis server init-enroll";
    let usage = "usage: sluis server init-enroll --root-ca FILE --root-key FILE --dir DIR";
    let parsed = match parse_args(args) {
        Ok(parsed) => parsed,
        Err(e) => return fail(&mut stderr, name, &format!("{e}\n{usage}"), 2),
    };
    let (Some(root_ca), Some(root_key), Some(dir)) =
        (&parsed.root_ca, &parsed.root_key, &parsed.dir)
    else {
        return fail(&mut stderr, name, usage, 2);
    };
    match write_intermediate(root_ca, root_key, dir, sluis_core::clock::now_unix()) {
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
            0
        }
        Err(e) => fail(&mut stderr, name, &e, 1),
    }
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn write_intermediate(
    root_ca: &Path,
    root_key: &Path,
    dir: &Path,
    now: i64,
) -> Result<Vec<String>, String> {
    let read =
        |path: &Path| std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()));
    let root = Ca::load(&read(root_ca)?, &read(root_key)?)
        .map_err(|e| format!("{}: {e}", root_ca.display()))?;
    let cert_path = dir.join("enroll-ca.pem");
    let key_path = dir.join("enroll-ca.key");
    for path in [&cert_path, &key_path] {
        if path.exists() {
            return Err(format!("{} exists; not overwriting it", path.display()));
        }
    }
    let intermediate = root.issue_intermediate("sluis enrollment CA", now)?;
    create_private_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let io = |path: &Path, e: std::io::Error| format!("{}: {e}", path.display());
    write_atomic(&key_path, intermediate.key_pem().as_bytes()).map_err(|e| io(&key_path, e))?;
    write_atomic(&cert_path, intermediate.certificate_pem().as_bytes())
        .map_err(|e| io(&cert_path, e))?;
    Ok(vec![
        format!("wrote {} and {}", cert_path.display(), key_path.display()),
        "the root key was only read; keep it offline. In server.toml:".to_string(),
        format!("  enroll-ca = \"{}\"", cert_path.display()),
        format!("  enroll-ca-key = \"{}\"", key_path.display()),
    ])
}

/// What `sluis admin enroll` and `revoke` need of the configuration.
#[mvl::partial]
#[mvl::effect(Fs, Env)]
fn enrolling(config: Option<&Path>) -> Result<ServerConfig, String> {
    let config = load_config(config)?;
    match (&config.tls, &config.enroll) {
        (Some(_), Some(_)) => Ok(config),
        _ => {
            Err("server.toml has no enroll-ca and enroll-ca-key (sluis server init-enroll)".into())
        }
    }
}

/// `sluis admin enroll` or `revoke`; `args` follow the command's name.
#[mvl::partial]
#[mvl::effect(Console, Fs, Env, Clock)]
pub fn run(action: &str, args: &[String]) -> i32 {
    let result = match action {
        "enroll" => enroll(args),
        "clients" => clients(args),
        _ => revoke(args),
    };
    match result {
        Ok(()) => 0,
        Err((message, code)) => fail(
            &mut std::io::stderr(),
            &format!("sluis admin {action}"),
            &message,
            code,
        ),
    }
}

/// `sluis admin enroll --for NAME --url URL [--ttl 6h] [--reenroll]`,
/// `--list` for the invitations on record, `--withdraw ID` for taking back
/// an unused one.
#[mvl::partial]
#[mvl::effect(Console, Fs, Env, Clock)]
fn enroll(args: &[String]) -> Result<(), (String, i32)> {
    let usage = "usage: sluis admin enroll --for NAME --url https://HOST:7273 [--ttl 6h] [--reenroll] [--config FILE]
       sluis admin enroll --list
       sluis admin enroll --withdraw ID";
    let parsed = parse_args(args).map_err(|e| (format!("{e}\n{usage}"), 2))?;
    if parsed.list {
        return list_invitations();
    }
    if let Some(id) = &parsed.withdraw {
        let name = open_records()
            .and_then(|records| records.revoke_invite(id))
            .map_err(|e| (e, 1))?;
        println!("withdrew the invitation for {name}: its secret no longer redeems");
        return Ok(());
    }
    let (Some(name), Some(url)) = (&parsed.name, &parsed.url) else {
        return Err((usage.to_string(), 2));
    };
    let ttl = match &parsed.ttl {
        Some(text) => parse_ttl(text).map_err(|e| (e, 2))?,
        None => DEFAULT_TTL_SECONDS,
    };
    let config = enrolling(parsed.config.as_deref()).map_err(|e| (e, 1))?;
    let Some(tls) = &config.tls else {
        return Err(("no TLS keys in server.toml".to_string(), 1));
    };
    let root = std::fs::read_to_string(&tls.client_ca)
        .map_err(|e| (format!("{}: {e}", tls.client_ca.display()), 1))?;
    let fingerprint = certificate_fingerprint(&root).ok_or_else(|| {
        (
            format!("{} holds no certificate", tls.client_ca.display()),
            1,
        )
    })?;
    let records = open_records().map_err(|e| (e, 1))?;
    let now = sluis_core::clock::now_unix();
    let secret = records
        .mint(name, &local_user(), (now, ttl), parsed.reenroll)
        .map_err(|e| (e, 1))?;
    let invitation = Invitation {
        url: url.trim_end_matches('/').to_string(),
        fingerprint,
        secret,
    };
    println!("{}", invitation.render());
    println!(
        "for {name}; good once, for {} minutes: sluis login --code '<the line above>'",
        ttl / 60
    );
    Ok(())
}

/// `sluis admin revoke NAME [--config FILE]`.
#[mvl::partial]
#[mvl::effect(Console, Fs, Env, Clock)]
fn revoke(args: &[String]) -> Result<(), (String, i32)> {
    let usage = "usage: sluis admin revoke NAME [--config FILE]";
    let parsed = parse_args(args).map_err(|e| (format!("{e}\n{usage}"), 2))?;
    let [name] = parsed.positional.as_slice() else {
        return Err((usage.to_string(), 2));
    };
    let config = enrolling(parsed.config.as_deref()).map_err(|e| (e, 1))?;
    let (Some(tls), Some(files)) = (&config.tls, &config.enroll) else {
        return Err(("no enrollment in server.toml".to_string(), 1));
    };
    let records = open_records().map_err(|e| (e, 1))?;
    let signer = load_signer(files).map_err(|e| (e, 1))?;
    let now = sluis_core::clock::now_unix();
    let dir = state_dir().map_err(|e| (e, 1))?;
    let crl = crl_path(&dir);
    let count = revoke_and_publish(&records, &signer.0, (&tls.client_crl, &crl), (name, now))
        .map_err(|e| (e, 1))?;
    println!(
        "revoked {name}: {count} certificate(s) now on the CRL; the server takes it up at its next connection"
    );
    Ok(())
}

/// `sluis admin enroll --list`: id, name, state, minter and expiry of every
/// invitation on record. The id names one for `--withdraw`; the secret is
/// not on record.
#[mvl::partial]
#[mvl::effect(Console, Fs, Clock)]
fn list_invitations() -> Result<(), (String, i32)> {
    let records = open_records().map_err(|e| (e, 1))?;
    let rows = records.invitations(sluis_core::clock::now_unix());
    if rows.is_empty() {
        println!("no invitations");
    }
    for row in rows {
        println!(
            "{}  {:<8}  {:<24}  by {:<16}  expires {}",
            row.id,
            row.state.label(),
            row.name,
            row.minter,
            format_rfc3339(row.expires)
        );
    }
    Ok(())
}

/// `sluis admin clients`: every enrolled client, with when its certificate
/// expires, when one was last issued to it (its renewal, about every half
/// life, so not a per-request "last seen"), and who enrolled it.
#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn clients(args: &[String]) -> Result<(), (String, i32)> {
    parse_args(args).map_err(|e| (format!("{e}\nusage: sluis admin clients"), 2))?;
    let rows = open_records().map_err(|e| (e, 1))?.clients();
    if rows.is_empty() {
        println!("no enrolled clients");
    }
    for row in rows {
        let c = &row.client;
        println!(
            "{:<24}  {:<7}  expires {}  renewed {}  by {}",
            c.name,
            if c.live { "live" } else { "revoked" },
            format_rfc3339(c.expires()),
            format_rfc3339(c.renewed),
            row.minter.as_deref().unwrap_or("unknown")
        );
    }
    Ok(())
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn open_records() -> Result<Enrollments, String> {
    let dir = state_dir()?;
    Enrollments::open(&dir)
        .map_err(|e| format!("cannot open the enrollment records {}: {e}", dir.display()))
}
