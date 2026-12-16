//! `sluis server`: layers 1 and 2 in one process (ADR-0006, E3-S1). Layer 2,
//! the gate, listens on `--listen` for `sluis proxy` (and any other layer 3);
//! layer 1 listens on a free loopback port only the gate uses. The gate and
//! the control plane speak plain HTTP on loopback, or mTLS on any address
//! when `server.toml` configures it (E8-S1).

use super::layers::{
    ServerLogs, client_files, config_path, describe_advisories, describe_places, describe_policy,
    exit_when_stdin_closes, fail, listen, load_config, load_policy, local, open_advisories,
    open_log, open_token, parse_metrics, policy_path, spawn_control_plane, spawn_layers_1_and_2,
    spawn_metrics, spawn_osv_refresh, spawn_reverify, spawn_web, warn_plaintext,
};
use sluis_core::control::ControlPlane;
use sluis_core::enroller::Enroller;
use sluis_core::http::Limits;
use sluis_core::http::tls::{TlsClient, TlsServer};
use sluis_core::logs::SyncPolicy;
use sluis_core::protocol::LayerAddr;
use sluis_core::registry::Registry;
use sluis_core::serverconfig::ServerConfig;
use sluis_core::upstream::{Origin, Upstream};
use std::io::Write;
use std::net::TcpListener;
use std::time::Duration;

/// Options for `sluis server`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The address the gate listens on (the data plane): loopback unless
    /// mTLS is configured.
    pub listen: (String, u16),
    /// The address of the control plane (ADR-0008), likewise.
    pub control: (String, u16),
    /// The statistics page (`--web`): loopback, or a private address behind
    /// a load balancer (#451; the security group is then the boundary).
    pub web: (String, u16),
    /// The balancer's network (`--web-trusted-proxy`): its `X-Forwarded-For`
    /// names the client in the logs (#451). `server.toml` can set it too.
    pub web_trusted_proxy: Option<sluis_core::http::proxy::TrustedProxy>,
    /// Registries pointed at another origin (`--upstream cargo=http://...`).
    pub origins: Vec<(Registry, Origin)>,
    /// The policy file (`--policy`); `None` is the default place.
    pub policy: Option<std::path::PathBuf>,
    /// The checksum database's key in place of Go's (`--sumdb-key`).
    pub sumdb_key: Option<String>,
    /// `server.toml` (`--config`); `None` is the default place.
    pub config: Option<std::path::PathBuf>,
    /// Where a scraper reads `/metrics` (`--metrics ADDR`, loopback; #203).
    /// Off unless given: a fixed default port would collide between servers.
    /// Checked when the listener opens.
    pub metrics: Option<String>,
}

/// Split `HOST:PORT`.
#[mvl::total]
fn parse_listen(flag: &str, value: &str) -> Result<(String, u16), String> {
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| format!("{flag} needs HOST:PORT, got {value}"))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| format!("invalid port in {flag}: {value}"))?;
    Ok((host.to_string(), port))
}

/// `--control` for `reload`: `https://HOST:PORT` (mTLS), or `HOST:PORT` or
/// `http://HOST:PORT` on loopback; and whether it is mTLS.
#[mvl::total]
fn parse_control(value: &str) -> Result<((String, u16), bool), String> {
    let (host, port, tls) = if value.contains("://") {
        let origin = Origin::parse(value).map_err(|e| format!("--control: {e}"))?;
        (origin.host, origin.port, origin.tls)
    } else {
        let (host, port) = parse_listen("--control", value)?;
        (host, port, false)
    };
    let loopback = matches!(host.as_str(), "127.0.0.1" | "localhost");
    if ![tls, loopback].contains(&true) {
        return Err(format!(
            "--control off this machine is https:// (mTLS); plain HTTP is for loopback: {value}"
        ));
    }
    Ok(((host, port), tls))
}

/// Without mTLS both listeners stay on loopback: the per-user token would
/// travel in the clear, and anyone who can reach the port could use it.
#[mvl::total]
fn check_exposure(options: &Options, tls: bool) -> Result<(), String> {
    for (flag, (host, port)) in [
        ("--listen", &options.listen),
        ("--control", &options.control),
    ] {
        let loopback = matches!(host.as_str(), "127.0.0.1" | "localhost");
        if ![tls, loopback].contains(&true) {
            return Err(format!(
                "{flag} must be a loopback address unless server.toml configures mTLS (tls-cert, tls-key, client-ca, client-crl): {host}:{port}"
            ));
        }
    }
    Ok(())
}

/// Parse `sluis server` arguments.
#[mvl::total]
pub fn parse_options(args: &[String]) -> Result<Options, String> {
    let (metrics, args) = super::layers::take_metrics(args);
    let mut options = Options {
        listen: ("127.0.0.1".to_string(), 7272),
        control: ("127.0.0.1".to_string(), 7273),
        web: ("127.0.0.1".to_string(), 7274),
        web_trusted_proxy: None,
        metrics,
        origins: Vec::new(),
        policy: None,
        sumdb_key: None,
        config: None,
    };
    let mut awaiting: Option<&str> = None;
    for arg in &args {
        match awaiting.take() {
            Some(flag) => set_value(&mut options, flag, arg)?,
            None => match arg.as_str() {
                flag @ ("--listen"
                | "--control"
                | "--web"
                | "--web-trusted-proxy"
                | "--upstream"
                | "--policy"
                | "--sumdb-key"
                | "--config") => awaiting = Some(flag),
                other => return Err(format!("unknown argument for server: {other}")),
            },
        }
    }
    if let Some(flag) = awaiting {
        return Err(format!("{flag} needs a value"));
    }
    check_web_port(&options)?;
    Ok(options)
}

/// Store the value of a flag that takes one (`awaiting` holds its name).
#[mvl::total]
fn set_value(options: &mut Options, flag: &str, arg: &str) -> Result<(), String> {
    match flag {
        "--listen" => options.listen = parse_listen("--listen", arg)?,
        "--control" => options.control = parse_listen("--control", arg)?,
        "--web" => options.web = parse_listen("--web", arg)?,
        "--web-trusted-proxy" => {
            options.web_trusted_proxy = Some(sluis_core::http::proxy::TrustedProxy::parse(arg)?);
        }
        "--policy" => options.policy = Some(std::path::PathBuf::from(arg)),
        "--sumdb-key" => options.sumdb_key = Some(arg.to_string()),
        "--config" => options.config = Some(std::path::PathBuf::from(arg)),
        _ => {
            let (name, url) = arg
                .split_once('=')
                .ok_or_else(|| format!("--upstream needs REGISTRY=URL, got {arg}"))?;
            let registry =
                Registry::from_name(name).ok_or_else(|| format!("unknown registry: {name}"))?;
            options.origins.push((registry, Origin::parse(url)?));
        }
    }
    Ok(())
}

/// The scraper and the page each take a port: on one port the second bind
/// would fail with a bare "address in use", so say why here (#451).
#[mvl::total]
fn check_web_port(options: &Options) -> Result<(), String> {
    let Some(address) = &options.metrics else {
        return Ok(());
    };
    let (_, metrics_port) = parse_metrics(address)?;
    // Port 0 asks the system for any free port, so two of them never clash.
    if metrics_port != 0 && metrics_port == options.web.1 {
        return Err(format!(
            "--web and --metrics need different ports (both {})",
            options.web.1
        ));
    }
    Ok(())
}

/// Run `sluis server` until the process is stopped. Returns an exit code
/// only when startup fails.
#[mvl::partial]
#[mvl::effect(Console, Fs, Env, Clock, Net)]
pub fn command(args: &[String]) -> i32 {
    // `sluis server recall|block|release|verify …` works on the records.
    if let Some(action @ ("recall" | "block" | "release" | "verify" | "rescan")) =
        args.first().map(String::as_str)
    {
        return super::records::command(action, args.get(1..).unwrap_or(&[]));
    }
    if args.first().map(String::as_str) == Some("reload") {
        return reload(args.get(1..).unwrap_or(&[]));
    }
    if args.first().map(String::as_str) == Some("check") {
        return check(args.get(1..).unwrap_or(&[]));
    }
    if args.first().map(String::as_str) == Some("init-enroll") {
        return super::enrolling::init(args.get(1..).unwrap_or(&[]));
    }
    if args.first().map(String::as_str) == Some("init-tls") {
        return init_tls(args.get(1..).unwrap_or(&[]));
    }
    let mut stderr = std::io::stderr();
    let options = match parse_options(args) {
        Ok(o) => o,
        Err(e) => return fail(&mut stderr, "sluis server", &e, 2),
    };
    let config = match load_config(options.config.as_deref()) {
        Ok(config) => config,
        Err(e) => return fail(&mut stderr, "sluis server", &e, 1),
    };
    if let Err(e) = check_exposure(&options, config.tls.is_some()) {
        return fail(&mut stderr, "sluis server", &e, 2);
    }
    match start(&options, config) {
        Ok(()) => 0,
        Err(e) => fail(&mut stderr, "sluis server", &e, 1),
    }
}

/// What `sluis server init-tls` was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitTls {
    /// Where the four files a server mounts go.
    pub dir: std::path::PathBuf,
    /// The names the server certificate covers: DNS names and IP addresses.
    pub names: Vec<String>,
    /// Where the CA key goes; `None` is `ca-private/ca.key` next to `dir`.
    pub ca_key: Option<std::path::PathBuf>,
}

/// Parse `init-tls DIR --name HOST [--name HOST…] [--ca-key FILE]`.
#[mvl::total]
pub fn parse_init_tls(args: &[String]) -> Result<InitTls, String> {
    let mut dir = None;
    let mut names = Vec::new();
    let mut ca_key = None;
    let mut awaiting: Option<&str> = None;
    for arg in args {
        match awaiting.take() {
            Some("--name") => names.push(arg.clone()),
            Some(_) => ca_key = Some(std::path::PathBuf::from(arg)),
            None => match arg.as_str() {
                flag @ ("--name" | "--ca-key") => awaiting = Some(flag),
                other if other.starts_with("--") => {
                    return Err(format!("unknown argument for init-tls: {other}"));
                }
                other if dir.is_none() => dir = Some(std::path::PathBuf::from(other)),
                other => return Err(format!("init-tls takes one directory, got also {other}")),
            },
        }
    }
    if let Some(flag) = awaiting {
        return Err(format!("{flag} needs a value"));
    }
    let dir = dir.ok_or("a directory is required")?;
    if names.is_empty() {
        return Err("at least one --name HOST is required".to_string());
    }
    Ok(InitTls { dir, names, ca_key })
}

/// Where the CA key goes when `--ca-key` isn't given: `ca-private/ca.key`
/// next to `dir`, so mounting `dir` into a container never mounts the key.
#[mvl::partial]
#[mvl::effect(Fs)]
fn default_ca_key(dir: &std::path::Path) -> Result<std::path::PathBuf, String> {
    let absolute = std::path::absolute(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let parent = absolute
        .parent()
        .ok_or_else(|| format!("{} has no parent; give --ca-key FILE", dir.display()))?;
    Ok(parent.join("ca-private").join("ca.key"))
}

/// `sluis server init-tls DIR --name HOST [--name HOST…] [--ca-key FILE]`:
/// everything a server needs to listen beyond loopback (#267). Writes a new
/// CA's certificate, a server certificate for the names, its key and an
/// empty CRL into `DIR`, and the CA's key somewhere else, to keep offline.
/// Refuses to overwrite any of them. Prints the four `server.toml` keys.
#[mvl::partial]
#[mvl::effect(Console, Fs, Clock)]
fn init_tls(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let request = match parse_init_tls(args) {
        Ok(request) => request,
        Err(e) => {
            let usage =
                "usage: sluis server init-tls DIR --name HOST [--name HOST…] [--ca-key FILE]";
            return fail(
                &mut stderr,
                "sluis server init-tls",
                &format!("{e}\n{usage}"),
                2,
            );
        }
    };
    match write_tls(&request, sluis_core::clock::now_unix()) {
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
            0
        }
        Err(e) => fail(&mut stderr, "sluis server init-tls", &e, 1),
    }
}

/// Make the CA, the server certificate and the CRL, write them, and say what
/// was done and which lines go in `server.toml`.
#[mvl::partial]
#[mvl::effect(Fs)]
fn write_tls(request: &InitTls, now: i64) -> Result<Vec<String>, String> {
    use sluis_core::fsutil::{create_private_dir, write_atomic};
    use sluis_core::x509::Ca;
    let ca_key = match &request.ca_key {
        Some(path) => path.clone(),
        None => default_ca_key(&request.dir)?,
    };
    let files = [
        ("ca.pem", request.dir.join("ca.pem")),
        ("server.pem", request.dir.join("server.pem")),
        ("server.key", request.dir.join("server.key")),
        ("ca.crl", request.dir.join("ca.crl")),
    ];
    check_init_tls(request, &files, &ca_key)?;
    let ca = Ca::generate("sluis CA", now)?;
    let server = ca.issue_server(&request.names, now)?;
    let crl = ca.empty_crl_pem(now)?;
    let io = |path: &std::path::Path, e: std::io::Error| format!("{}: {e}", path.display());
    write_ca_key(&ca_key, ca.key_pem().as_bytes())?;
    create_private_dir(&request.dir).map_err(|e| io(&request.dir, e))?;
    for (name, path) in &files {
        let content = match *name {
            "ca.pem" => ca.certificate_pem(),
            "server.pem" => server.certificate_pem.clone(),
            "server.key" => server.key_pem.clone(),
            _ => crl.clone(),
        };
        write_atomic(path, content.as_bytes()).map_err(|e| io(path, e))?;
    }
    Ok(tls_report(request, &ca_key, now))
}

/// Write the CA's key into its own private directory, apart from the files a
/// server mounts.
#[mvl::partial]
#[mvl::effect(Fs)]
fn write_ca_key(path: &std::path::Path, pem: &[u8]) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("{} has no directory", path.display()))?;
    sluis_core::fsutil::create_private_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    sluis_core::fsutil::write_atomic(path, pem).map_err(|e| format!("{}: {e}", path.display()))
}

/// Refuse a request that would replace a file, or has a name with spaces
/// around it. Nothing is touched if any of the five exists: a second run must
/// never replace a key a server is running with, or a CA key kept for later.
#[mvl::partial]
#[mvl::effect(Fs)]
fn check_init_tls(
    request: &InitTls,
    files: &[(&str, std::path::PathBuf)],
    ca_key: &std::path::Path,
) -> Result<(), String> {
    for path in files.iter().map(|(_, path)| path.as_path()).chain([ca_key]) {
        if path.exists() {
            return Err(format!("{} exists; not overwriting it", path.display()));
        }
    }
    if let Some(name) = request
        .names
        .iter()
        .find(|name| name.trim() != name.as_str())
    {
        return Err(format!("{name:?} has spaces around it"));
    }
    Ok(())
}

/// What `init-tls` says it did, and the lines to put in `server.toml`.
#[mvl::total]
fn tls_report(request: &InitTls, ca_key: &std::path::Path, now: i64) -> Vec<String> {
    use sluis_core::x509::SERVER_DAYS;
    let dir = request.dir.display();
    vec![
        format!("wrote {dir}/ca.pem, server.pem, server.key and ca.crl"),
        format!(
            "server certificate for {}: valid {SERVER_DAYS} days, until {}",
            request.names.join(", "),
            sluis_core::time::format_rfc3339(
                now.saturating_add(SERVER_DAYS.saturating_mul(86_400))
            )
        ),
        format!(
            "CA key: {}\n  Keep it OFFLINE: move it off this machine, to a vault or an offline disk. It signs every\n  certificate and CRL; never mount it into the server or its container.",
            ca_key.display()
        ),
        String::new(),
        "server.toml (a relative path is taken from the directory server.toml is in):".to_string(),
        format!("  tls-cert = \"{dir}/server.pem\""),
        format!("  tls-key = \"{dir}/server.key\""),
        format!("  client-ca = \"{dir}/ca.pem\""),
        format!("  client-crl = \"{dir}/ca.crl\""),
        String::new(),
        "Proxies get ca.pem as their --server-ca. Client certificates are issued apart from this"
            .to_string(),
        "command (docs/mtls.md); this one issues none.".to_string(),
    ]
}

/// `sluis server check [--policy FILE] [--config FILE]`: read the policy and
/// `server.toml` as the server would, without starting anything, and say for
/// each whether it is valid (E8 hardening, #205), and the TLS files it names
/// (E8-S1). Exit 0 when both are (an
/// absent default file is: the defaults apply), 1 when one isn't, 2 for bad
/// arguments. Each parser stops at its first error, which is the one named.
#[mvl::partial]
#[mvl::effect(Console, Fs, Env, Net)]
fn check(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let usage = "usage: sluis server check [--policy FILE] [--config FILE]";
    let mut policy: Option<std::path::PathBuf> = None;
    let mut config: Option<std::path::PathBuf> = None;
    for pair in args.chunks(2) {
        match pair {
            [flag, value] if flag == "--policy" => policy = Some(value.into()),
            [flag, value] if flag == "--config" => config = Some(value.into()),
            _ => return fail(&mut stderr, "sluis server check", usage, 2),
        }
    }
    let policy_file = match policy.clone().map_or_else(policy_path, Ok) {
        Ok(path) => path,
        Err(e) => return fail(&mut stderr, "sluis server check", &e, 1),
    };
    let config_file = match config_path(config.as_deref()) {
        Ok(path) => path,
        Err(e) => return fail(&mut stderr, "sluis server check", &e, 1),
    };
    let policy_ok = check_file(&policy_file, policy.is_some(), |text| {
        sluis_core::policy::parse(text)
            .map(|p| {
                format!(
                    "ok, delay {} days, {} exclusions, {} internal namespaces, {} cuts",
                    p.delay_days,
                    p.exclusions.len(),
                    p.internal.len(),
                    p.cuts.len()
                )
            })
            .map_err(|e| format!("{}: {}", e.line, e.what))
    });
    let config_ok = check_file(&config_file, config.is_some(), |text| {
        sluis_core::serverconfig::ServerConfig::parse(text)
            .map(|_| "ok".to_string())
            .map_err(|e| e.strip_prefix("line ").unwrap_or(&e).to_string())
    });
    let tls_ok = !config_ok || check_tls(&config_file);
    let storage_ok = !config_ok || check_storage(&config_file);
    if [policy_ok, config_ok, tls_ok, storage_ok].contains(&false) {
        1
    } else {
        0
    }
}

/// For `check`: when `server.toml` configures mTLS, load its certificates,
/// key and CRL as the server would, and say whether they are usable.
#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn check_tls(config_file: &std::path::Path) -> bool {
    let Ok(ServerConfig {
        tls: Some(files), ..
    }) = ServerConfig::load(config_file)
    else {
        return true;
    };
    match TlsServer::load(files.clone()) {
        Ok(_) => {
            println!(
                "tls: ok, client certificates from {}, revoked per {}",
                files.client_ca.display(),
                files.client_crl.display()
            );
            true
        }
        Err(e) => {
            say_error(&format!("tls: {e}"));
            false
        }
    }
}

/// For `check`: when `server.toml` names a `blob-store` (and a
/// `released-blob-store`), open it as the server would and reach the bucket:
/// list it, write a marker object and delete it again (#145).
#[mvl::partial]
#[mvl::effect(Console, Fs, Net)]
fn check_storage(config_file: &std::path::Path) -> bool {
    let Ok(config) = ServerConfig::load(config_file) else {
        return true;
    };
    let places = [
        ("blob-store", config.blob_store),
        ("released-blob-store", config.released_blob_store),
    ];
    let mut all_ok = true;
    for (name, location) in places {
        let Some(location) = location else { continue };
        match sluis_core::objstore::probe(&location) {
            Ok(()) => println!("{name}: ok, reached {location}, listed, wrote and deleted"),
            Err(e) => {
                say_error(&format!("{name}: cannot use {location}: {e}"));
                all_ok = false;
            }
        }
    }
    all_ok
}

/// Read and parse one file for `check`, printing the outcome: `FILE: ok …`
/// on stdout, or `FILE:LINE: what` on stderr. A missing file is valid when
/// it is the default place (the defaults apply), not when it was named.
#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn check_file(
    path: &std::path::Path,
    named: bool,
    parse: impl Fn(&str) -> Result<String, String>,
) -> bool {
    let shown = path.display();
    match std::fs::read_to_string(path) {
        Ok(text) => match parse(&text) {
            Ok(summary) => {
                println!("{shown}: {summary}");
                true
            }
            Err(e) => {
                say_error(&format!("{shown}:{e}"));
                false
            }
        },
        Err(e) if ![e.kind() == std::io::ErrorKind::NotFound, !named].contains(&false) => {
            println!("{shown}: absent: the defaults apply");
            true
        }
        Err(e) => {
            say_error(&format!("{shown}: cannot read: {e}"));
            false
        }
    }
}

/// One line on stderr; a failed write changes nothing about the outcome.
#[mvl::total]
#[mvl::effect(Console)]
fn say_error(line: &str) {
    match writeln!(std::io::stderr(), "{line}") {
        Ok(()) | Err(_) => {}
    }
}

/// `sluis server reload [--control HOST:PORT | https://HOST:PORT] [--server-ca
/// FILE] [--client-cert FILE] [--client-key FILE]`: ask the running server,
/// through its control plane, to read its policy file again now (E7-S2,
/// ADR-0008), and print the diff. A control plane on mTLS (E8-S1) is asked
/// with a client certificate, from the default places unless given. Exit 0
/// when the file was read (changed or not), 1 when it was refused or the
/// server couldn't be asked, 2 for bad arguments.
#[mvl::partial]
#[mvl::effect(Console, Fs, Env)]
fn reload(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let usage = "usage: sluis server reload [--control HOST:PORT | https://HOST:PORT] [--server-ca FILE] [--client-cert FILE] [--client-key FILE]";
    let mut control = (("127.0.0.1".to_string(), 7273), false);
    let mut files: [Option<std::path::PathBuf>; 3] = Default::default();
    for pair in args.chunks(2) {
        match pair {
            [flag, value] if flag == "--control" => match parse_control(value) {
                Ok(parsed) => control = parsed,
                Err(e) => return fail(&mut stderr, "sluis server reload", &e, 2),
            },
            [flag, value] if flag == "--server-ca" => files[0] = Some(value.into()),
            [flag, value] if flag == "--client-cert" => files[1] = Some(value.into()),
            [flag, value] if flag == "--client-key" => files[2] = Some(value.into()),
            _ => return fail(&mut stderr, "sluis server reload", usage, 2),
        }
    }
    let ((host, port), over_tls) = control;
    // Over mTLS the certificate is the credential; on loopback, the token.
    let (token, tls) = if over_tls {
        let [server_ca, cert, key] = &files;
        let tls = client_files(server_ca.as_deref(), cert.as_deref(), key.as_deref())
            .and_then(|files| TlsClient::with_pinned_ca(&files));
        match tls {
            Ok(tls) => (None, Some(tls)),
            Err(e) => return fail(&mut stderr, "sluis server reload", &e, 1),
        }
    } else {
        match open_token() {
            Ok(token) => (Some(token), None),
            Err(e) => return fail(&mut stderr, "sluis server reload", &e, 1),
        }
    };
    let headers = sluis_core::guard::with_authorization(
        &[(
            sluis_core::protocol::PROTOCOL_HEADER.to_string(),
            sluis_core::protocol::PROTOCOL_VERSION.to_string(),
        )],
        token.as_deref(),
    );
    let response = match sluis_core::http::client::post_via(
        tls.as_ref(),
        &host,
        port,
        sluis_core::control::RELOAD_PATH,
        &headers,
        b"",
        &Limits::standard(),
    ) {
        Ok(response) => response,
        Err(e) => {
            return fail(
                &mut stderr,
                "sluis server reload",
                &format!(
                    "cannot reach the control plane on {host}:{port} (is sluis server running?): {e:?}"
                ),
                1,
            );
        }
    };
    let answer = sluis_core::json::parse(&response.body).ok();
    let field = |name: &str| {
        answer
            .as_ref()
            .and_then(|a| a.get(name))
            .and_then(sluis_core::json::Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    if response.status != 200 {
        let why = match field("error") {
            e if e.is_empty() => format!("the server answered {}", response.status),
            e => e,
        };
        return fail(&mut stderr, "sluis server reload", &why, 1);
    }
    match field("outcome").as_str() {
        "loaded" => print!("reloaded {}\n{}", field("from"), field("diff")),
        // The gate also notices a changed file at its next request, so an
        // edit can already be in force when the operator asks.
        _ => println!("{} unchanged: what it says is in force", field("from")),
    }
    0
}

/// What enrollment by one-time code needs, once `server.toml` asks for it.
struct Enrollment {
    records: sluis_core::enroll::Enrollments,
    signer: (sluis_core::x509::Ca, String),
    root_pem: String,
    /// The CRL the listeners read: the CA's and the enrollment CA's.
    crl: std::path::PathBuf,
    /// What the web's invitation and client screens use (#303 to #305).
    admin: sluis_core::web::EnrollAdmin,
}

/// Open the enrollment records and the signing CA, and write the CRL that
/// names the clients revoked so far. `None` when the configuration doesn't
/// ask for enrollment.
#[mvl::partial]
#[mvl::effect(Fs, Clock)]
fn open_enrollment(config: &ServerConfig, control_port: u16) -> Result<Option<Enrollment>, String> {
    use sluis_core::enroller::{crl_path, load_signer, state_dir, write_crl};
    let (Some(tls), Some(files)) = (&config.tls, &config.enroll) else {
        return Ok(None);
    };
    let dir = state_dir()?;
    let records = sluis_core::enroll::Enrollments::open(&dir)
        .map_err(|e| format!("cannot open the enrollment records {}: {e}", dir.display()))?;
    let signer = load_signer(files)?;
    let root_pem = std::fs::read_to_string(&tls.client_ca)
        .map_err(|e| format!("{}: {e}", tls.client_ca.display()))?;
    let crl = crl_path(&dir);
    write_crl(
        &records,
        &signer.0,
        (&tls.client_crl, &crl),
        sluis_core::clock::now_unix(),
    )?;
    let fingerprint = sluis_core::x509::certificate_fingerprint(&root_pem)
        .ok_or_else(|| format!("{} holds no certificate", tls.client_ca.display()))?;
    let admin = sluis_core::web::EnrollAdmin {
        records: records.clone(),
        files: files.clone(),
        crl: (tls.client_crl.clone(), crl.clone()),
        fingerprint,
        control_url: config.sso.as_ref().map_or(String::new(), |sso| {
            sluis_core::web::default_control_url(&sso.redirect_url, control_port)
        }),
    };
    Ok(Some(Enrollment {
        records,
        signer,
        root_pem,
        crl,
        admin,
    }))
}

/// The control plane with its enrollment routes, when the server has them.
#[mvl::total]
fn with_enrollment(
    plane: ControlPlane,
    enrollment: Option<Enrollment>,
    snapshot_key: &str,
) -> ControlPlane {
    match enrollment {
        Some(e) => plane.with_enrollment(std::sync::Arc::new(Enroller::new(
            e.records,
            e.signer,
            e.root_pem,
            snapshot_key.to_string(),
        ))),
        None => plane,
    }
}

/// What the banner adds when enrollment is on.
#[mvl::total]
fn enrollment_note(enrollment: Option<&Enrollment>) -> &'static str {
    if enrollment.is_some() {
        ", enrollment"
    } else {
        ""
    }
}

/// The gate's and the control plane's TLS servers, when TLS is on.
type ServerTls = (
    Option<std::sync::Arc<TlsServer>>,
    Option<std::sync::Arc<TlsServer>>,
);

/// The TLS servers for the gate and for the control plane. With enrollment
/// both read the combined CRL; the control plane lets a client in without a
/// certificate when it enrolls: its routes then ask for the certificate
/// themselves.
#[mvl::partial]
#[mvl::effect(Fs)]
fn server_tls(config: &ServerConfig, enrollment: Option<&Enrollment>) -> Result<ServerTls, String> {
    let Some(files) = &config.tls else {
        return Ok((None, None));
    };
    let Some(e) = enrollment else {
        let gate = std::sync::Arc::new(TlsServer::load(files.clone())?);
        return Ok((Some(gate.clone()), Some(gate)));
    };
    let files = sluis_core::http::tls::ServerFiles {
        client_crl: e.crl.clone(),
        ..files.clone()
    };
    let gate = std::sync::Arc::new(TlsServer::load(files.clone())?);
    let control = std::sync::Arc::new(TlsServer::load_optional(files)?);
    Ok((Some(gate), Some(control)))
}

#[mvl::partial]
#[mvl::effect(Console, Fs, Clock)]
fn start(options: &Options, config: ServerConfig) -> Result<(), String> {
    warn_plaintext("sluis server", &options.origins);
    let enrollment = open_enrollment(&config, options.control.1)?;
    let (listen_tls, control_tls) = server_tls(&config, enrollment.as_ref())?;
    let scheme = if listen_tls.is_some() {
        "https"
    } else {
        "http"
    };
    let policy = load_policy(options.policy.as_deref())?;
    let advisories = open_advisories()?;
    let limits = Limits::standard();
    let tls = TlsClient::with_mozilla_roots()?;
    let upstream = options
        .origins
        .iter()
        .fold(Upstream::public(tls, limits), |u, (r, o)| {
            u.with_origin(*r, o.clone())
        });
    let upstream = match &options.sumdb_key {
        Some(key) => upstream.with_sumdb_key(key)?,
        None => upstream,
    };
    let upstream = upstream
        .with_metadata_ttl(Duration::from_secs(config.metadata_ttl_secs))
        .with_log(open_log("upstream", SyncPolicy::BATCHED, &config)?);
    let logs = ServerLogs::open(&config)?;
    let token = open_token()?;
    let layer2 = listen(&options.listen.0, options.listen.1)?;
    let layer2_addr = local(&layer2)?;
    let layer1 = listen("127.0.0.1", 0)?;
    let layer1_addr = local(&layer1)?;
    let control = listen(&options.control.0, options.control.1)?;
    let control_addr = local(&control)?;
    let (web, web_addr, sso, metrics) =
        open_web(&options.web, &config, options.metrics.as_deref())?;
    // The command line wins over server.toml.
    let trusted = options.web_trusted_proxy.or(config.web_trusted_proxy);
    let plane = ControlPlane::new();

    println!("sluis server {}", sluis_core::VERSION);
    for registry in Registry::ALL {
        println!(
            "  {:<6} -> {}",
            registry.name(),
            upstream.origin(registry).url()
        );
    }
    println!("{}", describe_policy(&policy));
    println!("{}", describe_advisories(&advisories));
    for line in describe_places(options.config.as_deref()) {
        println!("{line}");
    }
    // The gate's line comes last: tests wait for it, and read these too.
    println!(
        "  control:  {scheme}://{}:{} (management: reload{})",
        control_addr.host,
        control_addr.port,
        enrollment_note(enrollment.as_ref())
    );
    println!(
        "  web:      http://{}:{} (statistics page, read-only: put a proxy in front)",
        web_addr.host, web_addr.port
    );
    announce_metrics(metrics.as_ref().map(|(_, addr)| addr));
    announce_sso(&sso);
    announce_scan(config.clamd.as_deref());
    let warn_open = sso.is_none();
    if warn_open {
        warn_signin_off();
    }
    println!(
        "  upstream: {}:{} (layer 1, internal: only the gate talks to it)",
        layer1_addr.host, layer1_addr.port
    );
    println!(
        "  gate:     {scheme}://{}:{} (layer 2: point sluis proxy and sluis audit --server here)",
        layer2_addr.host, layer2_addr.port
    );
    let upstream_log = upstream.log().cloned();
    let go_follow = upstream.go_follow();
    let (book, fetcher, lister) = spawn_layers_1_and_2(
        upstream,
        token.clone(),
        limits,
        std::sync::Arc::clone(&policy),
        std::sync::Arc::clone(&advisories),
        layer1,
        layer2,
        listen_tls.clone(),
        &logs,
        config.blob_store.as_deref(),
        config.released_blob_store.as_deref(),
        config.clamd.as_deref().map(sluis_core::clamd::Clamd::at),
        config.git_origin.as_deref(),
    )?;
    spawn_server_metrics(
        metrics.map(|(listener, _)| listener),
        std::sync::Arc::clone(&advisories),
        std::sync::Arc::clone(&book),
    );
    spawn_web(
        web,
        sluis_core::web::Sources {
            book: std::sync::Arc::clone(&book),
            policy: std::sync::Arc::clone(&policy),
            advisories: std::sync::Arc::clone(&advisories),
            decisions: std::sync::Arc::clone(&logs.decisions),
            served: Some(std::sync::Arc::clone(&logs.downloads)),
            upstream: upstream_log,
            packages: true,
            advisory_max_age: sluis_core::web::advisory_max_age(config.osv_refresh_secs),
            go_follow: Some(go_follow),
            scanner: config.clamd.clone(),
            fetcher: Some(fetcher),
            lister: Some(lister),
        },
        sso,
        warn_open,
        enrollment.as_ref().map(|e| e.admin.clone()),
        trusted,
    );
    let plane = plane.with_reload(std::sync::Arc::clone(&policy), std::sync::Arc::clone(&book));
    let plane = with_enrollment(plane, enrollment, book.public_hex());
    spawn_control_plane(control, token, plane, control_tls);
    spawn_osv_refresh(
        advisories,
        std::sync::Arc::clone(&book),
        policy,
        config.clone(),
    );
    spawn_reverify(book, config);
    exit_when_stdin_closes();
    // The layers run in their own threads; this one only keeps the process up.
    loop {
        std::thread::park();
    }
}

/// The scraper's listener (`--metrics`), bound early so a bad address stops
/// the start, with where it listens.
#[mvl::partial]
#[mvl::effect(Fs)]
fn open_metrics(address: Option<&str>) -> Result<Option<(TcpListener, LayerAddr)>, String> {
    let Some(address) = address else {
        return Ok(None);
    };
    let (host, port) = parse_metrics(address)?;
    let listener = listen(&host, port)?;
    let addr = local(&listener)?;
    Ok(Some((listener, addr)))
}

/// The `metrics:` line of the banner, when the listener is on.
#[mvl::partial]
#[mvl::effect(Console)]
fn announce_metrics(addr: Option<&LayerAddr>) {
    if let Some(addr) = addr {
        println!(
            "  metrics:  http://{}:{}/metrics (read-only, loopback: a scraper on this machine reads it)",
            addr.host, addr.port
        );
    }
}

/// Serve `/metrics` once the book is open, when the listener is on.
#[mvl::partial]
#[mvl::effect(Fs, Clock)]
fn spawn_server_metrics(
    listener: Option<TcpListener>,
    advisories: std::sync::Arc<sluis_core::osv::db::Advisories>,
    book: std::sync::Arc<sluis_core::book::Book>,
) {
    if let Some(listener) = listener {
        spawn_metrics(listener, gauges(advisories, book));
    }
}

/// The gauges `/metrics` reads at each scrape (#203): how old the advisory
/// data and the snapshot are, the snapshot's sequence, and the mirror's size
/// on local disk (an S3-backed mirror shows 0 here).
#[mvl::partial]
#[mvl::effect(Fs, Clock)]
fn gauges(
    advisories: std::sync::Arc<sluis_core::osv::db::Advisories>,
    book: std::sync::Arc<sluis_core::book::Book>,
) -> impl Fn() -> Vec<sluis_core::metrics::Gauge> + Send + Sync + 'static {
    use sluis_core::metrics::Gauge;
    move || {
        let mut out = Vec::new();
        for registry in Registry::ALL {
            if let Some(stamp) = advisories.stamp(registry) {
                out.push(Gauge {
                    name: "sluis_advisory_data_age_seconds",
                    help: "Seconds since the advisory data for a registry was replaced.",
                    labels: vec![("registry", registry.name().to_string())],
                    value: stamp.elapsed().map_or(0.0, |age| age.as_secs() as f64),
                });
            }
        }
        let sequence = book.root().join("snapshots").join("sequence");
        if let Ok(modified) = std::fs::metadata(&sequence).and_then(|m| m.modified()) {
            out.push(Gauge {
                name: "sluis_snapshot_age_seconds",
                help: "Seconds since the server last issued a snapshot.",
                labels: Vec::new(),
                value: modified.elapsed().map_or(0.0, |age| age.as_secs() as f64),
            });
        }
        if let Some(n) = std::fs::read_to_string(&sequence)
            .ok()
            .and_then(|t| t.trim().parse::<u64>().ok())
        {
            out.push(Gauge {
                name: "sluis_snapshot_sequence",
                help: "The sequence number of the latest snapshot.",
                labels: Vec::new(),
                value: n as f64,
            });
        }
        if let Some(root) = sluis_core::dirs::data_dir() {
            out.push(Gauge {
                name: "sluis_mirror_bytes",
                help: "Bytes in the mirror on local disk.",
                labels: Vec::new(),
                value: sluis_core::metrics::dir_bytes_cached(&root.join("store"), 30),
            });
        }
        out
    }
}

/// Okta sign-in from `server.toml` (#236): the secret is read from its file
/// here, so a missing or empty file stops the start, never a half-open page.
#[mvl::partial]
#[mvl::effect(Fs)]
/// Okta sign-in, when the config asks for it.
type OpenSso = Option<std::sync::Arc<sluis_core::sso::Sso<sluis_core::sso::Network>>>;

/// The web listener and its address, the Okta sign-in settings, and the
/// scraper's listener with its address.
type WebListeners = (
    TcpListener,
    LayerAddr,
    OpenSso,
    Option<(TcpListener, LayerAddr)>,
);

/// The web listener, its address, the Okta sign-in settings if any, and the
/// scraper's listener when `--metrics` asks for one: all the loopback
/// listeners that serve people or scrapers, opened together.
#[mvl::partial]
#[mvl::effect(Fs)]
fn open_web(
    address: &(String, u16),
    config: &ServerConfig,
    metrics: Option<&str>,
) -> Result<WebListeners, String> {
    let web = listen(&address.0, address.1)?;
    let addr = local(&web)?;
    Ok((web, addr, open_sso(config)?, open_metrics(metrics)?))
}

/// The warning that the web screens have no sign-in: on the console beside
/// the `web:` line, and in the log so it reaches journald.
#[mvl::partial]
#[mvl::effect(Console, Clock)]
fn warn_signin_off() {
    println!(
        "  warning:  web sign-in is off: anyone who can reach the web port sees /, /served and /query"
    );
    sluis_core::oplog::emit(
        sluis_core::oplog::Level::Warn,
        sluis_core::oplog::Layer::Three,
        "web-signin-off",
        &[(
            "why",
            "no sso-* keys: the web screens are open to whoever reaches the port".to_string(),
        )],
    );
}

/// The banner line for the malware scan: on at a `clamd`, or off.
#[mvl::partial]
#[mvl::effect(Console)]
fn announce_scan(clamd: Option<&str>) {
    match clamd {
        Some(address) => println!(
            "  av scan:  clamd at {address} (every fetched artifact; no answer fails closed)"
        ),
        None => println!("  av scan:  off (set clamd in server.toml to scan fetched artifacts)"),
    }
}

/// The banner line for Okta sign-in, when it is on.
#[mvl::partial]
#[mvl::effect(Console)]
fn announce_sso(sso: &OpenSso) {
    if let Some(sso) = sso {
        println!(
            "  sso:      Okta sign-in, group {} (callback {})",
            sso.config().admin_group,
            sso.config().redirect_url
        );
    }
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn open_sso(config: &ServerConfig) -> Result<OpenSso, String> {
    let Some(settings) = &config.sso else {
        return Ok(None);
    };
    let secret = std::fs::read_to_string(&settings.secret_file).map_err(|e| {
        format!(
            "sso-client-secret-file {}: {e}",
            settings.secret_file.display()
        )
    })?;
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&settings.secret_file)
            .map_err(|e| format!("sso-client-secret-file: {e}"))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "sso-client-secret-file {} must not be readable by group or others (chmod 600)",
                settings.secret_file.display()
            ));
        }
    }
    let sso_config = sluis_core::sso::Config {
        issuer: settings.issuer.clone(),
        client_id: settings.client_id.clone(),
        client_secret: sluis_core::sso::Credential::new(secret.trim()),
        redirect_url: settings.redirect_url.clone(),
        admin_group: settings.admin_group.clone(),
    };
    sso_config.check()?;
    let network = sluis_core::sso::Network::new()?;
    Ok(Some(std::sync::Arc::new(sluis_core::sso::Sso::new(
        sso_config, network,
    ))))
}

/// MC/DC vectors for `check_web_port` (ADR-0011). The harvest only counts
/// tests named `mcdc` that run in-process, so they call `parse_options`,
/// which runs the check, rather than the integration binary.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod mcdc {
    use super::parse_options;

    #[mvl::total]
    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    #[allow(
        non_snake_case,
        reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
    )]
    #[mvl::partial]
    fn mcdc__cli_server_check_web_port_9c43314e__v1_both_ports_equal_and_nonzero() {
        let a = args(&["--web", "127.0.0.1:7274", "--metrics", "127.0.0.1:7274"]);
        assert!(parse_options(&a).is_err());
    }

    #[test]
    #[allow(
        non_snake_case,
        reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
    )]
    #[mvl::partial]
    fn mcdc__cli_server_check_web_port_9c43314e__v2_metrics_port_zero() {
        let a = args(&["--web", "127.0.0.1:0", "--metrics", "127.0.0.1:0"]);
        assert!(parse_options(&a).is_ok());
    }

    #[test]
    #[allow(
        non_snake_case,
        reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
    )]
    #[mvl::partial]
    fn mcdc__cli_server_check_web_port_9c43314e__v3_ports_differ() {
        let a = args(&["--web", "127.0.0.1:7274", "--metrics", "127.0.0.1:7275"]);
        assert!(parse_options(&a).is_ok());
    }
}
