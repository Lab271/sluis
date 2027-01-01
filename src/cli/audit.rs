//! `sluis audit` (E2b, spec 001 Req 10): check a project's locked
//! dependencies against the policy, OSV advisories and the registries, with no
//! sluis server needed. Token-light by design: silent per package on success,
//! one summary line, and every failure on one line that says what to do.
//!
//! Exit codes: 0 passed, 1 findings that fail the policy, 2 the audit couldn't
//! run (a bad flag, an unreadable lockfile or policy, the network).
//! `sluis audit update-db` fetches OSV's bulk data for `--offline` (E2b-S3).

use super::layers::{client_files, token_path};
use super::login;
use sluis_core::audit::lockfiles::{discover, read, without_skipped};
use sluis_core::audit::metadata::Origin;
use sluis_core::audit::{self, AuditError, OsvMode, report};
use sluis_core::guard;
use sluis_core::http::tls::TlsClient;
use sluis_core::model::LockfileEntry;
use sluis_core::osv::{Endpoint, OsvError, bulk_endpoint, db};
use sluis_core::policy::{self, Policy};
use sluis_core::registry::Registry;
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const HELP: &str = "usage: sluis audit [options] [PATH…]
       sluis audit update-db [cargo|npm|pypi|go]

Checks the lockfiles (Cargo.lock, package-lock.json, pnpm-lock.yaml,
yarn.lock, uv.lock, pylock.toml, a hash-pinned requirements.txt, and go.sum
with the replace directives of go.mod) at or under each PATH
(default: .) against the policy, OSV advisories and the registries. Prints
nothing per package when all is well, and one summary line. Exit code 0 when
the audit passes, 1 when a finding fails the policy, 2 when it couldn't run.

options:
  --standalone       stay local: ask the registries directly, never the
                     enrolled server or a running sluis dev (use it in CI)
  --server URL       audit against a sluis server (https://HOST:7272 over
                     mTLS, or http://127.0.0.1:7272); with no --server, the
                     one this machine is enrolled with is asked, and its
                     policy is the one applied. Fail on anything it
                     recalled, blocked or holds, or never saw; its snapshot
                     is verified first
  --server-key HEX   the server's public key (else pinned on first use)
  --server-ca FILE   with https://, the CA the server's certificate must chain
                     to (default: server-ca.pem in ~/.local/share/sluis)
  --client-cert FILE with https://, this machine's certificate (client.pem)
  --client-key FILE  ...and its key (client.key)
  --policy FILE      judge by this file, also against a server (default: the
                     server's policy when there is a server, else
                     ./sluis-policy.toml if it exists)
  --offline          read OSV's bulk data (`sluis audit update-db`) instead of
                     asking api.osv.dev, so the dependency list stays local
  --informational KIND
                     list only the informational advisories (RustSec's
                     unmaintained, notice, unsound) of the locked packages:
                     KIND is one of those, or `all`
  --format FORMAT    text (default) or json (see docs/audit-json.md)
  -q, --quiet        print only failures, and nothing at all when the audit passes
  --port N           the port of sluis dev to ask (default 7271), when it runs
  --osv URL          use another OSV API, scheme://host[:port]
  --upstream R=URL   use another origin for a registry (cargo=…, npm=…, pypi=… or
                     go=…, which is the checksum database)
  --sumdb-key KEY    the checksum database's key, in place of Go's
  -h, --help         show this help

update-db downloads OSV's advisory data for `--offline` into the cache.
";

/// How the report is printed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Text,
    Json,
}

/// What `sluis audit` was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Options {
    standalone: bool,
    policy: Option<PathBuf>,
    offline: bool,
    format: Format,
    /// `--informational`: the kind to list, or `all`.
    informational: Option<String>,
    quiet: bool,
    port: u16,
    osv: Option<Endpoint>,
    cargo: Option<Endpoint>,
    npm: Option<Endpoint>,
    pypi: Option<Endpoint>,
    /// Go's checksum database, and its key in place of Go's (a test server).
    go: Option<Endpoint>,
    sumdb_key: Option<String>,
    server: Option<Endpoint>,
    server_key: Option<String>,
    server_ca: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    paths: Vec<PathBuf>,
}

/// What the arguments ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Parsed {
    Help,
    Audit(Box<Options>),
}

#[mvl::total]
fn endpoint(url: &str) -> Result<Endpoint, String> {
    let origin = sluis_core::upstream::Origin::parse(url)?;
    Ok(Endpoint {
        host: origin.host,
        port: origin.port,
        tls: origin.tls,
    })
}

#[mvl::total]
fn format(value: &str) -> Result<Format, String> {
    match value {
        "text" => Ok(Format::Text),
        "json" => Ok(Format::Json),
        other => Err(format!("unknown format `{other}`; expected text or json")),
    }
}

/// Apply the value that followed a flag.
#[mvl::total]
fn take_value(options: &mut Options, flag: &str, value: &str) -> Result<(), String> {
    match flag {
        "--policy" => options.policy = Some(PathBuf::from(value)),
        "--format" => options.format = format(value)?,
        "--informational" => options.informational = Some(value.to_string()),
        "--port" => {
            options.port = value
                .parse()
                .map_err(|_| format!("invalid port: {value}"))?;
        }
        "--osv" => options.osv = Some(endpoint(value)?),
        "--sumdb-key" => options.sumdb_key = Some(value.to_string()),
        "--server" => {
            let server = endpoint(value)?;
            // Over plain HTTP the per-user token travels in the clear.
            let loopback = matches!(server.host.as_str(), "127.0.0.1" | "localhost" | "::1");
            if ![server.tls, loopback].contains(&true) {
                return Err(format!(
                    "--server off this machine is https:// (mTLS); http:// is for loopback: {value}"
                ));
            }
            options.server = Some(server);
        }
        "--server-ca" => options.server_ca = Some(PathBuf::from(value)),
        "--client-cert" => options.client_cert = Some(PathBuf::from(value)),
        "--client-key" => options.client_key = Some(PathBuf::from(value)),
        "--server-key" => {
            let valid = [
                value.len() == 64,
                value.chars().all(|c| c.is_ascii_hexdigit()),
            ];
            if valid.contains(&false) {
                return Err(format!(
                    "--server-key takes the server's public key in hex: {value}"
                ));
            }
            options.server_key = Some(value.to_ascii_lowercase());
        }
        _ => {
            let (name, url) = value
                .split_once('=')
                .ok_or_else(|| format!("--upstream wants REGISTRY=URL, got `{value}`"))?;
            match Registry::from_name(name) {
                Some(Registry::Cargo) => options.cargo = Some(endpoint(url)?),
                Some(Registry::Npm) => options.npm = Some(endpoint(url)?),
                Some(Registry::Pypi) => options.pypi = Some(endpoint(url)?),
                Some(Registry::Go) => options.go = Some(endpoint(url)?),
                None => {
                    return Err(format!(
                        "unknown registry `{name}`; expected {}",
                        Registry::names()
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Why `--server` can't go with the other options, if it can't.
#[mvl::total]
fn conflict(options: &Options) -> Option<&'static str> {
    options.server.as_ref()?;
    if options.informational.is_some() {
        return Some("--informational reads OSV's advisories; it doesn't go with --server");
    }
    if options.standalone {
        return Some("--server asks the server; it doesn't go with --standalone or --offline");
    }
    if options.offline {
        return Some("--server asks the server; it doesn't go with --standalone or --offline");
    }
    None
}

/// Parse `sluis audit` arguments. An unknown flag is an error.
#[mvl::total]
fn parse(args: &[String]) -> Result<Parsed, String> {
    let mut options = Options {
        standalone: false,
        policy: None,
        offline: false,
        format: Format::Text,
        informational: None,
        quiet: false,
        port: 7271,
        osv: None,
        cargo: None,
        npm: None,
        pypi: None,
        go: None,
        sumdb_key: None,
        server: None,
        server_key: None,
        server_ca: None,
        client_cert: None,
        client_key: None,
        paths: Vec::new(),
    };
    // A flag that takes a value waits here for the next argument.
    let mut pending: Option<&str> = None;
    for arg in args {
        if let Some(flag) = pending.take() {
            take_value(&mut options, flag, arg)?;
            continue;
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Parsed::Help),
            "--standalone" => options.standalone = true,
            "--offline" => options.offline = true,
            "-q" | "--quiet" => options.quiet = true,
            "--policy" => pending = Some("--policy"),
            "--format" => pending = Some("--format"),
            "--informational" => pending = Some("--informational"),
            "--port" => pending = Some("--port"),
            "--osv" => pending = Some("--osv"),
            "--sumdb-key" => pending = Some("--sumdb-key"),
            "--upstream" => pending = Some("--upstream"),
            "--server" => pending = Some("--server"),
            "--server-key" => pending = Some("--server-key"),
            "--server-ca" => pending = Some("--server-ca"),
            "--client-cert" => pending = Some("--client-cert"),
            "--client-key" => pending = Some("--client-key"),
            flag if flag.starts_with('-') => {
                return Err(format!("unknown argument for audit: {flag}"));
            }
            path => options.paths.push(PathBuf::from(path)),
        }
    }
    if let Some(flag) = pending {
        return Err(format!("{flag} needs a value"));
    }
    if let Some(why) = conflict(&options) {
        return Err(why.to_string());
    }
    Ok(Parsed::Audit(Box::new(options)))
}

/// The text report: grouped and coloured on a terminal, the one-line-per-
/// finding form everywhere else (pipes, CI, agents) and with `NO_COLOR` set.
#[mvl::partial]
#[mvl::effect(Console, Env)]
fn render_text(report: &audit::Report, quiet: bool) -> String {
    use std::io::IsTerminal;
    if !std::io::stdout().is_terminal() {
        return report::text(report, quiet);
    }
    if std::env::var_os("NO_COLOR").is_some() {
        return report::text(report, quiet);
    }
    report::text_pretty(report, quiet)
}

/// Run `sluis audit …` and return the exit code.
#[mvl::partial]
#[mvl::effect(Console, Fs, Net, Env)]
pub fn command(args: &[String]) -> i32 {
    if args.first().map(String::as_str) == Some("update-db") {
        return update_db(args.get(1..).unwrap_or(&[]));
    }
    let options = match parse(args) {
        Ok(Parsed::Help) => {
            print!("{HELP}");
            return 0;
        }
        Ok(Parsed::Audit(o)) => *o,
        Err(e) => return fail(&format!("{e}\n\n{HELP}")),
    };
    match run(&options) {
        Ok(code) => code,
        Err(e) => fail(&format!("could not run: {e}")),
    }
}

/// The server to audit against when `--server` is not given: the enrolled
/// one, unless the audit was asked to stay local (`--standalone`,
/// `--offline`) or to judge by a file (`--policy`). `None` keeps the audit
/// local.
#[mvl::total]
fn resolve_server(options: &Options, enrolled: Option<Endpoint>) -> Option<Endpoint> {
    if options.server.is_some() || options.standalone || options.offline || options.policy.is_some()
    {
        return None;
    }
    enrolled
}

/// The server this machine is enrolled with, when it is: the gate's
/// address. With no `--server`, `sluis audit` asks it, so the policy that
/// counts is the server's and nobody keeps a local list (#500).
#[mvl::partial]
#[mvl::effect(Fs)]
fn enrolled_server() -> Option<Endpoint> {
    let files = client_files(None, None, None).ok()?;
    let url =
        login::enrolled(&files).and_then(|(record, _)| super::proxy::gate_url(&record.control))?;
    let origin = sluis_core::upstream::Origin::parse(&url).ok()?;
    // Over plain HTTP the token travels in the clear: loopback only, as
    // for a `--server` given by hand. Anything else is not a server to
    // send a credential to; the audit stays local.
    let loopback = matches!(origin.host.as_str(), "127.0.0.1" | "localhost" | "::1");
    (origin.tls || loopback).then_some(Endpoint {
        host: origin.host,
        port: origin.port,
        tls: origin.tls,
    })
}

/// The server to ask, with its credential: the client certificate over
/// mTLS, else the token the proxy presents over plain HTTP (#496).
#[mvl::partial]
#[mvl::effect(Fs, Net)]
fn server_of(options: &Options) -> Result<sluis_core::audit::server::Server, String> {
    let endpoint = options.server.as_ref().ok_or("no server was given")?;
    // Over mTLS the certificate is the credential; on loopback, the token
    // the proxy presents (#496).
    let (token, tls) = if endpoint.tls {
        let files = client_files(
            options.server_ca.as_deref(),
            options.client_cert.as_deref(),
            options.client_key.as_deref(),
        )?;
        (None, Some(TlsClient::with_pinned_ca(&files)?))
    } else {
        let token = token_path()
            .ok()
            .and_then(|p| guard::read_token(&p).ok().flatten())
            .ok_or(
                "no sluis token on this machine: --server http:// needs the token the sluis proxy presents to it",
            )?;
        (Some(token), None)
    };
    Ok(sluis_core::audit::server::Server {
        host: endpoint.host.clone(),
        port: endpoint.port,
        token,
        tls,
    })
}

/// The policy that judges this audit's lockfiles, from the start: the
/// server's when there is a server and no file was named, else the local
/// one. So no local file can skip a lockfile or allow a source behind the
/// server's back (#500).
#[mvl::partial]
#[mvl::effect(Console, Fs, Net)]
fn policy_for(options: &Options) -> Result<Policy, String> {
    match &options.server {
        Some(_) if options.policy.is_none() => server_policy(&server_of(options)?),
        _ => load_policy(options),
    }
}

/// The policy in force on the server, for the audit's local checks: the
/// text the gate serves, parsed. When the server runs the defaults and has
/// no file to serve (404), so does the audit.
#[mvl::partial]
#[mvl::effect(Net)]
fn server_policy(server: &sluis_core::audit::server::Server) -> Result<Policy, String> {
    let text = server.get(sluis_core::protocol::POLICY_PATH).map_err(|e| {
        format!(
            "cannot read the policy from the server: {e:?}; pass --policy FILE to audit against a file instead, or --standalone to stay local"
        )
    })?;
    parse_server_policy(&text)
}

/// The policy the server sent, as text. Empty text is the default policy.
#[mvl::total]
fn parse_server_policy(text: &[u8]) -> Result<Policy, String> {
    let Ok(text) = std::str::from_utf8(text) else {
        return Err("the server's policy is not UTF-8".to_string());
    };
    if text.trim().is_empty() {
        return Ok(Policy::default());
    }
    policy::parse(text).map_err(|e| format!("the server's policy: line {}: {}", e.line, e.what))
}

#[mvl::partial]
#[mvl::effect(Console, Fs, Net, Env)]
fn run(options: &Options) -> Result<i32, String> {
    // With no `--server` of its own, the audit asks the server this machine
    // is enrolled with (#500): one list, the server's. Standalone and
    // offline audits, and one that names a policy, stay local.
    let owned;
    let options = match resolve_server(options, enrolled_server()) {
        Some(server) => {
            owned = Options {
                server: Some(server),
                ..options.clone()
            };
            &owned
        }
        None => options,
    };
    let paths = if options.paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        options.paths.clone()
    };
    // The policy that judges the lockfiles is the one in force for this
    // audit from the start: the server's when there is a server (unless
    // `--policy` names a file), else the local one. So no local file can
    // skip a lockfile or allow a source behind the server's back (#500).
    if let Some(why) = conflict(options) {
        return Err(why.to_string());
    }
    let policy = policy_for(options)?;
    let found = without_skipped(discover(&paths)?, &paths, &policy.audit_skips);
    if found.is_empty() {
        return Err(format!(
            "no Cargo.lock, package-lock.json, pnpm-lock.yaml, yarn.lock, uv.lock, pylock.toml, go.sum or hash-pinned requirements.txt under {}",
            paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<String>>()
                .join(", ")
        ));
    }
    let locked: Vec<(Registry, LockfileEntry)> = read(&found)?;
    if options.server.is_some() {
        let server = server_of(options)?;
        let state = sluis_core::dirs::state_dir()
            .ok_or("cannot find a state directory: set HOME or XDG_STATE_HOME")?;
        let follower = sluis_core::snapshot::Follower::open(
            &state,
            options.server_key.clone(),
            sluis_core::clock::now_unix,
        );
        let mut report = audit::run_server(&locked, found.len(), &policy, &server, &follower)
            .map_err(explain)?
            .with_notes(sluis_core::audit::lockfiles::notes(&found));
        report.images = sluis_core::audit::images::scan(&paths);
        report.locations = sluis_core::audit::lockfiles::locations(&found);
        let rendered = match options.format {
            Format::Text => render_text(&report, options.quiet),
            Format::Json => report::json(&report),
        };
        print!("{rendered}");
        return Ok(i32::from(report.failed()));
    }
    let osv = if options.offline {
        OsvMode::Offline(
            db::default_root()
                .ok_or("cannot find a cache directory: set HOME or XDG_CACHE_HOME")?,
        )
    } else {
        OsvMode::Online(options.osv.clone().unwrap_or_else(Endpoint::osv))
    };
    let audit_options = audit::Options {
        policy,
        origin: origin(options),
        osv,
        now: now()?,
    };
    let mut report = audit::run(&locked, found.len(), &audit_options)
        .map_err(explain)?
        .with_notes(sluis_core::audit::lockfiles::notes(&found));
    report.images = sluis_core::audit::images::scan(&paths);
    report.locations = sluis_core::audit::lockfiles::locations(&found);
    report = narrow(report, options);
    let rendered = match options.format {
        Format::Text => render_text(&report, options.quiet),
        Format::Json => report::json(&report),
    };
    print!("{rendered}");
    Ok(i32::from(report.failed()))
}

/// The report as `--informational` asks for it: only those advisories.
#[mvl::total]
fn narrow(report: audit::Report, options: &Options) -> audit::Report {
    match &options.informational {
        Some(kind) => report.informational_only(Some(kind.as_str()).filter(|k| *k != "all")),
        None => report,
    }
}

/// The policy from `--policy`, else `./sluis-policy.toml` if there is one,
/// else the defaults.
#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn load_policy(options: &Options) -> Result<Policy, String> {
    let (path, required) = match &options.policy {
        Some(p) => (p.clone(), true),
        None => (PathBuf::from("sluis-policy.toml"), false),
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => policy::parse(&text)
            .map_err(|e| format!("{}: line {}: {}", path.display(), e.line, e.what)),
        Err(e) if ![e.kind() == std::io::ErrorKind::NotFound, !required].contains(&false) => {
            // A failed write to stderr changes nothing about the audit.
            writeln!(
                std::io::stderr(),
                "sluis audit: no {} found, using the default policy",
                path.display()
            )
            .ok();
            Ok(Policy::default())
        }
        Err(e) => Err(format!("cannot read the policy {}: {e}", path.display())),
    }
}

/// Where to ask for registry metadata: a running `sluis dev` (unless
/// `--standalone`), else the registries directly.
#[mvl::partial]
#[mvl::effect(Fs, Net, Env)]
fn origin(options: &Options) -> Origin {
    let tls = |host: &str| Endpoint {
        host: host.to_string(),
        port: 443,
        tls: true,
    };
    let via = if options.standalone {
        None
    } else {
        via_sluis(options.port)
    };
    if let Some(via) = via {
        return via;
    }
    Origin::Direct {
        cargo: options
            .cargo
            .clone()
            .unwrap_or_else(|| tls("index.crates.io")),
        npm: options
            .npm
            .clone()
            .unwrap_or_else(|| tls("registry.npmjs.org")),
        pypi: options.pypi.clone().unwrap_or_else(|| tls("pypi.org")),
        go: options.go.clone().unwrap_or_else(|| tls("sum.golang.org")),
        sumdb_key: options.sumdb_key.clone(),
    }
}

/// A running `sluis proxy` or `sluis dev` on `port`, if there is one. It
/// asks for no token (#496).
#[mvl::partial]
#[mvl::effect(Net)]
fn via_sluis(port: u16) -> Option<Origin> {
    sluis_dev_is_listening(port).then(|| Origin::Via {
        endpoint: Endpoint::plain("127.0.0.1", port),
    })
}

#[mvl::partial]
#[mvl::effect(Net)]
fn sluis_dev_is_listening(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
}

#[mvl::partial]
#[mvl::effect(Env)]
fn now() -> Result<i64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("the clock is before 1970: {e}"))
        .and_then(|d| i64::try_from(d.as_secs()).map_err(|e| e.to_string()))
}

/// Why an audit couldn't run, and what to try.
#[mvl::partial]
fn explain(error: AuditError) -> String {
    match error {
        AuditError::Osv(OsvError::NoDatabase(what) | OsvError::Database(what)) => what,
        AuditError::Osv(OsvError::Network(what)) => format!(
            "cannot reach OSV ({what}); retry, or use --offline with data from `sluis audit update-db`"
        ),
        AuditError::Osv(OsvError::Status { path, status }) => {
            format!("OSV answered {status} for {path}; retry, or use --offline")
        }
        AuditError::Osv(other) => format!("OSV: {other:?}"),
        AuditError::Metadata(sluis_core::audit::metadata::MetaError::Network {
            package: Some(package),
            error,
        }) => format!("cannot reach the registry for {package} ({error}); retry"),
        AuditError::Metadata(sluis_core::audit::metadata::MetaError::Network {
            package: None,
            error,
        }) => format!("cannot reach the registry ({error}); retry"),
        AuditError::Metadata(sluis_core::audit::metadata::MetaError::Status { path, status }) => {
            format!("the registry answered {status} for {path}; retry")
        }
        AuditError::Metadata(other) => format!("registry metadata: {other:?}"),
        AuditError::Server(sluis_core::audit::server::ServerError::Snapshot(what)) => {
            format!("the server's snapshot can't be trusted: {what}")
        }
        AuditError::Server(sluis_core::audit::server::ServerError::Network(what)) => {
            format!("cannot reach the sluis server ({what}); retry")
        }
        AuditError::Server(other) => format!("the sluis server: {other:?}"),
    }
}

/// Which registries `update-db` fetches: the named one, or all.
#[mvl::total]
fn registries(args: &[String]) -> Result<Vec<Registry>, String> {
    match args {
        [] => Ok(Registry::ALL.to_vec()),
        [name] => Registry::from_name(name)
            .map(|r| vec![r])
            .ok_or_else(|| format!("unknown registry `{name}`; expected {}", Registry::names())),
        _ => Err("update-db takes at most one registry".to_string()),
    }
}

#[mvl::partial]
#[mvl::effect(Console)]
fn update_db(args: &[String]) -> i32 {
    let registries = match registries(args) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let Some(root) = db::default_root() else {
        return fail("cannot find a cache directory: set HOME or XDG_CACHE_HOME");
    };
    for registry in registries {
        match db::update(&root, registry, &bulk_endpoint()) {
            Ok(report) => println!(
                "sluis audit: {} advisories for {} ({} MB) in {}",
                report.advisories,
                registry.name(),
                report.bytes / 1_000_000,
                db::ecosystem_dir(&root, registry).display()
            ),
            Err(e) => return fail(&format!("update-db {}: {e:?}", registry.name())),
        }
    }
    0
}

/// Print `message` to stderr and return exit code 2.
#[mvl::partial]
#[mvl::effect(Console)]
fn fail(message: &str) -> i32 {
    let mut stderr = std::io::stderr();
    if writeln!(stderr, "sluis audit: {message}").is_err() {
        return 2;
    }
    2
}

#[cfg(test)]
mod resolve_server_tests {
    use super::{Endpoint, Options, Policy, parse_server_policy, resolve_server};

    #[mvl::total]
    fn options(standalone: bool, offline: bool, policy: bool, server: bool) -> Options {
        Options {
            standalone,
            offline,
            policy: policy.then(|| std::path::PathBuf::from("policy.toml")),
            server: server.then(|| Endpoint {
                host: "127.0.0.1".to_string(),
                port: 7000,
                tls: false,
            }),
            format: super::Format::Text,
            informational: None,
            quiet: false,
            port: 7271,
            osv: None,
            cargo: None,
            npm: None,
            pypi: None,
            go: None,
            sumdb_key: None,
            server_key: None,
            server_ca: None,
            client_cert: None,
            client_key: None,
            paths: Vec::new(),
        }
    }

    #[mvl::total]
    fn enrolled() -> Option<Endpoint> {
        Some(Endpoint {
            host: "127.0.0.1".to_string(),
            port: 7272,
            tls: false,
        })
    }

    #[test]
    #[mvl::partial]
    #[allow(
        non_snake_case,
        reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
    )]
    fn mcdc__cli_audit_resolve_server_88981381__v1_nothing_says_stay_local() {
        assert_eq!(
            resolve_server(&options(false, false, false, false), enrolled()),
            enrolled()
        );
    }

    #[test]
    #[mvl::partial]
    #[allow(
        non_snake_case,
        reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
    )]
    fn mcdc__cli_audit_resolve_server_88981381__v2_a_server_was_given() {
        assert_eq!(
            resolve_server(&options(false, false, false, true), enrolled()),
            None
        );
    }

    #[test]
    #[mvl::partial]
    #[allow(
        non_snake_case,
        reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
    )]
    fn mcdc__cli_audit_resolve_server_88981381__v3_standalone() {
        assert_eq!(
            resolve_server(&options(true, false, false, false), enrolled()),
            None
        );
    }

    #[test]
    #[mvl::partial]
    #[allow(
        non_snake_case,
        reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
    )]
    fn mcdc__cli_audit_resolve_server_88981381__v4_offline() {
        assert_eq!(
            resolve_server(&options(false, true, false, false), enrolled()),
            None
        );
    }

    #[test]
    #[mvl::partial]
    #[allow(
        non_snake_case,
        reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
    )]
    fn mcdc__cli_audit_resolve_server_88981381__v5_a_policy_was_given() {
        assert_eq!(
            resolve_server(&options(false, false, true, false), enrolled()),
            None
        );
    }

    #[test]
    #[mvl::partial]
    #[allow(
        non_snake_case,
        reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
    )]
    fn mcdc__cli_audit_parse_server_policy_ad7aa4bd__v1_the_server_sent_a_policy() {
        assert!(matches!(parse_server_policy(b"delay_days = 5\n"), Ok(p) if p.delay_days == 5));
    }

    #[test]
    #[mvl::partial]
    #[allow(
        non_snake_case,
        reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
    )]
    fn mcdc__cli_audit_parse_server_policy_ad7aa4bd__v2_the_server_sent_nothing() {
        assert!(
            matches!(parse_server_policy(b""), Ok(p) if p.delay_days == Policy::default().delay_days)
        );
    }
}
