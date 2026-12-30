//! `sluis explain`: what the server knows of one package, and why each
//! version is or isn't served. Read-only: a `GET` on the data plane
//! (`/-/sluis/explain/<registry>/<package>`). With no `--server`, the local
//! `sluis dev` or `sluis proxy` on `--port` (7271) is asked with the
//! per-user token `sluis setup` put there; with `--server https://…`, mTLS.

use super::layers::{client_files, fail, token_path};
use sluis_core::audit::server::Server;
use sluis_core::guard;
use sluis_core::http::tls::TlsClient;
use sluis_core::json::{self, Value};
use sluis_core::registry::Registry;
use sluis_core::upstream::Origin;
use std::path::PathBuf;

const USAGE: &str = "usage: sluis explain PACKAGE [--registry cargo|npm|pypi|go]
       sluis explain PACKAGE [--port N]          (ask sluis dev / sluis proxy, default 7271)
       sluis explain PACKAGE --server https://HOST:PORT [--server-ca FILE]
                                         [--client-cert FILE] [--client-key FILE]";

/// What `sluis explain` was asked to do.
struct Options {
    package: String,
    registry: Registry,
    /// The local dev/proxy port, when no `--server` is given.
    port: u16,
    server: Option<Origin>,
    server_ca: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
}

/// Parse `sluis explain` arguments.
#[mvl::total]
fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut options = Options {
        package: String::new(),
        registry: Registry::Cargo,
        port: 7271,
        server: None,
        server_ca: None,
        client_cert: None,
        client_key: None,
    };
    let mut pending: Option<&str> = None;
    for arg in args {
        if let Some(flag) = pending.take() {
            take_value(&mut options, flag, arg)?;
            continue;
        }
        match arg.as_str() {
            "--port" | "--server" | "--registry" | "--server-ca" | "--client-cert"
            | "--client-key" => pending = Some(arg),
            flag if flag.starts_with('-') => return Err(format!("unknown argument: {flag}")),
            name if options.package.is_empty() => options.package = name.to_string(),
            _ => return Err(USAGE.to_string()),
        }
    }
    if let Some(flag) = pending {
        return Err(format!("{flag} needs a value"));
    }
    if options.package.is_empty() {
        return Err(USAGE.to_string());
    }
    Ok(options)
}

/// One flag's value into `options`.
#[mvl::total]
fn take_value(options: &mut Options, flag: &str, arg: &str) -> Result<(), String> {
    match flag {
        "--port" => options.port = arg.parse().map_err(|_| format!("invalid port: {arg}"))?,
        "--server" => {
            options.server = Some(Origin::parse(arg).map_err(|e| format!("--server: {e}"))?);
        }
        "--registry" => {
            options.registry =
                Registry::from_name(arg).ok_or_else(|| format!("unknown registry: {arg}"))?;
        }
        "--server-ca" => options.server_ca = Some(PathBuf::from(arg)),
        "--client-cert" => options.client_cert = Some(PathBuf::from(arg)),
        _ => options.client_key = Some(PathBuf::from(arg)),
    }
    Ok(())
}

/// Run `sluis explain`. Returns the process exit code.
#[mvl::partial]
#[mvl::effect(Console, Env, Fs, Net)]
pub fn command(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let options = match parse_args(args) {
        Ok(options) => options,
        Err(e) => return fail(&mut stderr, "sluis explain", &e, 2),
    };
    match run(&options) {
        Ok(code) => code,
        Err(e) => fail(&mut stderr, "sluis explain", &e, 2),
    }
}

#[mvl::partial]
#[mvl::effect(Fs, Net, Env)]
fn run(options: &Options) -> Result<i32, String> {
    // Over mTLS the certificate is the credential; on plain HTTP, the
    // per-user token.
    let (host, port, token, tls) = match &options.server {
        Some(server) if server.tls => {
            let files = client_files(
                options.server_ca.as_deref(),
                options.client_cert.as_deref(),
                options.client_key.as_deref(),
            )?;
            (
                server.host.clone(),
                server.port,
                String::new(),
                Some(TlsClient::with_pinned_ca(&files)?),
            )
        }
        Some(server) => (server.host.clone(), server.port, token()?, None),
        None => ("127.0.0.1".to_string(), options.port, token()?, None),
    };
    let server = Server {
        host: host.clone(),
        port,
        token,
        tls,
    };
    let body = server
        .get(&format!(
            "{}{}/{}",
            sluis_core::protocol::EXPLAIN_PATH,
            options.registry.name(),
            options.package,
        ))
        .map_err(|e| {
            format!("cannot ask the sluis server on {host}:{port} (is it running?): {e:?}")
        })?;
    let doc = json::parse(&body).map_err(|_| "the server's answer is not JSON")?;
    let (text, hidden) = report(&doc);
    print!("{text}");
    Ok(i32::from(hidden))
}

/// The per-user token, as `sluis setup` installed it.
#[mvl::partial]
#[mvl::effect(Fs, Env)]
fn token() -> Result<String, String> {
    let token = token_path()
        .ok()
        .and_then(|p| guard::read_token(&p).ok().flatten())
        .ok_or(
            "no sluis token on this machine: run `sluis setup` first, or use --server https://… with --client-cert/--client-key",
        )?;
    Ok(token)
}

/// The table: one line per version, as the server ordered them (version
/// order). A version is served only when `released`; every other one is
/// exactly what the package manager's index is missing.
#[mvl::total]
fn report(doc: &Value) -> (String, bool) {
    let Some(Value::Object(versions)) = doc.get("versions") else {
        return ("the server answered no versions\n".to_string(), false);
    };
    let mut out = String::new();
    let mut hidden = false;
    for (version, entry) in versions {
        let state = match entry.get("state") {
            Some(Value::String(s)) => s.as_str(),
            _ => "unknown",
        };
        let reason = match entry.get("reason") {
            Some(Value::String(s)) => s.as_str(),
            _ => "",
        };
        let since = match entry.get("since") {
            Some(Value::Number(n)) => *n as i64,
            _ => 0,
        };
        let served = state == "released";
        if !served {
            hidden = true;
        }
        out.push_str(&format!(
            "{version:>16}  {:<12}  {reason}",
            if served { "served" } else { "HIDDEN" }
        ));
        if since > 0 {
            out.push_str(&format!(
                "  (since {})",
                sluis_core::time::format_rfc3339(since)
            ));
        }
        if !served {
            if reason.is_empty() {
                out.push_str("  (no reason recorded)");
            }
        }
        out.push('\n');
    }
    (out, hidden)
}
