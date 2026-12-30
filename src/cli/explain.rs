//! `sluis explain`: what the server knows of one package, and why each
//! version is or isn't served. Read-only: a `GET` on the data plane
//! (`/-/sluis/explain/<registry>/<package>`), over mTLS or with the per-user
//! token, like `sluis preflight`. Exit 0 when every version is released,
//! 1 when one is held back, 2 when it couldn't run.

use super::layers::{client_files, fail, token_path};
use sluis_core::audit::server::Server;
use sluis_core::guard;
use sluis_core::http::tls::TlsClient;
use sluis_core::json::{self, Value};
use sluis_core::registry::Registry;
use sluis_core::upstream::Origin;
use std::path::PathBuf;

const USAGE: &str = "usage: sluis explain PACKAGE --server https://HOST:PORT | http://HOST:PORT [--registry cargo|npm|pypi|go] [--server-ca FILE] [--client-cert FILE] [--client-key FILE]";

/// What `sluis explain` was asked to do.
struct Options {
    package: String,
    registry: Registry,
    server: Origin,
    server_ca: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
}

/// Parse `sluis explain` arguments.
#[mvl::total]
fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut package: Option<String> = None;
    let mut registry = Registry::Cargo;
    let mut server: Option<Origin> = None;
    let (mut server_ca, mut client_cert, mut client_key) = (None, None, None);
    let mut awaiting: Option<&str> = None;
    for arg in args {
        match (awaiting.take(), arg.as_str()) {
            (Some("--server"), value) => {
                server = Some(Origin::parse(value).map_err(|e| format!("--server: {e}"))?);
            }
            (Some("--registry"), value) => {
                registry = Registry::from_name(value)
                    .ok_or_else(|| format!("unknown registry: {value}"))?;
            }
            (Some("--server-ca"), value) => server_ca = Some(PathBuf::from(value)),
            (Some("--client-cert"), value) => client_cert = Some(PathBuf::from(value)),
            (Some("--client-key"), value) => client_key = Some(PathBuf::from(value)),
            (Some(_), value) => client_key = Some(PathBuf::from(value)),
            (
                None,
                flag @ ("--server" | "--registry" | "--server-ca" | "--client-cert"
                | "--client-key"),
            ) => awaiting = Some(flag),
            (None, flag) if flag.starts_with('-') => {
                return Err(format!("unknown argument: {flag}"));
            }
            (None, name) => match package {
                None => package = Some(name.to_string()),
                Some(_) => return Err(USAGE.to_string()),
            },
        }
    }
    if let Some(flag) = awaiting {
        return Err(format!("{flag} needs a value"));
    }
    Ok(Options {
        package: package.ok_or_else(|| USAGE.to_string())?,
        registry,
        server: server.ok_or_else(|| USAGE.to_string())?,
        server_ca,
        client_cert,
        client_key,
    })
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
    // Over mTLS the certificate is the credential; on loopback, the token.
    let (token, tls) = if options.server.tls {
        let files = client_files(
            options.server_ca.as_deref(),
            options.client_cert.as_deref(),
            options.client_key.as_deref(),
        )?;
        (String::new(), Some(TlsClient::with_pinned_ca(&files)?))
    } else {
        let token = token_path()
            .ok()
            .and_then(|p| guard::read_token(&p).ok().flatten())
            .ok_or("no sluis token on this machine: --server http:// needs the per-user token")?;
        (token, None)
    };
    let server = Server {
        host: options.server.host.clone(),
        port: options.server.port,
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
            format!(
                "cannot ask the sluis server on {}:{} (is it running?): {e:?}",
                options.server.host, options.server.port
            )
        })?;
    let doc = json::parse(&body).map_err(|_| "the server's answer is not JSON")?;
    let (text, hidden) = report(&doc);
    print!("{text}");
    Ok(i32::from(hidden))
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
        if !served && reason.is_empty() {
            out.push_str("  (no reason recorded)");
        }
        out.push('\n');
    }
    (out, hidden)
}
