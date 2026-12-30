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
use std::io::IsTerminal;
use std::path::PathBuf;

const USAGE: &str = "usage: sluis explain PACKAGE [--registry cargo|npm|pypi|go] [--full]
       sluis explain PACKAGE [--port N]          (ask sluis dev / sluis proxy, default 7271)
       sluis explain PACKAGE --server https://HOST:PORT [--server-ca FILE]
                                         [--client-cert FILE] [--client-key FILE]";

/// What `sluis explain` was asked to do.
struct Options {
    package: String,
    registry: Registry,
    /// The local dev/proxy port, when no `--server` is given.
    port: u16,
    /// Every version, not only the newest few.
    full: bool,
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
        full: false,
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
            "--full" => options.full = true,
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
    let mut color = std::io::stdout().is_terminal();
    if std::env::var_os("NO_COLOR").is_some() {
        color = false;
    }
    let (text, hidden) = report(&doc, options.full, color);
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

/// Colors, as `sluis audit`'s report uses them.
const RED: &str = "\x1b[1;31m";
const GREEN: &str = "\x1b[1;32m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const OFF: &str = "\x1b[0m";

/// The newest versions shown when `--full` is not given.
const SHOWN: usize = 5;

/// One line of the table: a single version, or a run of versions with the
/// same standing folded together.
struct Row {
    first: String,
    last: String,
    count: usize,
    served: bool,
    reason: String,
    since: i64,
}

/// The table: a one-line summary, then the versions. Default: the newest
/// few, with runs of the same standing folded to one range line; `--full`:
/// every version on its own line. The verdict counts every version, also
/// the ones the default view leaves out.
#[mvl::total]
fn report(doc: &Value, full: bool, color: bool) -> (String, bool) {
    let Some(Value::Object(versions)) = doc.get("versions") else {
        return ("the server answered no versions\n".to_string(), false);
    };
    let mut rows: Vec<Row> = Vec::new();
    for (version, entry) in versions {
        rows.push(row(version, entry));
    }
    let served_count = rows.iter().filter(|row| row.served).count();
    let hidden_count = rows.len().saturating_sub(served_count);
    let hidden = hidden_count > 0;

    let mut out = String::new();
    let package = text_field(doc, "package");
    let registry = text_field(doc, "registry");
    out.push_str(&format!(
        "{BOLD}{package}{OFF} on {registry} — {} versions: {} served, {} hidden\n",
        rows.len(),
        paint(&served_count.to_string(), GREEN, color),
        paint(&hidden_count.to_string(), RED, color),
    ));

    let folded = if full { rows } else { fold(rows) };
    let skip = if full {
        0
    } else {
        folded.len().saturating_sub(SHOWN)
    };
    for row in folded.get(skip..).unwrap_or(&[]) {
        out.push_str(&line(row, color));
    }
    if skip > 0 {
        out.push_str(&format!(
            "  {}… and {skip} more — --full shows all{}\n",
            DIM, OFF
        ));
    }
    (out, hidden)
}

/// One version's row, from its entry in the server's answer.
#[mvl::total]
fn row(version: &str, entry: &Value) -> Row {
    let served = matches!(entry.get("state"), Some(Value::String(s)) if s == "released");
    let reason = match entry.get("reason") {
        // The `policy: ` prefix says no more than the column does.
        Some(Value::String(s)) => s.trim_start_matches("policy: ").to_string(),
        _ => String::new(),
    };
    let since = match entry.get("since") {
        Some(Value::Number(n)) => *n as i64,
        _ => 0,
    };
    Row {
        first: version.to_string(),
        last: version.to_string(),
        count: 1,
        served,
        reason,
        since,
    }
}

/// Runs of the same standing and reason become one range line, so one
/// advisory holding sixty versions is one line, not sixty.
#[mvl::total]
fn fold(rows: Vec<Row>) -> Vec<Row> {
    let mut folded: Vec<Row> = Vec::new();
    for row in rows {
        let extend = folded
            .last_mut()
            .filter(|last| same_standing(last, row.served, &row.reason));
        match extend {
            Some(last) => {
                last.last = row.last;
                last.count = last.count.saturating_add(1);
            }
            None => folded.push(row),
        }
    }
    folded
}

/// Whether `row` and a new version stand for the same thing.
#[mvl::total]
fn same_standing(row: &Row, served: bool, reason: &str) -> bool {
    if row.served != served {
        return false;
    }
    row.reason == reason
}

/// One row's line.
#[mvl::total]
fn line(row: &Row, color: bool) -> String {
    let state = if row.served {
        paint("served", GREEN, color)
    } else {
        paint("hidden", RED, color)
    };
    let mut version = row.first.clone();
    if row.count > 1 {
        version = format!("{} … {} ({} versions)", row.first, row.last, row.count);
    }
    let mut out = format!("{version:>26}  {state}");
    if !row.reason.is_empty() {
        out.push_str(&format!("  {}", row.reason));
    }
    if row.since > 0 {
        let stamp = when(row.since);
        out.push_str(&format!("  {}", paint(&stamp, DIM, color)));
    }
    out.push('\n');
    out
}

/// The reason's last change, as a short local timestamp.
#[mvl::total]
fn when(since: i64) -> String {
    let stamp = sluis_core::time::format_rfc3339(since);
    let date = stamp.get(0..10).unwrap_or_default();
    let time = stamp.get(11..16).unwrap_or_default();
    format!("({date} {time})")
}

/// A string field of the server's answer, empty when absent.
#[mvl::total]
fn text_field(doc: &Value, field: &str) -> String {
    match doc.get(field) {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

/// `text` in `color` when `on`, plain otherwise.
#[mvl::total]
fn paint(text: &str, color: &str, on: bool) -> String {
    if on {
        format!("{color}{text}{OFF}")
    } else {
        text.to_string()
    }
}
