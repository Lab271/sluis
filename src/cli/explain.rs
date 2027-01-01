//! `sluis explain`: what the server knows of one package, and why each
//! version is or isn't served. Read-only: a `GET` on the data plane
//! (`/-/sluis/explain/<registry>/<package>`). With no `--server`, the local
//! `sluis proxy` or `sluis dev` on `--port` (7271) is asked, which needs no
//! token (#496); with `--server https://…`, mTLS; with `--server http://…`,
//! the token the proxy on this machine presents to that server.

use super::layers::{client_files, fail, token_path};
use super::login;
use sluis_core::audit::server::Server;
use sluis_core::guard;
use sluis_core::http::tls::TlsClient;
use sluis_core::json::{self, Value};
use sluis_core::registry::Registry;
use sluis_core::upstream::Origin;
use std::io::IsTerminal;
use std::path::PathBuf;

const USAGE: &str = "usage: sluis explain PACKAGE [--registry cargo|npm|pypi|go] [--full]
       sluis explain PACKAGE [--port N]          (no --server: the enrolled
                                          server, else sluis dev / sluis proxy)
       sluis explain PACKAGE --server https://HOST:PORT [--server-ca FILE]
                                         [--client-cert FILE] [--client-key FILE]";

/// What `sluis explain` was asked to do.
#[derive(Clone)]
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
            let server = Origin::parse(arg).map_err(|e| format!("--server: {e}"))?;
            // Over plain HTTP the token travels in the clear: loopback only.
            let loopback = matches!(server.host.as_str(), "127.0.0.1" | "localhost" | "::1");
            if ![server.tls, loopback].contains(&true) {
                return Err(format!(
                    "--server off this machine is https:// (mTLS); http:// is for loopback: {arg}"
                ));
            }
            options.server = Some(server);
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

/// The server this machine is enrolled with, when it is: the gate's
/// address. `sluis explain` asks it when `--server` is not given, so
/// nobody has to keep a local policy or an address around (#500).
#[mvl::partial]
#[mvl::effect(Fs)]
fn enrolled_server() -> Option<Origin> {
    let files = client_files(None, None, None).ok()?;
    let origin = login::enrolled(&files)
        .and_then(|(record, _)| super::proxy::gate_url(&record.control))
        .and_then(|url| Origin::parse(&url).ok())?;
    // Over plain HTTP the token travels in the clear: loopback only, as
    // for a `--server` given by hand. Anything else is not a server to
    // send a credential to; the local proxy is asked.
    let loopback = matches!(origin.host.as_str(), "127.0.0.1" | "localhost" | "::1");
    (origin.tls || loopback).then_some(origin)
}

/// `options` with the server filled in: the one given, else the enrolled
/// one, else none (the local proxy).
#[mvl::total]
fn with_enrolled_server(options: &Options, enrolled: Option<Origin>) -> Options {
    let mut owned = options.clone();
    if owned.server.is_none() {
        owned.server = enrolled;
    }
    owned
}

#[mvl::partial]
#[mvl::effect(Fs, Net, Env)]
fn run(options: &Options) -> Result<i32, String> {
    let owned = with_enrolled_server(options, enrolled_server());
    let options = &owned;
    // Over mTLS the certificate is the credential; over plain HTTP to a
    // server, the token. The local proxy asks for none (#496).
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
                None,
                Some(TlsClient::with_pinned_ca(&files)?),
            )
        }
        Some(server) => (server.host.clone(), server.port, Some(token()?), None),
        None => ("127.0.0.1".to_string(), options.port, None, None),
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

/// The token a server on plain HTTP requires: the one `sluis proxy` or
/// `sluis dev` keeps on this machine.
#[mvl::partial]
#[mvl::effect(Fs, Env)]
fn token() -> Result<String, String> {
    let token = token_path()
        .ok()
        .and_then(|p| guard::read_token(&p).ok().flatten())
        .ok_or(
            "no sluis token on this machine: start `sluis proxy`, `sluis dev` or `sluis server` once, or use --server https://… with --client-cert/--client-key",
        )?;
    Ok(token)
}

/// Colors, as `sluis audit`'s report uses them.
const RED: &str = "\x1b[1;31m";
const GREEN: &str = "\x1b[1;32m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const YELLOW: &str = "\x1b[33m";
const OFF: &str = "\x1b[0m";

/// The newest rows shown when `--full` is not given.
const SHOWN: usize = 5;

/// One row of the table: a single version, or a run of versions with the
/// same standing folded together.
struct Row {
    first: String,
    last: String,
    count: usize,
    served: bool,
    /// The advisory behind a hidden row (`GHSA-…`, `RUSTSEC-…`), if any.
    advisory: String,
    /// Why the row stands there, without the advisory prefix.
    reason: String,
    /// Unix seconds of the reason's last change.
    since: i64,
}

/// The table: a header, then the versions. Default: the newest rows with
/// runs of the same standing folded into one range row; `--full`: every
/// version on its own row. The verdict counts every version, also those
/// the default view leaves out.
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
    let counts = format!(
        "{} served, {} hidden",
        paint(&served_count.to_string(), GREEN, color),
        paint(&hidden_count.to_string(), RED, color),
    );
    out.push_str(&format!(
        "{}  {}\n",
        paint(&package, BOLD, color),
        dim(
            &format!("on {registry} · {} versions · {counts}", rows.len()),
            color,
        ),
    ));
    let folded = if full { rows } else { fold(rows) };
    let skip = if full {
        0
    } else {
        folded.len().saturating_sub(SHOWN)
    };
    let shown = folded.get(skip..).unwrap_or(&[]);
    let width = shown
        .iter()
        .map(|row| {
            row.first
                .len()
                .saturating_add(row.last.len())
                .saturating_add(3)
        })
        .max()
        .unwrap_or(7);
    let width = width.clamp(7, 34);
    out.push_str(&header(width, color));
    for row in shown {
        out.push_str(&line(row, width, color));
    }
    if skip > 0 {
        out.push_str(&dim(
            &format!("… {skip} more rows; --full lists every version"),
            color,
        ));
        out.push('\n');
    }
    (out, hidden)
}

/// One version's row, from its entry in the server's answer.
#[mvl::total]
fn row(version: &str, entry: &Value) -> Row {
    let served = matches!(entry.get("state"), Some(Value::String(s)) if s == "released");
    let raw = match entry.get("reason") {
        Some(Value::String(s)) => s.trim_start_matches("policy: ").to_string(),
        _ => String::new(),
    };
    let (advisory, reason) = split_advisory(&raw);
    Row {
        first: version.to_string(),
        last: version.to_string(),
        count: 1,
        served,
        advisory,
        reason,
        since: match entry.get("since") {
            Some(Value::Number(n)) => *n as i64,
            _ => 0,
        },
    }
}

/// `OSV advisory <id> (<severity>): <summary>` into its id and the rest
/// (`<summary>` plus the severity in brackets); any other reason is left
/// whole, with no advisory.
#[mvl::total]
fn split_advisory(reason: &str) -> (String, String) {
    let Some(rest) = reason.strip_prefix("OSV advisory ") else {
        return (String::new(), reason.to_string());
    };
    let Some((id, tail)) = rest.split_once(" (") else {
        return (String::new(), reason.to_string());
    };
    let Some((severity, summary)) = tail.split_once("): ") else {
        return (String::new(), reason.to_string());
    };
    let severity = severity.strip_suffix(')').unwrap_or(severity);
    (id.to_string(), format!("[{severity}] {summary}"))
}

/// Runs of the same standing and reason become one range row, so one
/// advisory holding sixty versions is one row, not sixty.
#[mvl::total]
fn fold(rows: Vec<Row>) -> Vec<Row> {
    let mut folded: Vec<Row> = Vec::new();
    for row in rows {
        match folded.last_mut().filter(|last| same_standing(last, &row)) {
            Some(last) => {
                last.last = row.last;
                last.count = last.count.saturating_add(1);
                last.since = last.since.max(row.since);
            }
            None => folded.push(row),
        }
    }
    folded
}

/// Whether `row` and `next` stand for the same thing.
#[mvl::total]
fn same_standing(row: &Row, next: &Row) -> bool {
    if row.served != next.served {
        return false;
    }
    if row.advisory != next.advisory {
        return false;
    }
    row.reason == next.reason
}

/// The column headings, dimmed.
#[mvl::total]
fn header(width: usize, color: bool) -> String {
    format!(
        "{}{:<width$}  {:<8}  {:<18}  {}{}\n",
        if color { DIM } else { "" },
        "version",
        "state",
        "advisory",
        "why",
        if color { OFF } else { "" },
        width = width
    )
}

/// One row's line.
#[mvl::total]
fn line(row: &Row, width: usize, color: bool) -> String {
    let state = if row.served {
        paint("served", GREEN, color)
    } else {
        paint("hidden", RED, color)
    };
    let mut version = row.first.clone();
    if row.count > 1 {
        version = format!("{} … {}", row.first, row.last);
    }
    let advisory = if row.advisory.is_empty() {
        String::new()
    } else {
        paint(&row.advisory, YELLOW, color)
    };
    let mut out = format!(
        "{version:<width$}  {state:<8}  {advisory:<18}  {}",
        row.reason,
        width = width
    );
    if row.since > 0 {
        out.push_str(&format!("  {}", dim(&when(row.since), color)));
    }
    out.push('\n');
    out
}

/// The reason's last change, as a short timestamp.
#[mvl::total]
fn when(since: i64) -> String {
    let stamp = sluis_core::time::format_rfc3339(since);
    let date = stamp.get(0..10).unwrap_or_default();
    let time = stamp.get(11..16).unwrap_or_default();
    format!("{date} {time}")
}

/// A string field of the server's answer, empty when absent.
#[mvl::total]
fn text_field(col: &Value, field: &str) -> String {
    match col.get(field) {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

/// `text` dimmed when `color`, plain otherwise.
#[mvl::total]
fn dim(text: &str, color: bool) -> String {
    paint(text, DIM, color)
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

#[cfg(test)]
mod with_enrolled_server_tests {
    use super::{Options, Origin, Registry, with_enrolled_server};

    #[mvl::total]
    fn options(server: Option<Origin>) -> Options {
        Options {
            package: "cfg-if".to_string(),
            registry: Registry::Cargo,
            port: 7271,
            full: false,
            server,
            server_ca: None,
            client_cert: None,
            client_key: None,
        }
    }

    #[mvl::total]
    fn origin(port: u16) -> Option<Origin> {
        Origin::parse(&format!("http://127.0.0.1:{port}")).ok()
    }

    #[test]
    #[mvl::partial]
    #[allow(
        non_snake_case,
        reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
    )]
    fn mcdc__cli_explain_with_enrolled_server_d22d0018__v1_a_server_was_given() {
        let given = with_enrolled_server(&options(origin(7000)), origin(7272));
        assert_eq!(given.server.and_then(|s| s.port.into()), Some(7000));
    }

    #[test]
    #[mvl::partial]
    #[allow(
        non_snake_case,
        reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
    )]
    fn mcdc__cli_explain_with_enrolled_server_d22d0018__v2_no_server_was_given() {
        let filled = with_enrolled_server(&options(None), origin(7272));
        assert_eq!(filled.server.map(|s| s.port), Some(7272));
    }
}
