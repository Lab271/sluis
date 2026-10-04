//! `sluis server`: layers 1 and 2 in one process (ADR-0006, E3-S1). Layer 2,
//! the gate, listens on `--listen` for `sluis proxy` (and any other layer 3);
//! layer 1 listens on a free loopback port only the gate uses. Plain HTTP
//! over loopback until E8.

use super::layers::{
    config_path, describe_places, describe_policy, exit_when_stdin_closes, fail, listen,
    load_config, load_policy, local, open_advisories, open_log, open_token, policy_path,
    spawn_control_plane, spawn_layers_1_and_2, spawn_osv_refresh, spawn_reverify, warn_plaintext,
};
use sluis_core::control::ControlPlane;
use sluis_core::dirs;
use sluis_core::http::Limits;
use sluis_core::http::tls::TlsClient;
use sluis_core::logs::SyncPolicy;
use sluis_core::registry::Registry;
use sluis_core::upstream::{Origin, Upstream};
use std::io::Write;
use std::time::Duration;

/// Options for `sluis server`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The loopback address the gate listens on (the data plane).
    pub listen: (String, u16),
    /// The loopback address of the control plane (ADR-0008).
    pub control: (String, u16),
    /// Registries pointed at another origin (`--upstream cargo=http://...`).
    pub origins: Vec<(Registry, Origin)>,
    /// The policy file (`--policy`); `None` is the default place.
    pub policy: Option<std::path::PathBuf>,
    /// The checksum database's key in place of Go's (`--sumdb-key`).
    pub sumdb_key: Option<String>,
    /// `server.toml` (`--config`); `None` is the default place.
    pub config: Option<std::path::PathBuf>,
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
    match host {
        "127.0.0.1" | "localhost" => Ok((host.to_string(), port)),
        _ => Err(format!(
            "{flag} must be a loopback address until E8 brings mTLS: {value}"
        )),
    }
}

/// Parse `sluis server` arguments.
#[mvl::total]
pub fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut options = Options {
        listen: ("127.0.0.1".to_string(), 7272),
        control: ("127.0.0.1".to_string(), 7273),
        origins: Vec::new(),
        policy: None,
        sumdb_key: None,
        config: None,
    };
    let mut awaiting: Option<&str> = None;
    for arg in args {
        match awaiting.take() {
            Some("--listen") => options.listen = parse_listen("--listen", arg)?,
            Some("--control") => options.control = parse_listen("--control", arg)?,
            Some("--policy") => options.policy = Some(std::path::PathBuf::from(arg)),
            Some("--sumdb-key") => options.sumdb_key = Some(arg.clone()),
            Some("--config") => options.config = Some(std::path::PathBuf::from(arg)),
            Some(_) => {
                let (name, url) = arg
                    .split_once('=')
                    .ok_or_else(|| format!("--upstream needs REGISTRY=URL, got {arg}"))?;
                let registry =
                    Registry::from_name(name).ok_or_else(|| format!("unknown registry: {name}"))?;
                options.origins.push((registry, Origin::parse(url)?));
            }
            None => match arg.as_str() {
                flag @ ("--listen" | "--control" | "--upstream" | "--policy" | "--sumdb-key"
                | "--config") => awaiting = Some(flag),
                other => return Err(format!("unknown argument for server: {other}")),
            },
        }
    }
    if let Some(flag) = awaiting {
        return Err(format!("{flag} needs a value"));
    }
    Ok(options)
}

/// Run `sluis server` until the process is stopped. Returns an exit code
/// only when startup fails.
#[mvl::partial]
#[mvl::effect(Console, Fs, Env)]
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
    let mut stderr = std::io::stderr();
    let options = match parse_options(args) {
        Ok(o) => o,
        Err(e) => return fail(&mut stderr, "sluis server", &e, 2),
    };
    match start(&options) {
        Ok(()) => 0,
        Err(e) => fail(&mut stderr, "sluis server", &e, 1),
    }
}

/// `sluis server check [--policy FILE] [--config FILE]`: read the policy and
/// `server.toml` as the server would, without starting anything, and say for
/// each whether it is valid (E8 hardening, #205). Exit 0 when both are (an
/// absent default file is: the defaults apply), 1 when one isn't, 2 for bad
/// arguments. Each parser stops at its first error, which is the one named.
#[mvl::partial]
#[mvl::effect(Console, Fs, Env)]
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
    if [policy_ok, config_ok].contains(&false) {
        1
    } else {
        0
    }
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

/// `sluis server reload [--control HOST:PORT]`: ask the running server,
/// through its control plane, to read its policy file again now (E7-S2,
/// ADR-0008), and print the diff. Exit 0 when the file was read (changed or
/// not), 1 when it was refused or the server couldn't be asked, 2 for bad
/// arguments.
#[mvl::partial]
#[mvl::effect(Console)]
fn reload(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let control = match args {
        [] => ("127.0.0.1".to_string(), 7273),
        [flag, value] if flag == "--control" => match parse_listen("--control", value) {
            Ok(control) => control,
            Err(e) => return fail(&mut stderr, "sluis server reload", &e, 2),
        },
        _ => {
            return fail(
                &mut stderr,
                "sluis server reload",
                "usage: sluis server reload [--control HOST:PORT]",
                2,
            );
        }
    };
    let token = match open_token() {
        Ok(token) => token,
        Err(e) => return fail(&mut stderr, "sluis server reload", &e, 1),
    };
    let headers = vec![
        ("Authorization".to_string(), token),
        (
            sluis_core::protocol::PROTOCOL_HEADER.to_string(),
            sluis_core::protocol::PROTOCOL_VERSION.to_string(),
        ),
    ];
    let response = match sluis_core::http::client::post_plain(
        &control.0,
        control.1,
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
                    "cannot reach the control plane on {}:{} (is sluis server running?): {e:?}",
                    control.0, control.1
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

#[mvl::partial]
#[mvl::effect(Console)]
fn start(options: &Options) -> Result<(), String> {
    warn_plaintext("sluis server", &options.origins);
    let config = load_config(options.config.as_deref())?;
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
        .with_log(open_log(
            "upstream",
            SyncPolicy::BATCHED,
            config.log_retention_days,
        )?);
    let token = open_token()?;
    let layer2 = listen(&options.listen.0, options.listen.1)?;
    let layer2_addr = local(&layer2)?;
    let layer1 = listen("127.0.0.1", 0)?;
    let layer1_addr = local(&layer1)?;
    let control = listen(&options.control.0, options.control.1)?;
    let control_addr = local(&control)?;
    let received = dirs::log_dir()
        .ok_or_else(|| "$HOME is not set; no place for the logs".to_string())?
        .join("received");
    let plane = ControlPlane::open(received.clone())
        .map_err(|e| format!("cannot open {}: {e}", received.display()))?;

    println!("sluis server {}", sluis_core::VERSION);
    for registry in Registry::ALL {
        println!(
            "  {:<6} -> {}",
            registry.name(),
            upstream.origin(registry).url()
        );
    }
    println!("{}", describe_policy(&policy));
    for line in describe_places(options.config.as_deref()) {
        println!("{line}");
    }
    // The gate's line comes last: tests wait for it, and read these too.
    println!(
        "  control:  http://{}:{} (management: reload, uploads from proxies)",
        control_addr.host, control_addr.port
    );
    println!(
        "  upstream: {}:{} (layer 1, internal: only the gate talks to it)",
        layer1_addr.host, layer1_addr.port
    );
    println!(
        "  gate:     http://{}:{} (layer 2: point sluis proxy and sluis audit --server here)",
        layer2_addr.host, layer2_addr.port
    );
    let book = spawn_layers_1_and_2(
        upstream,
        token.clone(),
        limits,
        std::sync::Arc::clone(&policy),
        std::sync::Arc::clone(&advisories),
        layer1,
        layer2,
    )?;
    spawn_control_plane(
        control,
        token,
        plane
            .with_reload(std::sync::Arc::clone(&policy), std::sync::Arc::clone(&book))
            .with_review(
                std::sync::Arc::clone(&book),
                std::sync::Arc::clone(&advisories),
            ),
    );
    spawn_osv_refresh(advisories, std::sync::Arc::clone(&book), policy, config);
    spawn_reverify(book, config);
    exit_when_stdin_closes();
    // The layers run in their own threads; this one only keeps the process up.
    loop {
        std::thread::park();
    }
}
