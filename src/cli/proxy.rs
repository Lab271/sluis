//! `sluis proxy`: layer 3 alone (ADR-0006, E3-S1). It talks to package
//! managers on loopback and to one `sluis server`, and to nothing else
//! (spec 001, Req 6): it holds no registry address, and its only TLS client
//! is for that server, over mTLS with sluis's CA pinned (E8-S1).

use super::layers::{
    client_files, describe_places, exit_when_stdin_closes, fail, listen, load_config, local,
    local_user, open_follower, open_log, open_token, references_path, serve_layer3,
    spawn_snapshot_follower, spawn_uplink,
};
use sluis_core::downstream::Downstream;
use sluis_core::guard::Guard;
use sluis_core::http::Limits;
use sluis_core::http::tls::TlsClient;
use sluis_core::logs::SyncPolicy;
use sluis_core::protocol::LayerAddr;
use sluis_core::references::References;
use sluis_core::registry::Registry;
use sluis_core::servedlog::ServedLog;
use sluis_core::store::Store;
use sluis_core::{dirs, upstream::Origin};
use std::time::Duration;

/// Options for `sluis proxy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The loopback port package managers talk to (0: any free port).
    pub port: u16,
    /// The server this proxy sits in front of.
    pub server: LayerAddr,
    /// Whether the server (and its control plane) is reached over mTLS
    /// (`https://`), or plain HTTP on loopback.
    pub tls: bool,
    /// `--server-ca`, `--client-cert`, `--client-key`: the mTLS files, when
    /// not in their default places.
    pub server_ca: Option<std::path::PathBuf>,
    pub client_cert: Option<std::path::PathBuf>,
    pub client_key: Option<std::path::PathBuf>,
    /// Serve only the cache; contact no server at all.
    pub offline: bool,
    /// The server's control plane, where `served.jsonl` is uploaded.
    pub control: LayerAddr,
    /// How often the upload looks for new log lines.
    pub upload_interval: Duration,
    /// How often the server's snapshot is polled (ADR-0013).
    pub snapshot_interval: Duration,
    /// How old the last snapshot may get before only cached artifacts are
    /// served, in seconds.
    pub snapshot_max_age: i64,
    /// The server's public key, pinned instead of trusted on first use.
    pub server_key: Option<String>,
    /// `server.toml` (`--config`); `None` is the default place.
    pub config: Option<std::path::PathBuf>,
}

/// `--server` takes `https://HOST:PORT` (mTLS, E8-S1), or `http://HOST:PORT`
/// on loopback, and says which.
#[mvl::total]
fn parse_server(flag: &str, value: &str) -> Result<(LayerAddr, bool), String> {
    let origin = Origin::parse(value).map_err(|e| format!("{flag}: {e}"))?;
    // Over plain HTTP the per-user token travels in the clear.
    let loopback = matches!(origin.host.as_str(), "127.0.0.1" | "localhost" | "::1");
    if ![origin.tls, loopback].contains(&true) {
        return Err(format!(
            "{flag}: a server off this machine is https:// (mTLS); http:// is for loopback: {value}"
        ));
    }
    Ok((
        LayerAddr {
            host: origin.host,
            port: origin.port,
        },
        origin.tls,
    ))
}

/// Parse `sluis proxy` arguments.
#[mvl::total]
pub fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut port = 7271;
    let mut server: Option<(LayerAddr, bool)> = None;
    let mut control: Option<(LayerAddr, bool)> = None;
    let mut server_ca = None;
    let mut client_cert = None;
    let mut client_key = None;
    let mut upload_interval = Duration::from_secs(5);
    let mut snapshot_interval = Duration::from_secs(30);
    let mut snapshot_max_age = sluis_core::snapshot::MAX_AGE_SECS;
    let mut server_key: Option<String> = None;
    let mut config: Option<std::path::PathBuf> = None;
    let mut offline = false;
    let mut awaiting: Option<&str> = None;
    for arg in args {
        match awaiting.take() {
            Some("--port") => port = arg.parse().map_err(|_| format!("invalid port: {arg}"))?,
            Some("--server") => server = Some(parse_server("--server", arg)?),
            Some("--control") => control = Some(parse_server("--control", arg)?),
            Some("--snapshot-interval-ms") => {
                let millis: u64 = arg
                    .parse()
                    .map_err(|_| format!("invalid --snapshot-interval-ms: {arg}"))?;
                snapshot_interval = Duration::from_millis(millis.max(10));
            }
            Some("--snapshot-max-age-secs") => {
                snapshot_max_age = arg
                    .parse()
                    .map_err(|_| format!("invalid --snapshot-max-age-secs: {arg}"))?;
            }
            Some("--config") => config = Some(std::path::PathBuf::from(arg)),
            Some("--server-ca") => server_ca = Some(std::path::PathBuf::from(arg)),
            Some("--client-cert") => client_cert = Some(std::path::PathBuf::from(arg)),
            Some("--client-key") => client_key = Some(std::path::PathBuf::from(arg)),
            Some("--server-key") => {
                let valid = [arg.len() == 64, arg.chars().all(|c| c.is_ascii_hexdigit())];
                if valid.contains(&false) {
                    return Err(format!(
                        "--server-key takes the server's public key in hex: {arg}"
                    ));
                }
                server_key = Some(arg.to_ascii_lowercase());
            }
            Some(_) => {
                let millis: u64 = arg
                    .parse()
                    .map_err(|_| format!("invalid --upload-interval-ms: {arg}"))?;
                upload_interval = Duration::from_millis(millis.max(10));
            }
            None => match arg.as_str() {
                flag @ ("--port"
                | "--server"
                | "--control"
                | "--upload-interval-ms"
                | "--snapshot-interval-ms"
                | "--snapshot-max-age-secs"
                | "--config"
                | "--server-key"
                | "--server-ca"
                | "--client-cert"
                | "--client-key") => {
                    awaiting = Some(flag);
                }
                "--offline" => offline = true,
                other => return Err(format!("unknown argument for proxy: {other}")),
            },
        }
    }
    if let Some(flag) = awaiting {
        return Err(format!("{flag} needs a value"));
    }
    let server = match (server, offline) {
        (Some(server), _) => server,
        // Offline never contacts the server, so none is needed.
        (None, true) => (
            LayerAddr {
                host: "127.0.0.1".to_string(),
                port: 0,
            },
            false,
        ),
        (None, false) => return Err("--server URL is required (or --offline)".to_string()),
    };
    // The server's control plane listens next to its data plane by default
    // (7272 and 7273).
    let (server, tls) = server;
    let control = match control {
        Some((control, same)) if same == tls => control,
        Some(_) => {
            return Err(
                "--server and --control are both https:// (mTLS) or both http://".to_string(),
            );
        }
        None => LayerAddr {
            host: server.host.clone(),
            port: server.port.saturating_add(1),
        },
    };
    Ok(Options {
        port,
        server,
        tls,
        server_ca,
        client_cert,
        client_key,
        offline,
        control,
        upload_interval,
        snapshot_interval,
        snapshot_max_age,
        server_key,
        config,
    })
}

/// Run `sluis proxy` until the process is stopped. Returns an exit code only
/// when startup fails.
#[mvl::partial]
#[mvl::effect(Console)]
pub fn command(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let options = match parse_options(args) {
        Ok(o) => o,
        Err(e) => return fail(&mut stderr, "sluis proxy", &e, 2),
    };
    match start(&options) {
        Ok(()) => 0,
        Err(e) => fail(&mut stderr, "sluis proxy", &e, 1),
    }
}

#[mvl::partial]
#[mvl::effect(Console)]
fn start(options: &Options) -> Result<(), String> {
    let limits = Limits::standard();
    let store_root =
        dirs::store_dir().ok_or_else(|| "$HOME is not set; no place for the cache".to_string())?;
    let store = Store::open(store_root.clone())
        .map_err(|e| format!("cannot open the cache at {}: {e}", store_root.display()))?;
    let token = open_token()?;
    let listener = listen("127.0.0.1", options.port)?;
    let port = local(&listener)?.port;
    let public = LayerAddr {
        host: "127.0.0.1".to_string(),
        port,
    };
    println!("sluis proxy {}", sluis_core::VERSION);
    for registry in Registry::ALL {
        println!(
            "  {:<6} http://127.0.0.1:{}/{}/",
            registry.name(),
            port,
            registry.name()
        );
    }
    let served = ServedLog::new(
        open_log(
            "served",
            SyncPolicy::BATCHED,
            load_config(options.config.as_deref())?.log_retention_days,
        )?,
        local_user(),
    );
    let follower = open_follower(options.server_key.clone(), options.snapshot_max_age)?;
    // Read before anything is served: a proxy whose certificate is missing
    // or broken fails at startup, not at its first request.
    let tls = match (options.tls, options.offline) {
        (true, false) => Some(TlsClient::with_pinned_ca(&client_files(
            options.server_ca.as_deref(),
            options.client_cert.as_deref(),
            options.client_key.as_deref(),
        )?)?),
        _ => None,
    };
    let mut downstream =
        Downstream::in_front_of(options.server.clone(), public, limits.in_front().in_front())
            .with_store(store)
            .with_guard(Guard::new(token.clone()))
            .with_served_log(served)
            .with_follower(std::sync::Arc::clone(&follower));
    if let Some(tls) = &tls {
        downstream = downstream.with_gate_tls(tls.clone());
    }
    if options.offline {
        let path = references_path()?;
        let references =
            References::load(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        for line in describe_places(options.config.as_deref()) {
            println!("{line}");
        }
        println!(
            "  proxy:    http://127.0.0.1:{port} (layer 3, offline: no server contacted, {} lockfile references from {})",
            references.entries().len(),
            path.display()
        );
        downstream = downstream.offline(references);
    } else {
        for line in describe_places(options.config.as_deref()) {
            println!("{line}");
        }
        let scheme = if options.tls { "https" } else { "http" };
        println!(
            "  server:   {scheme}://{}:{} (its gate), control {scheme}://{}:{}",
            options.server.host, options.server.port, options.control.host, options.control.port
        );
        println!(
            "  proxy:    http://127.0.0.1:{port} (layer 3: package managers, set up by sluis setup)"
        );
        spawn_snapshot_follower(
            follower,
            options.server.clone(),
            tls.clone(),
            token.clone(),
            options.snapshot_interval,
        );
        spawn_uplink(options.control.clone(), tls, token, options.upload_interval)?;
    }
    let mode = if options.offline { " (offline)" } else { "" };
    exit_when_stdin_closes();
    serve_layer3(listener, limits, downstream, mode);
    Ok(())
}
