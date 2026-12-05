//! `sluis proxy`: layer 3 alone (ADR-0006, E3-S1). It talks to package
//! managers on loopback and to one `sluis server`, and to nothing else
//! (spec 001, Req 6): it holds no registry address, and its only TLS client
//! is for that server, over mTLS with sluis's CA pinned (E8-S1).

use super::layers::{
    client_files, describe_places, exit_when_stdin_closes, fail, listen, load_config, local,
    local_user, open_follower, open_log, open_token, references_path, serve_layer3,
    spawn_snapshot_follower,
};
use super::login::Credentials;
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
    /// `--metrics ADDR`: where a scraper reads `/metrics` (#203); off by
    /// default. Checked when the listener opens.
    pub metrics: Option<String>,
    /// The server this proxy sits in front of.
    pub server: LayerAddr,
    /// Whether the server is reached over mTLS
    /// (`https://`), or plain HTTP on loopback.
    pub tls: bool,
    /// `--server-ca`, `--client-cert`, `--client-key`: the mTLS files, when
    /// not in their default places.
    pub server_ca: Option<std::path::PathBuf>,
    pub client_cert: Option<std::path::PathBuf>,
    pub client_key: Option<std::path::PathBuf>,
    /// Serve only the cache; contact no server at all.
    pub offline: bool,
    /// Keep nothing: no store, no `served` table, no snapshot state on disk
    /// (for a container build, #266).
    pub no_cache: bool,
    /// How often the server's snapshot is polled (ADR-0013).
    pub snapshot_interval: Duration,
    /// How old the last snapshot may get before only cached artifacts are
    /// served, in seconds.
    pub snapshot_max_age: i64,
    /// The server's public key, pinned instead of trusted on first use.
    pub server_key: Option<String>,
    /// `server.toml` (`--config`); `None` is the default place.
    pub config: Option<std::path::PathBuf>,
    /// `--enroll-token`: an invitation to redeem before starting (#310): its
    /// text, `-` for stdin or `env` for $SLUIS_INVITE.
    pub enroll: Option<String>,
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

/// `--server-key` takes the server's public key: 64 hex digits.
#[mvl::total]
fn parse_server_key(arg: &str) -> Result<String, String> {
    let valid = [arg.len() == 64, arg.chars().all(|c| c.is_ascii_hexdigit())];
    if valid.contains(&false) {
        return Err(format!(
            "--server-key takes the server's public key in hex: {arg}"
        ));
    }
    Ok(arg.to_ascii_lowercase())
}

/// `--enroll-token VALUE` out of the arguments, and the arguments without it.
/// A `--enroll-token` with no value is left for the parser to refuse.
#[mvl::total]
fn take_enroll_token(args: &[String]) -> (Option<String>, Vec<String>) {
    let at = args.iter().position(|a| a == "--enroll-token");
    let value = at.and_then(|i| args.get(i.saturating_add(1))).cloned();
    let rest = match (at, &value) {
        (Some(i), Some(_)) => args
            .iter()
            .enumerate()
            .filter(|(n, _)| *n != i && *n != i.saturating_add(1))
            .map(|(_, a)| a.clone())
            .collect(),
        _ => args.to_vec(),
    };
    (value, rest)
}

/// Parse `sluis proxy` arguments.
#[mvl::total]
pub fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut port = 7271;
    let mut server: Option<(LayerAddr, bool)> = None;
    let mut server_ca = None;
    let mut client_cert = None;
    let mut client_key = None;
    let mut snapshot_interval = Duration::from_secs(30);
    let mut snapshot_max_age = sluis_core::snapshot::MAX_AGE_SECS;
    let mut server_key: Option<String> = None;
    let mut config: Option<std::path::PathBuf> = None;
    let mut offline = false;
    let mut no_cache = false;
    let (enroll, args) = take_enroll_token(args);
    let (metrics, args) = super::layers::take_metrics(&args);
    let mut awaiting: Option<&str> = None;
    for arg in &args {
        match awaiting.take() {
            Some("--port") => port = arg.parse().map_err(|_| format!("invalid port: {arg}"))?,
            Some("--server") => server = Some(parse_server("--server", arg)?),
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
            Some("--server-key") => server_key = Some(parse_server_key(arg)?),
            Some(other) => return Err(format!("unknown argument for proxy: {other}")),
            None => match arg.as_str() {
                flag @ ("--port"
                | "--server"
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
                "--no-cache" => no_cache = true,
                other => return Err(format!("unknown argument for proxy: {other}")),
            },
        }
    }
    if let Some(flag) = awaiting {
        return Err(format!("{flag} needs a value"));
    }
    if [no_cache, offline] == [true, true] {
        return Err(
            "--no-cache keeps no cache, so there is nothing to serve --offline".to_string(),
        );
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
    let (server, tls) = server;
    Ok(Options {
        port,
        metrics,
        server,
        tls,
        server_ca,
        client_cert,
        client_key,
        offline,
        no_cache,
        snapshot_interval,
        snapshot_max_age,
        server_key,
        config,
        enroll,
    })
}

/// The scraper's listener (`--metrics`), when asked for (#203): the proxy's
/// store size and the counters.
#[mvl::partial]
#[mvl::effect(Console, Fs, Clock)]
fn spawn_proxy_metrics(options: &Options) -> Result<(), String> {
    let Some(address) = &options.metrics else {
        return Ok(());
    };
    let (host, port) = super::layers::parse_metrics(address)?;
    let metrics = listen(&host, port)?;
    let at = local(&metrics)?;
    println!(
        "  metrics:  http://{}:{}/metrics (read-only, loopback)",
        at.host, at.port
    );
    let store_root = if options.no_cache {
        None
    } else {
        dirs::store_dir()
    };
    super::layers::spawn_metrics(metrics, move || {
        store_root
            .iter()
            .map(|root| sluis_core::metrics::Gauge {
                name: "sluis_store_bytes",
                help: "Bytes in the proxy's store.",
                labels: Vec::new(),
                value: sluis_core::metrics::dir_bytes_cached(root, 30),
            })
            .collect()
    });
    Ok(())
}

/// Run `sluis proxy` until the process is stopped. Returns an exit code only
/// when startup fails.
#[mvl::partial]
#[mvl::effect(Console, Env, Fs, Clock, Net)]
pub fn command(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let args = with_enrolled_server(args);
    let options = match parse_options(args.as_slice()) {
        Ok(o) => o,
        Err(e) => return fail(&mut stderr, "sluis proxy", &e, 2),
    };
    let enrolled = match enroll_first(&options) {
        Ok(enrolled) => enrolled,
        Err(e) => return fail(&mut stderr, "sluis proxy", &e, 1),
    };
    match start(&options, enrolled) {
        Ok(()) => 0,
        Err(e) => fail(&mut stderr, "sluis proxy", &e, 1),
    }
}

/// The data-plane URL of the server an enrollment names: its control URL's
/// host on the gate's default port, 7272.
#[mvl::total]
pub fn gate_url(control: &str) -> Option<String> {
    let origin = Origin::parse(control).ok()?;
    let host = if origin.host.contains(':') {
        format!("[{}]", origin.host)
    } else {
        origin.host
    };
    let scheme = if origin.tls { "https" } else { "http" };
    Some(format!("{scheme}://{host}:7272"))
}

/// `args`, with `--server` added from this machine's enrollment when none
/// of `--server`, `--offline` or `--enroll-token` was given: a service
/// started by `brew services` has no arguments to carry the server.
#[mvl::partial]
#[mvl::effect(Console, Env, Fs)]
fn with_enrolled_server(args: &[String]) -> Vec<String> {
    let named = ["--server", "--offline", "--enroll-token"];
    let mut out = args.to_vec();
    if args.iter().any(|a| named.contains(&a.as_str())) {
        return out;
    }
    let Ok(files) = client_files(None, None, None) else {
        return out;
    };
    if let Some(url) =
        super::login::enrolled(&files).and_then(|(record, _)| gate_url(&record.control))
    {
        println!("sluis proxy: no --server, using the enrolled server {url}");
        out.push("--server".to_string());
        out.push(url);
    }
    out
}

/// Redeem `--enroll-token` before starting, unless this machine already has
/// a certificate (a restart with the same token must not fail on a used
/// one). The invitation names the server when `--server` was left out.
/// With `--no-cache` what the server issued stays in memory and is returned
/// (#338); otherwise it goes to the credentials directory, like
/// `sluis login`.
#[mvl::partial]
#[mvl::effect(Console, Env, Fs, Clock, Net)]
fn enroll_first(options: &Options) -> Result<Option<Credentials>, String> {
    let Some(value) = options.enroll.clone() else {
        return Ok(None);
    };
    let files = client_files(
        options.server_ca.as_deref(),
        options.client_cert.as_deref(),
        options.client_key.as_deref(),
    )?;
    if files.cert.exists() {
        println!("sluis proxy: already enrolled, not redeeming the invitation");
        return Ok(None);
    }
    let text = super::login::invitation_from(&value)?;
    if options.no_cache {
        let credentials = super::login::redeem_invitation(&text)?;
        println!("enrolled as {}", credentials.issued.name);
        println!("  credentials held in memory only (--no-cache)");
        return Ok(Some(credentials));
    }
    for line in super::login::enroll(&text)? {
        println!("{line}");
    }
    Ok(None)
}

/// The mTLS client for the server, with its certificate read before anything
/// is served: a proxy whose certificate is missing or broken fails at
/// startup, not at its first request. `None` for plain HTTP and `--offline`.
#[mvl::partial]
#[mvl::effect(Console, Env, Fs, Clock, Net)]
fn connect_tls(
    options: &Options,
    enrolled: Option<Credentials>,
) -> Result<Option<TlsClient>, String> {
    match (options.tls, options.offline, enrolled) {
        // Enrolled with --no-cache: the credentials are in memory, and so
        // is their renewal (#338).
        (true, false, Some(credentials)) => {
            let tls = super::login::memory_client(&credentials)?;
            super::login::spawn_memory_renewal(tls.clone(), credentials);
            Ok(Some(tls))
        }
        (true, false, None) => {
            let files = client_files(
                options.server_ca.as_deref(),
                options.client_cert.as_deref(),
                options.client_key.as_deref(),
            )?;
            let tls = TlsClient::with_pinned_ca(&files)?;
            // A certificate from `sluis login` renews itself.
            super::login::spawn_renewal(tls.clone(), files);
            Ok(Some(tls))
        }
        _ => Ok(None),
    }
}

#[mvl::partial]
#[mvl::effect(Console, Env, Fs, Clock, Net)]
fn start(options: &Options, enrolled: Option<Credentials>) -> Result<(), String> {
    let limits = Limits::standard();
    let store = if options.no_cache {
        None
    } else {
        let root = dirs::store_dir()
            .ok_or_else(|| "$HOME is not set; no place for the cache".to_string())?;
        Some(
            Store::open(root.clone())
                .map_err(|e| format!("cannot open the cache at {}: {e}", root.display()))?,
        )
    };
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
    let served_log = if options.no_cache {
        None
    } else {
        Some(open_log(
            "served",
            SyncPolicy::BATCHED,
            &load_config(options.config.as_deref())?,
        )?)
    };
    // The key given, else the one the server handed over with the certificate.
    let pinned = options
        .server_key
        .clone()
        .or_else(|| enrolled.as_ref().map(|c| c.issued.snapshot_key.clone()));
    let follower = open_follower(pinned, options.snapshot_max_age, options.no_cache)?;
    let tls = connect_tls(options, enrolled)?;
    let mut downstream =
        Downstream::in_front_of(options.server.clone(), public, limits.in_front().in_front())
            .with_guard(Guard::new(token.clone()))
            .with_follower(std::sync::Arc::clone(&follower));
    if let Some(store) = store {
        downstream = downstream.with_store(store);
    }
    if let Some(log) = &served_log {
        downstream =
            downstream.with_served_log(ServedLog::new(std::sync::Arc::clone(log), local_user()));
    }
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
            "  server:   {scheme}://{}:{} (its gate)",
            options.server.host, options.server.port
        );
        println!(
            "  proxy:    http://127.0.0.1:{port} (layer 3: package managers, set up by sluis setup)"
        );
        spawn_snapshot_follower(
            follower,
            options.server.clone(),
            tls,
            token.clone(),
            options.snapshot_interval,
            served_log,
            downstream.purger(),
        );
    }
    spawn_proxy_metrics(options)?;
    let mode = if options.offline { " (offline)" } else { "" };
    exit_when_stdin_closes();
    serve_layer3(listener, limits, downstream, mode);
    Ok(())
}
