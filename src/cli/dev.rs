//! `sluis dev`: all three layers in one process (ADR-0006). Layers 1 and 2
//! listen on free loopback ports and talk to each other over the same protocol
//! they use across machines; layer 3 listens on `--port` for package managers.

use super::layers::{
    ServerLogs, describe_advisories, describe_places, describe_policy, exit_when_stdin_closes,
    fail, listen, load_config, load_policy, local, local_user, open_advisories, open_follower,
    open_log, open_token, parse_web, references_path, serve_layer3, spawn_layers_1_and_2,
    spawn_osv_refresh, spawn_reverify, spawn_snapshot_follower, spawn_web, warn_plaintext,
};
use sluis_core::dirs;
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
use sluis_core::upstream::{Origin, Upstream};
use std::time::Duration;

/// Options for `sluis dev`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The loopback port package managers talk to (0: any free port).
    pub port: u16,
    /// The statistics page (`--web`), loopback only, behind the token (#240).
    pub web: (String, u16),
    /// Registries pointed at another origin (`--upstream cargo=http://...`).
    pub origins: Vec<(Registry, Origin)>,
    /// Serve only cached, verified artifacts, and resolve nothing new.
    pub offline: bool,
    /// The policy file (`--policy`); `None` is the default place.
    pub policy: Option<std::path::PathBuf>,
    /// The checksum database's key in place of Go's (`--sumdb-key`), for a
    /// test server that signs its own tree heads.
    pub sumdb_key: Option<String>,
    /// `server.toml` (`--config`); `None` is the default place.
    pub config: Option<std::path::PathBuf>,
    /// How often layer 3 polls the gate's snapshot (ADR-0013).
    pub snapshot_interval: std::time::Duration,
    /// How old the snapshot may get before only cached artifacts are served.
    pub snapshot_max_age: i64,
}

/// Parse `sluis dev` arguments.
#[mvl::total]
pub fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut options = Options {
        port: 7271,
        web: ("127.0.0.1".to_string(), 7275),
        origins: Vec::new(),
        offline: false,
        policy: None,
        sumdb_key: None,
        config: None,
        snapshot_interval: std::time::Duration::from_secs(30),
        snapshot_max_age: sluis_core::snapshot::MAX_AGE_SECS,
    };
    // A `for` over the arguments, with the flag awaiting its value as state:
    // no `while`, so rust-total can see that the loop ends.
    let mut awaiting: Option<&str> = None;
    for arg in args {
        match awaiting.take() {
            Some("--port") => {
                options.port = arg.parse().map_err(|_| format!("invalid port: {arg}"))?;
            }
            Some("--web") => options.web = parse_web(arg)?,
            Some("--policy") => options.policy = Some(std::path::PathBuf::from(arg)),
            Some("--sumdb-key") => options.sumdb_key = Some(arg.clone()),
            Some("--config") => options.config = Some(std::path::PathBuf::from(arg)),
            Some("--snapshot-interval-ms") => {
                let millis: u64 = arg
                    .parse()
                    .map_err(|_| format!("invalid --snapshot-interval-ms: {arg}"))?;
                options.snapshot_interval = std::time::Duration::from_millis(millis.max(10));
            }
            Some("--snapshot-max-age-secs") => {
                options.snapshot_max_age = arg
                    .parse()
                    .map_err(|_| format!("invalid --snapshot-max-age-secs: {arg}"))?;
            }
            Some(_) => {
                let (name, url) = arg
                    .split_once('=')
                    .ok_or_else(|| format!("--upstream needs REGISTRY=URL, got {arg}"))?;
                let registry =
                    Registry::from_name(name).ok_or_else(|| format!("unknown registry: {name}"))?;
                options.origins.push((registry, Origin::parse(url)?));
            }
            None => match arg.as_str() {
                flag @ ("--port"
                | "--web"
                | "--upstream"
                | "--policy"
                | "--sumdb-key"
                | "--config"
                | "--snapshot-interval-ms"
                | "--snapshot-max-age-secs") => awaiting = Some(flag),
                "--offline" => options.offline = true,
                other => return Err(format!("unknown argument for dev: {other}")),
            },
        }
    }
    if let Some(flag) = awaiting {
        return Err(format!("{flag} needs a value"));
    }
    Ok(options)
}

/// Run `sluis dev` until the process is stopped. (Named `command`, not `run`:
/// rust-total's recursion check matches callee names.) Returns an exit code only
/// when startup fails.
#[mvl::partial]
#[mvl::effect(Console)]
pub fn command(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let options = match parse_options(args) {
        Ok(o) => o,
        Err(e) => return fail(&mut stderr, "sluis dev", &e, 2),
    };
    match start(&options) {
        Ok(()) => 0,
        Err(e) => fail(&mut stderr, "sluis dev", &e, 1),
    }
}

/// Bind the three layers and serve until stopped.
#[mvl::partial]
#[mvl::effect(Console)]
fn start(options: &Options) -> Result<(), String> {
    warn_plaintext("sluis dev", &options.origins);
    let limits = Limits::standard();
    let store_root =
        dirs::store_dir().ok_or_else(|| "$HOME is not set; no place for the cache".to_string())?;
    let store = Store::open(store_root.clone())
        .map_err(|e| format!("cannot open the cache at {}: {e}", store_root.display()))?;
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
    let config = load_config(options.config.as_deref())?;
    let upstream = upstream
        .with_metadata_ttl(Duration::from_secs(config.metadata_ttl_secs))
        .with_log(open_log("upstream", SyncPolicy::BATCHED, &config)?);
    let served_log = open_log("served", SyncPolicy::BATCHED, &config)?;
    let served = ServedLog::new(std::sync::Arc::clone(&served_log), local_user());

    let token = open_token()?;
    let guard = Guard::new(token.clone());
    let follower = open_follower(None, options.snapshot_max_age, false)?;
    let layer3 = listen("127.0.0.1", options.port)?;
    // The port layer 3 really got: `--port 0` asks the system for a free one,
    // and everything below (config.json, the log) must name the real port.
    let port = local(&layer3)?.port;
    let layer3_addr = LayerAddr {
        host: "127.0.0.1".to_string(),
        port,
    };
    // Each layer waits longer than the one behind it, so a stalled registry's
    // refusal from layer 1 reaches the client instead of a layer-2 timeout.
    let gate_limits = limits.in_front();

    println!("sluis dev {}", sluis_core::VERSION);
    for registry in Registry::ALL {
        println!(
            "  {:<6} http://127.0.0.1:{}/{}/  ->  {}",
            registry.name(),
            port,
            registry.name(),
            upstream.origin(registry).url()
        );
    }

    // The gate to poll for snapshots, once the downstream exists to purge.
    let mut snapshots: Option<LayerAddr> = None;
    let mut downstream = if options.offline {
        // Offline, layers 2 and 1 aren't started at all: layer 3 never
        // contacts them, so nothing listens that could reach a registry.
        for line in describe_places(options.config.as_deref()) {
            println!("{line}");
        }
        println!(
            "  proxy:    http://127.0.0.1:{port} (layer 3, offline: layers 2 and 1 not started)"
        );
        let unused = LayerAddr {
            host: "127.0.0.1".to_string(),
            port: 0,
        };
        Downstream::in_front_of(unused, layer3_addr, gate_limits.in_front())
    } else {
        let layer1 = listen("127.0.0.1", 0)?;
        let layer1_addr = local(&layer1)?;
        let layer2 = listen("127.0.0.1", 0)?;
        let layer2_addr = local(&layer2)?;
        let policy = load_policy(options.policy.as_deref())?;
        let advisories = open_advisories()?;
        println!("{}", describe_policy(&policy));
        println!("{}", describe_advisories(&advisories));
        for line in describe_places(options.config.as_deref()) {
            println!("{line}");
        }
        let web = listen(&options.web.0, options.web.1)?;
        println!(
            "  web:      http://127.0.0.1:{}/<token>/ (statistics page, read-only, needs the token)",
            local(&web)?.port
        );
        println!(
            "  upstream: 127.0.0.1:{} (layer 1, internal)",
            layer1_addr.port
        );
        println!(
            "  gate:     127.0.0.1:{} (layer 2, internal)",
            layer2_addr.port
        );
        println!(
            "  proxy:    http://127.0.0.1:{port} (layer 3: package managers, set up by sluis setup)"
        );
        let logs = ServerLogs::open(&config)?;
        let book = spawn_layers_1_and_2(
            upstream,
            token.clone(),
            limits,
            std::sync::Arc::clone(&policy),
            std::sync::Arc::clone(&advisories),
            layer1,
            layer2,
            None,
            &logs,
            config.blob_store.as_deref(),
            config.released_blob_store.as_deref(),
        )?;
        spawn_web(
            web,
            sluis_core::web::Sources {
                book: std::sync::Arc::clone(&book),
                policy: std::sync::Arc::clone(&policy),
                advisories: std::sync::Arc::clone(&advisories),
                decisions: std::sync::Arc::clone(&logs.decisions),
                served: Some(std::sync::Arc::clone(&served_log)),
            },
        );
        spawn_osv_refresh(
            advisories,
            std::sync::Arc::clone(&book),
            policy,
            config.clone(),
        );
        spawn_reverify(book, config);
        snapshots = Some(layer2_addr.clone());
        Downstream::in_front_of(layer2_addr, layer3_addr, gate_limits.in_front())
    }
    .with_store(store)
    .with_guard(guard)
    .with_served_log(served)
    .with_follower(std::sync::Arc::clone(&follower));
    if let Some(gate) = snapshots {
        spawn_snapshot_follower(
            follower,
            gate,
            None,
            token.clone(),
            options.snapshot_interval,
            Some(std::sync::Arc::clone(&served_log)),
            downstream.purger(),
        );
    }
    if options.offline {
        let path = references_path()?;
        let references =
            References::load(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        println!(
            "  offline: serving only the cache, {} lockfile references from {}",
            references.entries().len(),
            path.display()
        );
        downstream = downstream.offline(references);
    }
    let mode = if options.offline { " (offline)" } else { "" };
    exit_when_stdin_closes();
    serve_layer3(layer3, limits, downstream, mode);
    Ok(())
}
