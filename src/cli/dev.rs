//! `sluis dev`: all three layers in one process (ADR-0006). Layers 1 and 2
//! listen on free loopback ports and talk to each other over the same protocol
//! they use across machines; layer 3 listens on `--port` for package managers.

use sluis_core::dirs;
use sluis_core::downstream::{CACHE_HEADER, Downstream};
use sluis_core::gate::{Gate, INCIDENT_HEADER};
use sluis_core::guard::{self, Guard, host_is_loopback, misdirected};
use sluis_core::http::Limits;
use sluis_core::http::server::serve;
use sluis_core::http::tls::TlsClient;
use sluis_core::protocol::LayerAddr;
use sluis_core::references::References;
use sluis_core::registry::Registry;
use sluis_core::store::Store;
use sluis_core::upstream::{Origin, Upstream};
use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;

/// Options for `sluis dev`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The loopback port package managers talk to.
    pub port: u16,
    /// Registries pointed at another origin (`--upstream cargo=http://...`).
    pub origins: Vec<(Registry, Origin)>,
    /// Serve only cached, verified artifacts, and resolve nothing new.
    pub offline: bool,
}

/// Parse `sluis dev` arguments.
#[mvl::total]
pub fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut options = Options {
        port: 7271,
        origins: Vec::new(),
        offline: false,
    };
    // A `for` over the arguments, with the flag awaiting its value as state:
    // no `while`, so rust-total can see that the loop ends.
    let mut awaiting: Option<&str> = None;
    for arg in args {
        match awaiting.take() {
            Some("--port") => {
                options.port = arg.parse().map_err(|_| format!("invalid port: {arg}"))?;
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
                flag @ ("--port" | "--upstream") => awaiting = Some(flag),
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

/// Print `{prefix}: {message}` to `stderr` and return `code` regardless of
/// whether the write itself succeeded.
#[mvl::total]
#[mvl::effect(Console)]
fn fail(stderr: &mut impl Write, prefix: &str, message: &str, code: i32) -> i32 {
    match writeln!(stderr, "{prefix}: {message}") {
        Ok(()) | Err(_) => {}
    }
    code
}

/// Whether an `--upstream` origin is plaintext and not loopback, and so
/// deserves a warning before `sluis dev` starts.
#[mvl::total]
fn warrants_plaintext_warning(origin: &Origin) -> bool {
    !origin.tls && origin.host != "127.0.0.1" && origin.host != "localhost"
}

/// Bind the three layers and serve until stopped.
#[mvl::partial]
#[mvl::effect(Console)]
fn start(options: &Options) -> Result<(), String> {
    let mut stderr = std::io::stderr();
    for (registry, origin) in &options.origins {
        if warrants_plaintext_warning(origin) {
            match writeln!(
                stderr,
                "sluis dev: warning: {} is pointed at a plaintext (http://) upstream: {}",
                registry.name(),
                origin.url()
            ) {
                Ok(()) | Err(_) => {}
            }
        }
    }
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

    let layer1 = listen("127.0.0.1", 0)?;
    let layer1_addr = local(&layer1)?;
    let layer2 = listen("127.0.0.1", 0)?;
    let layer2_addr = local(&layer2)?;
    let layer3 = listen("127.0.0.1", options.port)?;

    println!("sluis dev {}", sluis_core::VERSION);
    for registry in Registry::ALL {
        println!(
            "  {:<6} http://127.0.0.1:{}/{}/  ->  {}",
            registry.name(),
            options.port,
            registry.name(),
            upstream.origin(registry).url()
        );
    }
    println!(
        "  layers: 3 on :{}, 2 on :{}, 1 on :{}",
        options.port, layer2_addr.port, layer1_addr.port
    );

    // Every layer listens on loopback only and refuses a foreign Host (DNS
    // rebinding). Layers 1 and 2 need no token: they also require sluis's
    // protocol header, which a cross-origin browser request can't set.
    std::thread::spawn(move || {
        serve(layer1, limits, move |req| {
            if !host_is_loopback(&req) {
                return misdirected();
            }
            upstream.handle(req)
        })
    });
    // Each layer waits longer than the one behind it, so a stalled registry's
    // refusal from layer 1 reaches the client instead of a layer-2 timeout.
    let gate_limits = limits.in_front();
    let gate = Gate::in_front_of(layer1_addr, gate_limits);
    std::thread::spawn(move || {
        serve(layer2, limits, move |req| {
            if !host_is_loopback(&req) {
                return misdirected();
            }
            let response = gate.handle(req);
            if let Some(incident) = response.header(INCIDENT_HEADER) {
                println!("INTEGRITY INCIDENT: {incident}");
            }
            response
        })
    });
    let layer3_addr = LayerAddr {
        host: "127.0.0.1".to_string(),
        port: options.port,
    };
    let token_path = token_path()?;
    let token = guard::load_or_create(&token_path).map_err(|e| {
        format!(
            "cannot read or create the token at {}: {e}",
            token_path.display()
        )
    })?;
    let mut downstream = Downstream::in_front_of(layer2_addr, layer3_addr, gate_limits.in_front())
        .with_store(store)
        .with_guard(Guard::new(token));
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
    serve(layer3, limits, move |req| {
        let path = req.path.clone();
        let response = downstream.handle(req);
        match response.header(CACHE_HEADER) {
            Some("hit" | "offline") => {
                println!("GET {path} -> {} from cache{mode}", response.status)
            }
            Some(_) => println!("GET {path} -> {} fetched", response.status),
            None => println!("GET {path} -> {}{mode}", response.status),
        }
        response
    });
    Ok(())
}

/// The per-user token's file: user-only, under `$XDG_DATA_HOME/sluis`.
#[mvl::total]
pub fn token_path() -> Result<PathBuf, String> {
    dirs::credentials_dir()
        .map(|d| d.join("token"))
        .ok_or_else(|| "$HOME is not set; no place for sluis's token".to_string())
}

/// Where `sluis prefetch` keeps lockfile references: the state directory,
/// never the cache (a restored CI cache mustn't bring its own references).
#[mvl::total]
pub fn references_path() -> Result<PathBuf, String> {
    dirs::state_dir()
        .map(|d| d.join("references"))
        .ok_or_else(|| "$HOME is not set; no place for sluis's state".to_string())
}

#[mvl::total]
fn listen(host: &str, port: u16) -> Result<TcpListener, String> {
    TcpListener::bind((host, port)).map_err(|e| format!("cannot listen on {host}:{port}: {e}"))
}

#[mvl::total]
fn local(listener: &TcpListener) -> Result<LayerAddr, String> {
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    Ok(LayerAddr {
        host: addr.ip().to_string(),
        port: addr.port(),
    })
}
