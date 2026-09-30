//! `sluis proxy`: layer 3 alone (ADR-0006, E3-S1). It talks to package
//! managers on loopback and to one `sluis server`, and to nothing else
//! (spec 001, Req 6): it holds no TLS client and no registry address.

use super::layers::{fail, listen, local, open_token, references_path, serve_layer3};
use sluis_core::downstream::Downstream;
use sluis_core::guard::Guard;
use sluis_core::http::Limits;
use sluis_core::protocol::LayerAddr;
use sluis_core::references::References;
use sluis_core::registry::Registry;
use sluis_core::store::Store;
use sluis_core::{dirs, upstream::Origin};

/// Options for `sluis proxy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The loopback port package managers talk to (0: any free port).
    pub port: u16,
    /// The server this proxy sits in front of.
    pub server: LayerAddr,
    /// Serve only the cache; contact no server at all.
    pub offline: bool,
}

/// `--server` takes `http://HOST:PORT`, plain HTTP on loopback until E8.
#[mvl::total]
fn parse_server(value: &str) -> Result<LayerAddr, String> {
    let origin = Origin::parse(value).map_err(|e| format!("--server: {e}"))?;
    if origin.tls {
        return Err(format!(
            "--server: https:// arrives with mTLS in E8; use http:// on loopback: {value}"
        ));
    }
    Ok(LayerAddr {
        host: origin.host,
        port: origin.port,
    })
}

/// Parse `sluis proxy` arguments.
#[mvl::total]
pub fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut port = 7271;
    let mut server: Option<LayerAddr> = None;
    let mut offline = false;
    let mut awaiting: Option<&str> = None;
    for arg in args {
        match awaiting.take() {
            Some("--port") => port = arg.parse().map_err(|_| format!("invalid port: {arg}"))?,
            Some(_) => server = Some(parse_server(arg)?),
            None => match arg.as_str() {
                flag @ ("--port" | "--server") => awaiting = Some(flag),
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
        (None, true) => LayerAddr {
            host: "127.0.0.1".to_string(),
            port: 0,
        },
        (None, false) => return Err("--server URL is required (or --offline)".to_string()),
    };
    Ok(Options {
        port,
        server,
        offline,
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
    let mut downstream =
        Downstream::in_front_of(options.server.clone(), public, limits.in_front().in_front())
            .with_store(store)
            .with_guard(Guard::new(token));
    if options.offline {
        let path = references_path()?;
        let references =
            References::load(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        println!(
            "  layers: 3 on :{port} (offline: no server contacted, {} lockfile references from {})",
            references.entries().len(),
            path.display()
        );
        downstream = downstream.offline(references);
    } else {
        println!(
            "  layers: 3 on :{port}, server http://{}:{}",
            options.server.host, options.server.port
        );
    }
    let mode = if options.offline { " (offline)" } else { "" };
    serve_layer3(listener, limits, downstream, mode);
    Ok(())
}
