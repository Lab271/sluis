//! What `sluis dev`, `sluis server` and `sluis proxy` share: printing a
//! startup failure, opening listeners, the per-user token's place, and
//! serving layer 3.

use sluis_core::dirs;
use sluis_core::downstream::{CACHE_HEADER, Downstream, STORE_ERROR_HEADER};
use sluis_core::http::Limits;
use sluis_core::http::server::{serve, serve_requests};
use sluis_core::protocol::LayerAddr;
use sluis_core::upstream::Origin;
use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;

/// Print `{prefix}: {message}` to `stderr` and return `code` regardless of
/// whether the write itself succeeded.
#[mvl::total]
#[mvl::effect(Console)]
pub fn fail(stderr: &mut impl Write, prefix: &str, message: &str, code: i32) -> i32 {
    match writeln!(stderr, "{prefix}: {message}") {
        Ok(()) | Err(_) => {}
    }
    code
}

/// Whether an `--upstream` origin is plaintext and not loopback, and so
/// deserves a warning before the command starts.
#[mvl::total]
pub fn warrants_plaintext_warning(origin: &Origin) -> bool {
    !origin.tls && origin.host != "127.0.0.1" && origin.host != "localhost"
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
pub fn listen(host: &str, port: u16) -> Result<TcpListener, String> {
    TcpListener::bind((host, port)).map_err(|e| format!("cannot listen on {host}:{port}: {e}"))
}

#[mvl::total]
pub fn local(listener: &TcpListener) -> Result<LayerAddr, String> {
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    Ok(LayerAddr {
        host: addr.ip().to_string(),
        port: addr.port(),
    })
}

/// Serve layer 3 on `listener` until the process is stopped, logging one
/// line per request. `mode` is appended to cache lines (` (offline)`).
#[mvl::partial]
#[mvl::effect(Console)]
pub fn serve_layer3(
    listener: TcpListener,
    limits: Limits,
    downstream: Downstream,
    mode: &'static str,
) {
    serve(listener, limits, move |req| {
        let path = req.path.clone();
        let mut response = downstream.handle(req);
        if let Some(error) = response.header(STORE_ERROR_HEADER) {
            println!("CACHE WRITE FAILED: {error}");
        }
        // Internal to sluis: the package manager doesn't need it.
        response
            .headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case(STORE_ERROR_HEADER));
        match response.header(CACHE_HEADER) {
            Some("hit" | "offline") => {
                println!("GET {path} -> {} from cache{mode}", response.status)
            }
            Some(_) => println!("GET {path} -> {} fetched", response.status),
            None => println!("GET {path} -> {}{mode}", response.status),
        }
        response
    });
}

/// Load (or create) the per-user token (spec 001, Req 5). Every layer
/// requires it and refuses a foreign Host (DNS rebinding): not only web
/// pages, but every other local process, must present it to use any sluis
/// layer.
#[mvl::partial]
#[mvl::effect(Fs, Env)]
pub fn open_token() -> Result<String, String> {
    let path = token_path()?;
    sluis_core::guard::load_or_create(&path)
        .map_err(|e| format!("cannot read or create the token at {}: {e}", path.display()))
}

/// Print a warning for every plaintext, non-loopback `--upstream` origin.
#[mvl::partial]
#[mvl::effect(Console)]
pub fn warn_plaintext(command: &str, origins: &[(sluis_core::registry::Registry, Origin)]) {
    let mut stderr = std::io::stderr();
    for (registry, origin) in origins {
        if warrants_plaintext_warning(origin) {
            match writeln!(
                stderr,
                "{command}: warning: {} is pointed at a plaintext (http://) upstream: {}",
                registry.name(),
                origin.url()
            ) {
                Ok(()) | Err(_) => {}
            }
        }
    }
}

/// Start layers 1 and 2 on `layer1` and `layer2`, each in its own thread,
/// both requiring the per-user token.
#[mvl::partial]
#[mvl::effect(Console)]
pub fn spawn_layers_1_and_2(
    upstream: sluis_core::upstream::Upstream,
    token: String,
    limits: Limits,
    layer1: TcpListener,
    layer2: TcpListener,
) -> Result<(), String> {
    use sluis_core::gate::{Gate, INCIDENT_HEADER};
    use sluis_core::guard::Guard;
    use sluis_core::upstream::{REMOVED_HEADER, REMOVED_NEW_HEADER};
    let root =
        dirs::data_dir().ok_or_else(|| "$HOME is not set; no place for the mirror".to_string())?;
    let mirror = sluis_core::mirror::Mirror::open(root.clone())
        .map_err(|e| format!("cannot open the mirror at {}: {e}", root.display()))?;
    let upstream = upstream.with_mirror(mirror.clone());
    let guard = Guard::new(token.clone());
    let layer1_addr = local(&layer1)?;
    let layer1_guard = guard.clone();
    std::thread::spawn(move || {
        serve(layer1, limits, move |req| {
            match layer1_guard.check(&req, None) {
                Ok(()) => {
                    let response = upstream.handle(req);
                    if let Some(path) = response.header(REMOVED_NEW_HEADER) {
                        let status = response.header(REMOVED_HEADER).unwrap_or("404");
                        println!(
                            "UPSTREAM REMOVED: {path} now answers {status}; kept in the mirror, flagged for review"
                        );
                    }
                    response
                }
                Err(refusal) => refusal,
            }
        })
    });
    // Each layer waits longer than the one behind it, so a stalled registry's
    // refusal from layer 1 reaches the client instead of a layer-2 timeout.
    let gate = Gate::in_front_of(layer1_addr, limits.in_front())
        .with_token(token)
        .with_mirror(mirror);
    std::thread::spawn(move || {
        serve(layer2, limits, move |req| {
            if let Err(refusal) = guard.check(&req, None) {
                return refusal;
            }
            let response = gate.handle(req);
            if let Some(incident) = response.header(INCIDENT_HEADER) {
                println!("INTEGRITY INCIDENT: {incident}");
            }
            response
        })
    });
    Ok(())
}

/// Serve the control plane on `listener`: machine calls only, with its own
/// limits and its own threads (ADR-0008), behind the same token and Host
/// check as every layer.
#[mvl::partial]
#[mvl::effect(Console)]
pub fn spawn_control_plane(
    listener: TcpListener,
    token: String,
    plane: sluis_core::control::ControlPlane,
) {
    let guard = sluis_core::guard::Guard::new(token);
    std::thread::spawn(move || {
        serve_requests(listener, Limits::control(), move |req| {
            match guard.check(&req.head, None) {
                Ok(()) => plane.handle(req),
                Err(refusal) => refusal,
            }
        })
    });
}
