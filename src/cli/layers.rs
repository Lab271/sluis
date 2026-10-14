//! What `sluis dev`, `sluis server` and `sluis proxy` share: printing a
//! startup failure, opening listeners, the per-user token's place, and
//! serving layer 3.

use sluis_core::dirs;
use sluis_core::downstream::{CACHE_HEADER, Downstream, STORE_ERROR_HEADER};
use sluis_core::http::Limits;
use sluis_core::http::server::{Request, serve, serve_requests, serve_tls};
use sluis_core::http::tls::{ClientFiles, Refresh, TlsClient, TlsNote, TlsServer};
use sluis_core::protocol::LayerAddr;
use sluis_core::upstream::Origin;
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};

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

/// The files a downstream reaches a sluis server over mTLS with (E8-S1):
/// the ones given, else `server-ca.pem`, `client.pem` and `client.key` next
/// to the per-user token, under `$XDG_DATA_HOME/sluis`.
#[mvl::total]
pub fn client_files(
    server_ca: Option<&Path>,
    cert: Option<&Path>,
    key: Option<&Path>,
) -> Result<ClientFiles, String> {
    let dir = dirs::credentials_dir()
        .ok_or_else(|| "$HOME is not set; no place for sluis's credentials".to_string())?;
    let or_default =
        |given: Option<&Path>, name: &str| given.map_or_else(|| dir.join(name), Path::to_path_buf);
    Ok(ClientFiles {
        server_ca: or_default(server_ca, "server-ca.pem"),
        cert: or_default(cert, "client.pem"),
        key: or_default(key, "client.key"),
    })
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

/// Set (to anything) for `sluis dev`, `server` and `proxy` to exit normally
/// once their stdin closes. A killed process writes no coverage profile;
/// an exit does, so the integration tests close the child's stdin instead
/// (#75). Off by default: a daemonised sluis has `/dev/null` for stdin.
pub const EXIT_ON_STDIN_EOF: &str = "SLUIS_EXIT_ON_STDIN_EOF";

/// Exit the process with status 0 when stdin reaches end of file, if
/// [`EXIT_ON_STDIN_EOF`] is set.
#[mvl::partial]
#[mvl::effect(Console, Env)]
pub fn exit_when_stdin_closes() {
    if std::env::var_os(EXIT_ON_STDIN_EOF).is_none() {
        return;
    }
    std::thread::spawn(|| {
        let mut sink = Vec::new();
        match std::io::Read::read_to_end(&mut std::io::stdin().lock(), &mut sink) {
            Ok(_) | Err(_) => std::process::exit(0),
        }
    });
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
    // Bodies are read for `npm audit`'s POST (a dependency list, gzipped);
    // every other request is a GET.
    let limits = Limits {
        max_body_bytes: 16 * 1024 * 1024,
        ..limits
    };
    serve_requests(listener, limits, move |mut req| {
        req.head = downstream.admit(req.head);
        let path = req.head.path.clone();
        let method = req.head.method.clone();
        let mut response = downstream.handle_request(req);
        if let Some(error) = response.header(STORE_ERROR_HEADER) {
            println!("CACHE WRITE FAILED: {error}");
        }
        // Internal to sluis: the package manager doesn't need it.
        response
            .headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case(STORE_ERROR_HEADER));
        // A refusal says why on the same line (#224): a 502 or 503 alone
        // doesn't say which neighbour failed.
        let why = sluis_core::refusal::logged_reason(&response)
            .map(|reason| format!(": {reason}"))
            .unwrap_or_default();
        match response.header(CACHE_HEADER) {
            Some("hit" | "offline") => {
                println!("GET {path} -> {} from cache{mode}{why}", response.status)
            }
            Some(_) => println!("GET {path} -> {} fetched{why}", response.status),
            None => println!("{method} {path} -> {}{mode}{why}", response.status),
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
/// both requiring the per-user token; or layer 2 over mTLS, with `tls`.
#[mvl::partial]
#[mvl::effect(Console, Fs)]
#[allow(clippy::too_many_arguments)]
pub fn spawn_layers_1_and_2(
    upstream: sluis_core::upstream::Upstream,
    token: String,
    limits: Limits,
    policy: std::sync::Arc<sluis_core::policy::watch::Watched>,
    advisories: std::sync::Arc<sluis_core::osv::db::Advisories>,
    layer1: TcpListener,
    layer2: TcpListener,
    tls: Option<std::sync::Arc<TlsServer>>,
) -> Result<std::sync::Arc<sluis_core::book::Book>, String> {
    use sluis_core::gate::{Gate, INCIDENT_HEADER};
    use sluis_core::guard::Guard;
    use sluis_core::upstream::{REMOVED_HEADER, REMOVED_NEW_HEADER};
    let (book, mirror) = open_book(false)?;
    let upstream = upstream
        .with_mirror(mirror)
        .with_policy(std::sync::Arc::clone(&policy))
        .with_go_index(
            sluis_core::dirs::state_dir()
                .map(|dir| dir.join("go-index"))
                .as_deref(),
        );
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
    let gate = Gate::in_front_of(layer1_addr, limits.in_front(), std::sync::Arc::clone(&book))
        .with_token(token)
        .with_watched_policy(policy)
        .with_advisories(advisories);
    std::thread::spawn(move || {
        serve_server_listener(layer2, limits, false, tls, guard, move |req| {
            let response = gate.handle(req.head);
            if let Some(incident) = response.header(INCIDENT_HEADER) {
                println!("INTEGRITY INCIDENT: {incident}");
            }
            response
        })
    });
    Ok(book)
}

/// Serve one of the server's own listeners (the gate, the control plane).
/// With `tls`, over mTLS: the client certificate is the credential, so
/// there is no token to present and the `Host` is the server's own name
/// (E8-S1, ADR-0007). Without, plain HTTP on loopback behind `guard`.
#[mvl::partial]
#[mvl::effect(Console)]
fn serve_server_listener<F>(
    listener: TcpListener,
    limits: Limits,
    with_body: bool,
    tls: Option<std::sync::Arc<TlsServer>>,
    guard: sluis_core::guard::Guard,
    handler: F,
) where
    F: Fn(Request) -> sluis_core::http::response::Response + Send + Sync + 'static,
{
    if let Some(tls) = tls {
        serve_tls(listener, limits, with_body, tls, note_tls, handler);
        return;
    }
    let guarded = move |req: Request| match guard.check(&req.head, None) {
        Ok(()) => handler(req),
        Err(refusal) => refusal,
    };
    if with_body {
        serve_requests(listener, limits, guarded);
    } else {
        serve(listener, limits, move |head| {
            guarded(Request {
                head,
                body: Vec::new(),
            })
        });
    }
}

/// Report a change to the server's TLS files, or a refused handshake.
#[mvl::partial]
#[mvl::effect(Console)]
fn note_tls(note: TlsNote) {
    match note {
        TlsNote::Files(Refresh::Unchanged) => {}
        TlsNote::Files(Refresh::Loaded) => {
            println!("TLS: a certificate, key or CRL changed; now in force")
        }
        TlsNote::Files(Refresh::Refused(why)) => {
            println!("TLS: CHANGE REFUSED, the configuration in force stays: {why}")
        }
        TlsNote::Handshake {
            peer,
            reason,
            left_out,
        } => match left_out {
            0 => println!("TLS: refused {peer}: {reason}"),
            n => println!("TLS: refused {peer}: {reason} (and {n} more since the last report)"),
        },
    }
}

/// Serve the control plane on `listener`: machine calls only, with its own
/// limits and its own threads (ADR-0008), behind the same token and Host
/// check as every layer, or mTLS when `tls` is given.
#[mvl::partial]
#[mvl::effect(Console)]
pub fn spawn_control_plane(
    listener: TcpListener,
    token: String,
    plane: sluis_core::control::ControlPlane,
    tls: Option<std::sync::Arc<TlsServer>>,
) {
    let guard = sluis_core::guard::Guard::new(token);
    std::thread::spawn(move || {
        serve_server_listener(listener, Limits::control(), true, tls, guard, move |req| {
            plane.handle(req)
        })
    });
}

/// Open the server's mirror and the book of records over it: the signing key
/// (created on first use), `decisions.jsonl`, and every sidecar. A sidecar
/// that can't be trusted is reported (and logged), and its artifact stays
/// held (spec 002, Req 6).
#[mvl::partial]
#[mvl::effect(Console, Fs)]
pub fn open_book(
    admin: bool,
) -> Result<
    (
        std::sync::Arc<sluis_core::book::Book>,
        sluis_core::mirror::Mirror,
    ),
    String,
> {
    use sluis_core::book::Book;
    use sluis_core::keys::ServerKey;
    use sluis_core::logs::{JsonlLog, SyncPolicy};
    let root =
        dirs::data_dir().ok_or_else(|| "$HOME is not set; no place for the mirror".to_string())?;
    let log_dir =
        dirs::log_dir().ok_or_else(|| "$HOME is not set; no place for the logs".to_string())?;
    let mirror = sluis_core::mirror::Mirror::open(root.clone())
        .map_err(|e| format!("cannot open the mirror at {}: {e}", root.display()))?;
    let key = ServerKey::load_or_create(&root.join("keys"))
        .map_err(|e| format!("cannot load the server key: {e}"))?;
    let decisions = std::sync::Arc::new(
        JsonlLog::open(&log_dir, "decisions", SyncPolicy::Every)
            .map_err(|e| format!("cannot open decisions.jsonl: {e}"))?,
    );
    let opened = if admin {
        Book::open_for_admin(mirror.clone(), key, Some(decisions))
    } else {
        Book::open(mirror.clone(), key, Some(decisions))
    };
    let (book, incidents) = opened.map_err(|e| format!("cannot read the artifact records: {e}"))?;
    for incident in &incidents {
        println!(
            "INTEGRITY INCIDENT: the record {} can't be trusted: {}; its artifact stays held",
            incident.path.display(),
            incident.what
        );
        book.note_incident(
            &format!("record {}: {}", incident.path.display(), incident.what),
            "held",
        );
    }
    Ok((std::sync::Arc::new(book), mirror))
}

/// The security baseline (spec 002, Req 3): `--policy FILE`, else
/// `$XDG_CONFIG_HOME/sluis/sluis-policy.toml`, read again whenever it
/// changes; with no file there, the defaults until one appears. A policy
/// that doesn't parse stops the server from starting.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn load_policy(
    path: Option<&std::path::Path>,
) -> Result<std::sync::Arc<sluis_core::policy::watch::Watched>, String> {
    let (path, required) = match path {
        Some(path) => (path.to_path_buf(), true),
        None => (policy_path()?, false),
    };
    sluis_core::policy::watch::Watched::open(&path, required).map(std::sync::Arc::new)
}

/// Where the server's policy file is when `--policy` doesn't say.
#[mvl::total]
pub fn policy_path() -> Result<PathBuf, String> {
    dirs::config_dir()
        .map(|d| d.join("sluis-policy.toml"))
        .ok_or_else(|| "$HOME is not set; no place for the policy".to_string())
}

/// One line for the startup banner: where the baseline comes from and what
/// it enforces.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn describe_policy(policy: &sluis_core::policy::watch::Watched) -> String {
    let (current, _) = policy.current();
    let source = match policy.path() {
        Some(path) if path.exists() => path.display().to_string(),
        Some(path) => format!("{} (absent: the defaults)", path.display()),
        None => "the defaults".to_string(),
    };
    format!(
        "  policy:   {source}, delay {} days, {} exclusions",
        current.delay_days,
        current.exclusions.len()
    )
}

/// The startup banner's line for the advisory data: each registry's age, or
/// what's wrong with it, so missing data shows before a request needs it
/// (#225).
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn describe_advisories(advisories: &sluis_core::osv::db::Advisories) -> String {
    use sluis_core::registry::Registry;
    let states: Vec<(Registry, Result<u64, String>)> = Registry::ALL
        .into_iter()
        .map(|r| (r, advisories.describe(r)))
        .collect();
    let hint = if states.iter().all(|(_, s)| s.is_ok()) {
        ""
    } else {
        "; run `sluis audit update-db`"
    };
    let listed: Vec<String> = states
        .iter()
        .map(|(r, s)| match s {
            Ok(days) => format!("{} {days}d", r.name()),
            Err(why) => format!("{} {why}", r.name()),
        })
        .collect();
    format!("  advisories: {}{hint}", listed.join(", "))
}

/// Where `server.toml` is: `--config` if given, else
/// `$XDG_CONFIG_HOME/sluis/server.toml`.
#[mvl::total]
#[mvl::effect(Env)]
pub fn config_path(given: Option<&Path>) -> Result<PathBuf, String> {
    match given {
        Some(path) => Ok(path.to_path_buf()),
        None => dirs::config_dir()
            .map(|d| d.join("server.toml"))
            .ok_or_else(|| "$HOME is not set; no place for the configuration".to_string()),
    }
}

/// The startup banner's lines for where this process keeps things: the
/// configuration file (`--config`, else XDG), and the XDG directories
/// everything else lives in.
#[mvl::partial]
#[mvl::effect(Fs, Env)]
pub fn describe_places(config: Option<&Path>) -> Vec<String> {
    let shown = |dir: Option<PathBuf>| {
        dir.map_or_else(|| "(no $HOME)".to_string(), |d| d.display().to_string())
    };
    let config = config_path(config).ok();
    let config_note = match &config {
        Some(path) if path.exists() => "",
        _ => " (absent: the defaults)",
    };
    vec![
        format!("  config:   {}{config_note}", shown(config)),
        format!(
            "  data:     {} (the server's mirror, records and keys; the token)",
            shown(dirs::data_dir())
        ),
        format!(
            "  cache:    {} (the proxy's verified store; OSV advisory data)",
            shown(dirs::store_dir())
        ),
        format!(
            "  state:    {} (logs in log/, lockfile references, the Go index)",
            shown(dirs::state_dir())
        ),
    ]
}

/// The server's configuration (`server.toml`, every key optional): the
/// file `--config` names, else the one in `$XDG_CONFIG_HOME/sluis`. A file
/// named with `--config` must exist.
#[mvl::partial]
#[mvl::effect(Fs, Env)]
pub fn load_config(given: Option<&Path>) -> Result<sluis_core::serverconfig::ServerConfig, String> {
    let path = config_path(given)?;
    if ![given.is_some(), !path.exists()].contains(&false) {
        return Err(format!("--config {}: no such file", path.display()));
    }
    sluis_core::serverconfig::ServerConfig::load(&path)
}

/// OSV's advisory data the gate checks every artifact against (E4-S5): the
/// same place `sluis audit update-db` keeps it.
#[mvl::total]
pub fn open_advisories() -> Result<std::sync::Arc<sluis_core::osv::db::Advisories>, String> {
    sluis_core::osv::db::default_root()
        .map(|root| std::sync::Arc::new(sluis_core::osv::db::Advisories::at(root)))
        .ok_or_else(|| "$HOME is not set; no place for the advisory data".to_string())
}

/// Keep the advisory data current, in a thread of its own: fetch each
/// registry's now if it is missing or older than `config.osv_refresh_secs`,
/// and again every interval. Until it arrives the gate holds every artifact
/// (it can't check them), and says so. After each update the artifacts of
/// the packages it changed for are rescanned, and recalled where a new
/// advisory affects them (E4-S7). An interval of 0 turns this off.
#[mvl::partial]
#[mvl::effect(Console)]
pub fn spawn_osv_refresh(
    advisories: std::sync::Arc<sluis_core::osv::db::Advisories>,
    book: std::sync::Arc<sluis_core::book::Book>,
    policy: std::sync::Arc<sluis_core::policy::watch::Watched>,
    config: sluis_core::serverconfig::ServerConfig,
) {
    use sluis_core::osv::{bulk_endpoint, db};
    use sluis_core::registry::Registry;
    if config.osv_refresh_secs == 0 {
        return;
    }
    let interval = std::time::Duration::from_secs(config.osv_refresh_secs);
    std::thread::spawn(move || {
        loop {
            for registry in Registry::ALL {
                let recent = db::fetched_at(advisories.root(), registry)
                    .and_then(|at| at.elapsed().ok())
                    .is_some_and(|age| age < interval);
                // A recent manifest over a missing or damaged archive is
                // fetched again, not kept until it ages out (#225).
                if recent {
                    match advisories.check(registry) {
                        Ok(()) => continue,
                        Err(e) => println!(
                            "ADVISORIES: {} data unusable ({e:?}); fetching it again",
                            registry.name()
                        ),
                    }
                }
                match db::update(advisories.root(), registry, &bulk_endpoint()) {
                    Ok(report) => {
                        println!(
                            "ADVISORIES: {} updated, {} advisories",
                            registry.name(),
                            report.advisories
                        );
                        let scope: Option<Vec<(Registry, String)>> = report
                            .changed
                            .map(|names| names.into_iter().map(|n| (registry, n)).collect());
                        rescan(&book, &advisories, &policy.in_force(), scope.as_deref());
                    }
                    Err(e) => println!(
                        "ADVISORIES: {} could not be updated ({e:?}); the data in force stays",
                        registry.name()
                    ),
                }
            }
            std::thread::sleep(interval);
        }
    });
}

/// Rescan `scope` (every artifact when `None`) and print what it recalled
/// and released again.
#[mvl::partial]
#[mvl::effect(Console)]
pub fn rescan(
    book: &sluis_core::book::Book,
    advisories: &sluis_core::osv::db::Advisories,
    policy: &sluis_core::policy::Policy,
    scope: Option<&[(sluis_core::registry::Registry, String)]>,
) -> Option<sluis_core::rescan::Report> {
    match sluis_core::rescan::run(
        book,
        advisories,
        policy,
        scope,
        sluis_core::clock::now_unix(),
    ) {
        Ok(report) => {
            for (purl, reason) in &report.recalled {
                println!("RECALLED: {purl}: {reason}");
            }
            for purl in &report.lifted {
                println!("RELEASED AGAIN: {purl}: its advisory no longer applies");
            }
            for (purl, why) in &report.unchecked {
                println!("RESCAN: {purl} couldn't be checked: {why}");
            }
            println!(
                "RESCAN: {} artifacts checked, {} recalled, {} released again",
                report.checked,
                report.recalled.len(),
                report.lifted.len()
            );
            Some(report)
        }
        Err(e) => {
            println!("RESCAN FAILED: {e}");
            None
        }
    }
}

/// Re-hash every stored artifact every `config.verify_interval_secs`, in a
/// thread of its own, at the configured rate (E3-S7). The first run is one
/// interval after start. An interval of 0 turns the job off.
#[mvl::partial]
#[mvl::effect(Console)]
pub fn spawn_reverify(
    book: std::sync::Arc<sluis_core::book::Book>,
    config: sluis_core::serverconfig::ServerConfig,
) {
    if config.verify_interval_secs == 0 {
        return;
    }
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(config.verify_interval_secs));
            match sluis_core::reverify::run(&book, config.verify_rate_bytes_per_sec) {
                Ok(report) => {
                    for (purl, reason) in &report.failed {
                        println!("INTEGRITY INCIDENT: {purl}: {reason}");
                    }
                    println!(
                        "RE-VERIFICATION: {} artifacts checked, {} failed",
                        report.checked,
                        report.failed.len()
                    );
                }
                Err(e) => println!("RE-VERIFICATION FAILED: {e}"),
            }
        }
    });
}

/// Open one of the append-only logs under `$XDG_STATE_HOME/sluis/log`, with
/// rotated files kept `retention_days` (ADR-0012).
#[mvl::partial]
#[mvl::effect(Fs, Clock)]
pub fn open_log(
    name: &str,
    policy: sluis_core::logs::SyncPolicy,
    retention_days: u32,
) -> Result<std::sync::Arc<sluis_core::logs::JsonlLog>, String> {
    let dir =
        dirs::log_dir().ok_or_else(|| "$HOME is not set; no place for the logs".to_string())?;
    sluis_core::logs::JsonlLog::open(&dir, name, policy)
        .map(|log| std::sync::Arc::new(log.with_retention(retention_days)))
        .map_err(|e| format!("cannot open {name}.jsonl in {}: {e}", dir.display()))
}

/// Who a downstream's log lines are for: the local user.
#[mvl::total]
pub fn local_user() -> String {
    ["USER", "LOGNAME"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|v| !v.is_empty()))
        .unwrap_or_else(|| "unknown".to_string())
}

/// The downstream's follower of the server's snapshots (ADR-0013), kept
/// under `$XDG_STATE_HOME/sluis`, with `key` pinned when given.
#[mvl::partial]
#[mvl::effect(Fs, Clock)]
pub fn open_follower(
    key: Option<String>,
    max_age: i64,
) -> Result<std::sync::Arc<sluis_core::snapshot::Follower>, String> {
    let dir = dirs::state_dir()
        .ok_or_else(|| "$HOME is not set; no place for sluis's state".to_string())?;
    Ok(std::sync::Arc::new(
        sluis_core::snapshot::Follower::open(&dir, key, sluis_core::clock::now_unix)
            .with_max_age(max_age),
    ))
}

/// Poll the server's snapshot every `interval`, in a thread of its own: pin
/// its key on first contact (unless one is pinned), take newer snapshots,
/// refuse forged or older ones, and after a new one check what was served
/// offline against it (the retro-check).
#[mvl::partial]
#[mvl::effect(Console, Net, Fs)]
pub fn spawn_snapshot_follower(
    follower: std::sync::Arc<sluis_core::snapshot::Follower>,
    gate: LayerAddr,
    tls: Option<TlsClient>,
    token: String,
    interval: std::time::Duration,
) {
    std::thread::spawn(move || {
        let mut complaint: Option<String> = None;
        let mut reported: std::collections::HashSet<String> = std::collections::HashSet::new();
        loop {
            match follow_once(&follower, &gate, tls.as_ref(), &token) {
                Ok(Some(snapshot)) => {
                    println!(
                        "SNAPSHOT: sequence {} ({} withdrawn)",
                        snapshot.sequence,
                        snapshot.withdrawn.len()
                    );
                    for line in retro_check(&snapshot) {
                        if reported.insert(line.clone()) {
                            println!("RETRO-CHECK: {line}");
                        }
                    }
                    complaint = None;
                }
                Ok(None) => complaint = None,
                Err(why) => {
                    if complaint.as_ref() != Some(&why) {
                        println!("SNAPSHOT: {why}");
                        complaint = Some(why);
                    }
                }
            }
            std::thread::sleep(interval);
        }
    });
}

/// One poll: the new snapshot if there is one, `None` if the one held is
/// still current, or why the poll failed.
#[mvl::partial]
#[mvl::effect(Net, Fs)]
fn follow_once(
    follower: &sluis_core::snapshot::Follower,
    gate: &LayerAddr,
    tls: Option<&TlsClient>,
    token: &str,
) -> Result<Option<sluis_core::snapshot::Snapshot>, String> {
    use sluis_core::http::request::RequestHead;
    use sluis_core::protocol::{PROTOCOL_VERSION, forward_headers_as};
    use sluis_core::snapshot::{Accepted, KEY_PATH, SNAPSHOT_PATH};
    let get = |path: &str, extra: Vec<(String, String)>| {
        let mut headers = forward_headers_as(&RequestHead::get(path), PROTOCOL_VERSION);
        headers.extend(extra);
        // Over mTLS the certificate is the credential: the token stays here.
        let headers =
            sluis_core::guard::with_authorization(&headers, tls.is_none().then_some(token));
        sluis_core::http::client::fetch_via(
            tls,
            &gate.host,
            gate.port,
            path,
            &headers,
            &Limits::control(),
        )
        .map_err(|e| {
            format!("the server can't be reached ({e:?}); the snapshot held stays in force")
        })
    };
    if follower.key().is_none() {
        let key = get(KEY_PATH, Vec::new())?;
        if key.status != 200 {
            return Err(format!("the server answered {} for its key", key.status));
        }
        follower.pin(String::from_utf8_lossy(&key.body).trim())?;
    }
    let held = follower
        .sequence()
        .map(|s| {
            vec![(
                "If-None-Match".to_string(),
                format!("\"sluis-snapshot-{s}\""),
            )]
        })
        .unwrap_or_default();
    let response = get(SNAPSHOT_PATH, held)?;
    match response.status {
        304 => {
            follower.confirm();
            Ok(None)
        }
        200 => match follower.accept(&String::from_utf8_lossy(&response.body)) {
            Ok(Accepted::Newer(snapshot)) => Ok(Some(snapshot)),
            Ok(Accepted::Same) => Ok(None),
            Err(e) => Err(format!("REJECTED, the snapshot held stays in force: {e:?}")),
        },
        other => Err(format!("the server answered {other} for the snapshot")),
    }
}

/// What `served.jsonl` says was served offline and `snapshot` now withdraws:
/// one line each.
#[mvl::partial]
#[mvl::effect(Fs)]
fn retro_check(snapshot: &sluis_core::snapshot::Snapshot) -> Vec<String> {
    let Some(path) = dirs::log_dir().map(|d| d.join("served.jsonl")) else {
        return Vec::new();
    };
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .filter_map(|line| {
            let doc = sluis_core::json::parse(line.as_bytes()).ok()?;
            let offline = matches!(
                doc.get("offline"),
                Some(sluis_core::json::Value::Bool(true))
            );
            let purl = doc.get("purl")?.as_str()?;
            let at = doc
                .get("ts")
                .and_then(sluis_core::json::Value::as_str)
                .unwrap_or("?");
            let withdrawn = snapshot.withdrawn(purl).filter(|_| offline)?;
            Some(format!(
                "{purl} was served offline at {at}, and is {} since: {}",
                withdrawn.state.name(),
                withdrawn.reason
            ))
        })
        .collect()
}

/// Upload `served.jsonl` to the server's control plane, in a thread of its
/// own, every `interval`; after a failure it waits longer, up to five
/// seconds, and starts over from the recorded position (E3-S8).
#[mvl::partial]
#[mvl::effect(Console, Fs, Net)]
pub fn spawn_uplink(
    control: LayerAddr,
    tls: Option<TlsClient>,
    token: String,
    interval: std::time::Duration,
) -> Result<(), String> {
    let dir =
        dirs::log_dir().ok_or_else(|| "$HOME is not set; no place for the logs".to_string())?;
    let uplink = sluis_core::uplink::Uplink::open(&dir, control, token)
        .map_err(|e| format!("cannot start the audit-log upload: {e}"))?;
    let mut uplink = match tls {
        Some(tls) => uplink.with_tls(tls),
        None => uplink,
    };
    std::thread::spawn(move || {
        let mut wait = interval;
        let mut complained = false;
        loop {
            let result = uplink.tick();
            for why in uplink.take_skipped() {
                println!("AUDIT LOG UPLOAD: skipped a line the server refused: {why}");
            }
            match result {
                Ok(_) => {
                    wait = interval;
                    complained = false;
                }
                Err(e) => {
                    if !complained {
                        println!("AUDIT LOG UPLOAD: {e:?}; will keep trying from where it stopped");
                        complained = true;
                    }
                    wait = wait
                        .saturating_mul(2)
                        .min(std::time::Duration::from_secs(5));
                }
            }
            std::thread::sleep(wait);
        }
    });
    Ok(())
}
