//! What `sluis dev`, `sluis server` and `sluis proxy` share: printing a
//! startup failure, opening listeners, the per-user token's place, and
//! serving layer 3.

use sluis_core::dirs;
use sluis_core::downstream::{
    CACHE_HEADER, Downstream, STORE_ERROR_HEADER, X_CACHE_HEADER, x_cache,
};
use sluis_core::http::Limits;
use sluis_core::http::server::{Request, serve, serve_requests, serve_tls, serve_with};
use sluis_core::http::tls::{ClientFiles, Refresh, TlsClient, TlsNote, TlsServer};
use sluis_core::oplog::{self, Layer, Level};
use sluis_core::protocol::LayerAddr;
use sluis_core::upstream::MIRROR_HEADER;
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
        // Layer 3 mints the request id; the layers behind it log the same one.
        let id = oplog::new_request_id();
        oplog::scoped(&id, || {
            // A stale path token (#496) is replaced before anything logs it.
            req.head = downstream.admit(req.head);
            let path = req.head.path.clone();
            let method = req.head.method.clone();
            let mut response = downstream.handle_request(req);
            if let Some(error) = response.header(STORE_ERROR_HEADER) {
                oplog::emit(
                    Level::Error,
                    Layer::Three,
                    "cache-write-failed",
                    &[("error", error.to_string())],
                );
            }
            // Internal to sluis: the package manager doesn't need it.
            let cache = x_cache(&response);
            response.headers.retain(|(k, _)| {
                !k.eq_ignore_ascii_case(STORE_ERROR_HEADER)
                    && !k.eq_ignore_ascii_case(MIRROR_HEADER)
            });
            if let Some(cache) = cache {
                response
                    .headers
                    .push((X_CACHE_HEADER.to_string(), cache.to_string()));
            }
            // A refusal says why on the same line (#224): a 502 or 503 alone
            // doesn't say which neighbour failed.
            let why = sluis_core::refusal::logged_reason(&response)
                .map(|reason| format!(": {reason}"))
                .unwrap_or_default();
            let source = match response.header(CACHE_HEADER) {
                Some("hit" | "offline") => "cache",
                Some(_) => "fetched",
                None => "none",
            };
            let registry =
                sluis_core::registry::Registry::from_path(&path).map_or("other", |(r, _)| r.name());
            sluis_core::metrics::inc(
                "sluis_requests_total",
                &[("layer", "3"), ("registry", registry)],
            );
            sluis_core::metrics::inc(
                "sluis_cache_total",
                &[("layer", "3"), ("registry", registry), ("source", source)],
            );
            let level = if response.status >= 500 {
                Level::Warn
            } else {
                Level::Info
            };
            oplog::emit(
                level,
                Layer::Three,
                "request",
                &[
                    ("method", method),
                    ("path", path),
                    ("status", response.status.to_string()),
                    ("source", source.to_string()),
                    ("cache", cache.unwrap_or("none").to_string()),
                    ("mode", mode.trim().trim_matches(['(', ')']).to_string()),
                    ("reason", why.trim_start_matches(": ").to_string()),
                ],
            );
            response
        })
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
/// both requiring the per-user token; or layer 2 over mTLS, with `tls`. The
/// book notes its decisions in `logs.decisions`; the gate records every
/// artifact it hands out, and to whom, in `logs.downloads` (ADR-0023).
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
    logs: &ServerLogs,
    blob_store: Option<&str>,
    released_blob_store: Option<&str>,
    scanner: Option<sluis_core::clamd::Clamd>,
    git_origin: Option<&str>,
) -> Result<
    (
        std::sync::Arc<sluis_core::book::Book>,
        sluis_core::web::Fetcher,
        sluis_core::web::registry_versions::Lister,
    ),
    String,
> {
    use sluis_core::gate::{Gate, INCIDENT_HEADER};
    use sluis_core::guard::Guard;
    use sluis_core::upstream::{REMOVED_HEADER, REMOVED_NEW_HEADER};
    let (book, mirror) = open_book(
        false,
        std::sync::Arc::clone(&logs.decisions),
        blob_store,
        released_blob_store,
    )?;
    let downloads = std::sync::Arc::clone(&logs.downloads);
    let decisions = std::sync::Arc::clone(&logs.decisions);
    let upstream = upstream
        .with_mirror(mirror)
        .with_policy(std::sync::Arc::clone(&policy))
        .with_go_index(
            sluis_core::dirs::state_dir()
                .map(|dir| dir.join("go-index"))
                .as_deref(),
        );
    let lister = sluis_core::web::registry_versions::Lister::new(upstream.clone());
    let guard = Guard::new(token.clone());
    let layer1_addr = local(&layer1)?;
    let layer1_guard = guard.clone();
    std::thread::spawn(move || {
        serve(layer1, limits, move |req| {
            let id = oplog::id_of(&req);
            oplog::scoped(&id, || match layer1_guard.check(&req, None) {
                Ok(()) => {
                    let path = req.path.clone();
                    let response = upstream.handle(req);
                    let status = response.status.to_string();
                    oplog::emit(
                        Level::Info,
                        Layer::One,
                        "fetch",
                        &[("path", path), ("status", status)],
                    );
                    if let Some(path) = response.header(REMOVED_NEW_HEADER) {
                        let status = response.header(REMOVED_HEADER).unwrap_or("404");
                        oplog::emit(
                            Level::Warn,
                            Layer::One,
                            "upstream-removed",
                            &[
                                ("path", path.to_string()),
                                ("status", status.to_string()),
                                ("note", "kept in the mirror, flagged for review".to_string()),
                            ],
                        );
                    }
                    response
                }
                Err(refusal) => refusal,
            })
        })
    });
    // Each layer waits longer than the one behind it, so a stalled registry's
    // refusal from layer 1 reaches the client instead of a layer-2 timeout.
    let gate = Gate::in_front_of(layer1_addr, limits.in_front(), std::sync::Arc::clone(&book))
        .with_token(token)
        .with_watched_policy(policy)
        .with_advisories(advisories)
        .with_downloads(std::sync::Arc::clone(&downloads))
        .with_git(
            {
                let mirror = sluis_core::gitmirror::GitMirror::new(book.root().join("git"));
                match &scanner {
                    Some(clamd) => mirror.with_scanner(clamd.clone()),
                    None => mirror,
                }
            },
            git_origin.unwrap_or("https://"),
        );
    let gate = match scanner {
        Some(scanner) => gate.with_scanner(scanner),
        None => gate,
    };
    let gate = std::sync::Arc::new(gate);
    let fetcher = sluis_core::web::Fetcher::new(std::sync::Arc::clone(&gate));
    std::thread::spawn(move || {
        serve_server_listener(layer2, limits, true, tls, guard, move |req| {
            let id = oplog::id_of(&req.head);
            oplog::scoped(&id, || {
                let path = req.head.path.clone();
                let is_head = req.head.method == "HEAD";
                let peer = req.peer.clone();
                let wanted = sluis_core::gitmirror::wanted_commits(&req.body);
                let response = gate.handle_request(req);
                if !is_head {
                    record_download(&downloads, &peer, &path, &response);
                    record_git(&decisions, &downloads, &peer, &path, &wanted, &response);
                }
                oplog::emit(
                    Level::Info,
                    Layer::Two,
                    "decision",
                    &[("path", path), ("status", response.status.to_string())],
                );
                if let Some(incident) = response.header(INCIDENT_HEADER) {
                    oplog::emit(
                        Level::Error,
                        Layer::Two,
                        "integrity-incident",
                        &[("detail", incident.to_string())],
                    );
                }
                response
            })
        })
    });
    Ok((book, fetcher, lister))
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
    sluis_core::http::server::serve_with(listener, limits, with_body, guarded);
}

/// Report a change to the server's TLS files, or a refused handshake.
#[mvl::partial]
#[mvl::effect(Console)]
fn note_tls(note: TlsNote) {
    match note {
        TlsNote::Files(Refresh::Unchanged) => {}
        TlsNote::Files(Refresh::Loaded) => {
            oplog::emit(Level::Info, Layer::Server, "tls-reloaded", &[])
        }
        TlsNote::Files(Refresh::Refused(why)) => oplog::emit(
            Level::Error,
            Layer::Server,
            "tls-change-refused",
            &[
                ("detail", why),
                ("note", "the configuration in force stays".to_string()),
            ],
        ),
        TlsNote::Handshake {
            peer,
            reason,
            left_out,
            client,
            enrolment_id,
        } => {
            // Behind the edge's NLB `peer` is the balancer's address: the
            // certificate, when the client got as far as presenting one, is
            // what names it (#472). A revoked one is logged as such here.
            let client = client.unwrap_or_default();
            oplog::emit(
                Level::Warn,
                Layer::Server,
                "tls-refused",
                &[
                    ("peer", peer),
                    ("reason", reason),
                    ("more-since-last-report", left_out.to_string()),
                    ("name", client.name.unwrap_or_default()),
                    ("cert-fingerprint", client.fingerprint),
                    (
                        "issuer-fingerprint",
                        client.issuer_fingerprint.unwrap_or_default(),
                    ),
                    ("enrolment-id", enrolment_id.unwrap_or_default()),
                ],
            )
        }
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

/// `--web HOST:PORT` on `sluis server` (#240, #451): the statistics page is
/// read-only and has no login of its own. It listens on loopback, or on a
/// private IPv4 address the edge's balancer reaches: the private network and
/// its security group decide who can get there. Never a public address.
#[mvl::total]
pub fn parse_web(value: &str) -> Result<(String, u16), String> {
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| format!("--web needs HOST:PORT, got {value}"))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| format!("invalid port in --web: {value}"))?;
    let private = host
        .parse::<std::net::Ipv4Addr>()
        .is_ok_and(|ip| ip.is_private());
    if !private && !["127.0.0.1", "localhost"].contains(&host) {
        return Err(format!(
            "--web listens on loopback or a private IPv4 address (10/8, 172.16/12, 192.168/16); got {value}"
        ));
    }
    Ok((host.to_string(), port))
}

/// `--web HOST:PORT` on `sluis dev` (#240): loopback only, as before.
#[mvl::total]
pub fn parse_dev_web(value: &str) -> Result<(String, u16), String> {
    parse_loopback("--web", value, "put a proxy in front for other access")
}

/// `--metrics HOST:PORT`: the scraper's listener, loopback only (#203).
#[mvl::total]
pub fn parse_metrics(value: &str) -> Result<(String, u16), String> {
    parse_loopback(
        "--metrics",
        value,
        "a scraper on this machine (Grafana Alloy) reads it",
    )
}

/// `--metrics VALUE` out of the arguments, and the arguments without it. The
/// value is checked later by [`parse_metrics`], where a failure can be
/// reported; a `--metrics` with no value is left for the caller's parser to
/// refuse.
#[mvl::total]
pub fn take_metrics(args: &[String]) -> (Option<String>, Vec<String>) {
    let at = args.iter().position(|a| a == "--metrics");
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

#[mvl::total]
fn parse_loopback(flag: &str, value: &str, advice: &str) -> Result<(String, u16), String> {
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| format!("{flag} needs HOST:PORT, got {value}"))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| format!("invalid port in {flag}: {value}"))?;
    if !["127.0.0.1", "localhost"].contains(&host) {
        return Err(format!(
            "{flag} listens on loopback only (127.0.0.1 or localhost); {advice}: {value}"
        ));
    }
    Ok((host.to_string(), port))
}

/// Serve `GET /metrics` on `listener` (loopback, read-only, no token: only a
/// process on this machine reaches it). `gauges` is read at each scrape.
#[mvl::partial]
pub fn spawn_metrics<G>(listener: TcpListener, gauges: G)
where
    G: Fn() -> Vec<sluis_core::metrics::Gauge> + Send + Sync + 'static,
{
    std::thread::spawn(move || {
        sluis_core::http::server::serve(listener, Limits::standard(), move |head| {
            sluis_core::metrics::handle(&head, &gauges)
        });
    });
}

/// Serve the statistics page on `listener`; with `sso`, only to a person who
/// signed in with Okta (#236), and otherwise to whoever reaches it (the
/// proxy in front is then the login). With `warn_open` (no sign-in, and not a
/// loopback dev server) every HTML screen carries a strip saying so. `trusted`
/// names the balancers whose `X-Forwarded-For` gives the client's address
/// (#451); that address goes to the security events only.
#[mvl::partial]
#[mvl::effect(Console, Fs, Clock)]
pub fn spawn_web(
    listener: TcpListener,
    sources: sluis_core::web::Sources,
    sso: Option<std::sync::Arc<sluis_core::sso::Sso<sluis_core::sso::Network>>>,
    warn_open: bool,
    trusted: sluis_core::forwarded::Trusted,
    enrollment: Option<sluis_core::web::EnrollAdmin>,
) {
    let served = sources.served.clone().filter(|_| sources.packages);
    let queries = sources.packages.then(|| {
        // Each table under its log's own name: the engine matches the SQL to it.
        let mut tables = Vec::new();
        if let Some(log) = &sources.served {
            tables.push((log.name().to_string(), std::sync::Arc::clone(log)));
        }
        tables.push((
            sources.decisions.name().to_string(),
            std::sync::Arc::clone(&sources.decisions),
        ));
        if let Some(log) = &sources.upstream {
            tables.push((log.name().to_string(), std::sync::Arc::clone(log)));
        }
        sluis_core::web::Queries::new(tables)
    });
    let details =
        (sources.packages && sources.served.is_some()).then(|| sluis_core::web::Details {
            book: std::sync::Arc::clone(&sources.book),
            decisions: std::sync::Arc::clone(&sources.decisions),
            lister: sources.lister.clone(),
        });
    // The admin screens show package names and the policy's reasons, so they
    // are served only behind sign-in (ADR-0027).
    let admin = (sso.is_some() && sources.packages).then(|| sluis_core::web::Admin {
        book: std::sync::Arc::clone(&sources.book),
        policy: std::sync::Arc::clone(&sources.policy),
        advisories: std::sync::Arc::clone(&sources.advisories),
        decisions: std::sync::Arc::clone(&sources.decisions),
        enrollment,
        secure: sso.as_ref().is_some_and(|s| s.config().secure()),
        scanner: sources.scanner.clone(),
        fetcher: sources.fetcher.clone(),
        git: Some(sluis_core::gitmirror::GitMirror::new(
            sources.book.root().join("git"),
        )),
    });
    let writer = admin.clone();
    let cache = sluis_core::web::cache_over(sources);
    let answer = move |req: sluis_core::http::request::RequestHead| {
        let response = sluis_core::web::handle_full(
            req,
            &cache,
            sluis_core::web::now(),
            served.as_deref(),
            queries.as_ref(),
            details.as_ref(),
            admin.as_ref(),
        );
        if warn_open {
            sluis_core::web::with_open_notice(response)
        } else {
            response
        }
    };
    std::thread::spawn(move || match sso {
        None => serve(listener, Limits::web(), answer),
        // The body is read for the admin forms; a POST elsewhere still gets 405.
        Some(sso) => serve_with(listener, Limits::web(), true, move |req: Request| {
            // The monitor can't sign in (#358): `/ready` needs the cached
            // reading, which the guard doesn't hold, so it is answered here,
            // before it, as `/health` is answered inside it.
            if sluis_core::web::is_ready_path(&req.head.path) {
                return answer(req.head.clone());
            }
            // The client's address (#451): the security stream only, never the app log.
            let client = sluis_core::forwarded::client_addr(
                req.peer.addr.map(|addr| addr.ip()),
                req.head.header("X-Forwarded-For"),
                &trusted,
            )
            .map_or_else(|| "unknown".to_string(), |ip| ip.to_string());
            let note = |why: &str| {
                oplog::emit_security(
                    Level::Warn,
                    Layer::Three,
                    "sso-refused",
                    &[("why", why.to_string()), ("ip", client.clone())],
                );
            };
            let now = sluis_core::web::now();
            let response = sluis_core::web::signin::guard(&sso, &req, now, &note, |r, who| {
                match (
                    &writer,
                    r.head.method.as_str(),
                    r.head.path.starts_with("/admin/"),
                ) {
                    (Some(admin), "POST", true) => {
                        let done = sluis_core::web::admin_write(admin, r, who, now);
                        // The path only: never the form or the query.
                        let path = r.head.path.split('?').next().unwrap_or_default();
                        let mut fields = vec![
                            ("who", who.to_string()),
                            ("ip", client.clone()),
                            ("path", path.to_string()),
                            ("status", done.status.to_string()),
                        ];
                        // A refusal says why in its plain-text body
                        // (`sluis: <why>`); an HTML page is not a reason.
                        if done.status >= 400 {
                            if let Some(why) =
                                String::from_utf8_lossy(&done.body).strip_prefix("sluis: ")
                            {
                                fields.push(("why", why.trim().to_string()));
                            }
                        }
                        oplog::emit_security(Level::Info, Layer::Three, "admin-write", &fields);
                        done
                    }
                    _ => answer(r.head.clone()),
                }
            });
            if let Some(event) = sluis_core::web::signin::audit_event(
                &req.head.method,
                &req.head.path,
                response.status,
            ) {
                oplog::emit_security(Level::Info, Layer::Three, event, &[]);
            }
            response
        }),
    });
}

/// Open the server's mirror and the book of records over it: the signing key
/// (created on first use), the `decisions` table, and every sidecar. A sidecar
/// that can't be trusted is reported (and logged), and its artifact stays
/// held (spec 002, Req 6).
#[mvl::partial]
#[mvl::effect(Console, Fs)]
pub fn open_book(
    admin: bool,
    decisions: std::sync::Arc<sluis_core::logs::Log>,
    blob_store: Option<&str>,
    released_blob_store: Option<&str>,
) -> Result<
    (
        std::sync::Arc<sluis_core::book::Book>,
        sluis_core::mirror::Mirror,
    ),
    String,
> {
    use sluis_core::book::Book;
    use sluis_core::keys::ServerKey;
    let root =
        dirs::data_dir().ok_or_else(|| "$HOME is not set; no place for the mirror".to_string())?;
    let opened_mirror = match blob_store {
        Some(location) => sluis_core::objstore::open(location)
            .and_then(|store| sluis_core::mirror::Mirror::open_with(root.clone(), store))
            .and_then(|mirror| match released_blob_store {
                Some(released) => {
                    sluis_core::objstore::open(released).map(|store| mirror.with_released(store))
                }
                None => Ok(mirror),
            }),
        None => sluis_core::mirror::Mirror::open(root.clone()),
    };
    let mirror =
        opened_mirror.map_err(|e| format!("cannot open the mirror at {}: {e}", root.display()))?;
    let key = ServerKey::load_or_create(&root.join("keys"))
        .map_err(|e| format!("cannot load the server key: {e}"))?;
    let opened = if admin {
        Book::open_for_admin(mirror.clone(), key, Some(decisions))
    } else {
        Book::open(mirror.clone(), key, Some(decisions))
    };
    let (book, incidents) = opened.map_err(|e| format!("cannot read the artifact records: {e}"))?;
    for incident in &incidents {
        oplog::emit(
            Level::Error,
            Layer::Server,
            "integrity-incident",
            &[
                ("record", incident.path.display().to_string()),
                ("detail", incident.what.to_string()),
                ("note", "its artifact stays held".to_string()),
            ],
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
        let mut failed_passes: u32 = 0;
        loop {
            let mut failed = false;
            for registry in Registry::ALL {
                let recent = db::fetched_at(advisories.root(), registry)
                    .and_then(|at| at.elapsed().ok())
                    .is_some_and(|age| age < interval);
                // A recent manifest over a missing or damaged archive is
                // fetched again, not kept until it ages out (#225).
                if recent {
                    match advisories.check(registry) {
                        Ok(()) => continue,
                        Err(e) => oplog::emit(
                            Level::Warn,
                            Layer::Server,
                            "advisories-unusable",
                            &[
                                ("registry", registry.name().to_string()),
                                ("error", format!("{e:?}")),
                                ("note", "fetching it again".to_string()),
                            ],
                        ),
                    }
                }
                match db::update(advisories.root(), registry, &bulk_endpoint()) {
                    Ok(report) => {
                        oplog::emit(
                            Level::Info,
                            Layer::Server,
                            "advisories-updated",
                            &[
                                ("registry", registry.name().to_string()),
                                ("advisories", report.advisories.to_string()),
                            ],
                        );
                        let scope: Option<Vec<(Registry, String)>> = report
                            .changed
                            .map(|names| names.into_iter().map(|n| (registry, n)).collect());
                        rescan(&book, &advisories, &policy.in_force(), scope.as_deref());
                    }
                    Err(e) => {
                        failed = true;
                        sluis_core::metrics::inc(
                            "sluis_advisory_update_failures_total",
                            &[("registry", registry.name())],
                        );
                        oplog::emit(
                            Level::Error,
                            Layer::Server,
                            "advisories-update-failed",
                            &[
                                ("registry", registry.name().to_string()),
                                ("error", format!("{e:?}")),
                                ("note", "the data in force stays".to_string()),
                            ],
                        );
                    }
                }
            }
            // A failed pass is tried again soon, not after a whole interval
            // (#448); registries that updated are skipped as recent.
            failed_passes = if failed {
                failed_passes.saturating_add(1)
            } else {
                0
            };
            std::thread::sleep(if failed {
                db::retry_delay(failed_passes, interval)
            } else {
                interval
            });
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
                oplog::emit(
                    Level::Warn,
                    Layer::Server,
                    "recalled",
                    &[("purl", purl.to_string()), ("reason", reason.to_string())],
                );
            }
            for purl in &report.lifted {
                oplog::emit(
                    Level::Info,
                    Layer::Server,
                    "released-again",
                    &[
                        ("purl", purl.to_string()),
                        ("reason", "its advisory no longer applies".to_string()),
                    ],
                );
            }
            for (purl, why) in &report.unchecked {
                oplog::emit(
                    Level::Warn,
                    Layer::Server,
                    "rescan-unchecked",
                    &[("purl", purl.to_string()), ("reason", why.to_string())],
                );
            }
            oplog::emit(
                Level::Info,
                Layer::Server,
                "rescan",
                &[
                    ("checked", report.checked.to_string()),
                    ("recalled", report.recalled.len().to_string()),
                    ("released-again", report.lifted.len().to_string()),
                ],
            );
            Some(report)
        }
        Err(e) => {
            oplog::emit(
                Level::Error,
                Layer::Server,
                "rescan-failed",
                &[("error", e.to_string())],
            );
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
                        oplog::emit(
                            Level::Error,
                            Layer::Server,
                            "integrity-incident",
                            &[("purl", purl.to_string()), ("detail", reason.to_string())],
                        );
                    }
                    oplog::emit(
                        Level::Info,
                        Layer::Server,
                        "reverification",
                        &[
                            ("checked", report.checked.to_string()),
                            ("failed", report.failed.len().to_string()),
                        ],
                    );
                }
                Err(e) => oplog::emit(
                    Level::Error,
                    Layer::Server,
                    "reverification-failed",
                    &[("error", e.to_string())],
                ),
            }
        }
    });
}

/// Open one of the log tables (ADR-0023) under `$XDG_STATE_HOME/sluis/log`,
/// or in `log-store` when the configuration names one, keeping
/// `log-retention-days`; and start its maintenance (flush to Parquet,
/// compaction, retention) in a thread of its own. If another process holds
/// the table, events go to its spool, which that process moves in.
#[mvl::partial]
#[mvl::effect(Fs, Clock, Net)]
pub fn open_log(
    name: &str,
    policy: sluis_core::logs::SyncPolicy,
    config: &sluis_core::serverconfig::ServerConfig,
) -> Result<std::sync::Arc<sluis_core::logs::Log>, String> {
    use sluis_core::logs::Log;
    let dir =
        dirs::log_dir().ok_or_else(|| "$HOME is not set; no place for the logs".to_string())?;
    let log = Log::open_in(
        &dir,
        name,
        policy,
        config.log_store.as_deref(),
        Some(config.log_retention_days),
    )
    .map_err(|e| format!("cannot open the {name} log in {}: {e}", dir.display()))?;
    let log = std::sync::Arc::new(log);
    Log::spawn_maintenance(std::sync::Arc::clone(&log));
    Ok(log)
}

/// The server's own log tables: the book's decisions, and what the gate
/// handed out to whom.
pub struct ServerLogs {
    pub decisions: std::sync::Arc<sluis_core::logs::Log>,
    pub downloads: std::sync::Arc<sluis_core::logs::Log>,
}

impl ServerLogs {
    /// Open both, as [`open_log`] does.
    #[mvl::partial]
    #[mvl::effect(Fs, Clock, Net)]
    pub fn open(config: &sluis_core::serverconfig::ServerConfig) -> Result<ServerLogs, String> {
        use sluis_core::logs::SyncPolicy;
        Ok(ServerLogs {
            decisions: open_log("decisions", SyncPolicy::Every, config)?,
            downloads: open_log("downloads", SyncPolicy::Every, config)?,
        })
    }
}

/// Note in `downloads` an artifact the gate answered `200` for: who it went
/// to (`peer`), and what, by the hash of the bytes handed out.
#[mvl::partial]
#[mvl::effect(Fs)]
fn record_download(
    downloads: &sluis_core::logs::Log,
    peer: &sluis_core::http::server::Peer,
    path: &str,
    response: &sluis_core::http::response::Response,
) {
    use sluis_core::references::{artifact_id, artifact_key};
    if response.status != 200 {
        return;
    }
    let Some((registry, rest)) = sluis_core::registry::Registry::from_path(path) else {
        return;
    };
    let Some(id) = artifact_key(registry, rest).and_then(|key| artifact_id(&key)) else {
        return;
    };
    let hash = sluis_core::hash::Sha256::of(&response.body);
    sluis_core::servedlog::record_download(downloads, peer, &id, &hash);
}

/// Note a git request in `decisions`, and in `downloads` the commits a `200`
/// fetch handed out (ADR-0032). The pack's hash stands for each commit it
/// was asked for.
#[mvl::partial]
#[mvl::effect(Fs)]
fn record_git(
    decisions: &sluis_core::logs::Log,
    downloads: &sluis_core::logs::Log,
    peer: &sluis_core::http::server::Peer,
    path: &str,
    wanted: &[String],
    response: &sluis_core::http::response::Response,
) {
    use sluis_core::gitmirror::{GitCall, hands_out_pack, purl, route};
    let Some((repo, call)) = route(path) else {
        return;
    };
    let (call_name, commits) = match call {
        GitCall::Advertise => ("advertise", &[][..]),
        GitCall::UploadPack => ("fetch", wanted),
    };
    let verdict = match response.status {
        200 => "served",
        403 => "refused",
        _ => "error",
    };
    let named = format!("{}/{}/{}", repo.host, repo.owner, repo.repo);
    sluis_core::servedlog::record_git_decision(
        decisions,
        peer,
        &named,
        call_name,
        verdict,
        response.status,
        commits,
    );
    if hands_out_pack(response.status, call) {
        let hash = sluis_core::hash::Sha256::of(&response.body);
        for commit in commits {
            sluis_core::servedlog::record_download_of(downloads, peer, &purl(&repo, commit), &hash);
        }
    }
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
/// under `$XDG_STATE_HOME/sluis` (or in memory only, for `--no-cache`), with
/// `key` pinned when given. In memory it still starts from the `server.pub`
/// an enrollment pinned (#337): reading it writes nothing.
#[mvl::partial]
#[mvl::effect(Fs, Clock)]
pub fn open_follower(
    key: Option<String>,
    max_age: i64,
    in_memory: bool,
) -> Result<std::sync::Arc<sluis_core::snapshot::Follower>, String> {
    if in_memory {
        let key =
            key.or_else(|| dirs::state_dir().and_then(|d| sluis_core::snapshot::pinned_key(&d)));
        return Ok(std::sync::Arc::new(
            sluis_core::snapshot::Follower::in_memory(key, sluis_core::clock::now_unix)
                .with_max_age(max_age),
        ));
    }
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
/// offline (the `served` table) against it (the retro-check).
#[mvl::partial]
#[mvl::effect(Console, Net, Fs)]
pub fn spawn_snapshot_follower(
    follower: std::sync::Arc<sluis_core::snapshot::Follower>,
    gate: LayerAddr,
    tls: Option<TlsClient>,
    token: String,
    interval: std::time::Duration,
    served: Option<std::sync::Arc<sluis_core::logs::Log>>,
    purger: Option<sluis_core::downstream::Purger>,
) {
    std::thread::spawn(move || {
        let mut complaint: Option<String> = None;
        let mut reported: std::collections::HashSet<String> = std::collections::HashSet::new();
        // What the snapshot held from before this start withdraws is
        // deleted too, not only what a new one does.
        purge(purger.as_ref());
        loop {
            match follow_once(&follower, &gate, tls.as_ref(), &token) {
                Ok(Some(snapshot)) => {
                    oplog::emit(
                        Level::Info,
                        Layer::Three,
                        "snapshot",
                        &[
                            ("sequence", snapshot.sequence.to_string()),
                            ("withdrawn", snapshot.withdrawn.len().to_string()),
                        ],
                    );
                    purge(purger.as_ref());
                    let checked = served
                        .as_deref()
                        .map(|log| retro_check(log, &snapshot))
                        .unwrap_or_default();
                    for line in checked {
                        if reported.insert(line.clone()) {
                            oplog::emit(
                                Level::Warn,
                                Layer::Three,
                                "retro-check",
                                &[("detail", line)],
                            );
                        }
                    }
                    complaint = None;
                }
                Ok(None) => complaint = None,
                Err(why) => {
                    if complaint.as_ref() != Some(&why) {
                        oplog::emit(
                            Level::Warn,
                            Layer::Three,
                            "snapshot-failed",
                            &[("reason", why.clone())],
                        );
                        complaint = Some(why);
                    }
                }
            }
            std::thread::sleep(interval);
        }
    });
}

/// Delete what the snapshot in force withdraws from the store (#260), and
/// say what went.
#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn purge(purger: Option<&sluis_core::downstream::Purger>) {
    for purl in purger
        .map(sluis_core::downstream::Purger::run)
        .unwrap_or_default()
    {
        oplog::emit(Level::Info, Layer::Three, "purged", &[("purl", purl)]);
    }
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

/// What the `served` table says was served offline and `snapshot` now
/// withdraws: one line each.
#[mvl::partial]
#[mvl::effect(Fs)]
fn retro_check(
    served: &sluis_core::logs::Log,
    snapshot: &sluis_core::snapshot::Snapshot,
) -> Vec<String> {
    served
        .lines(0)
        .unwrap_or_default()
        .iter()
        .filter_map(|doc| {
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

#[cfg(test)]
mod web_address_tests {
    use super::*;

    #[test]
    #[mvl::partial]
    fn server_web_accepts_loopback_and_private_ipv4() {
        assert!(parse_web("127.0.0.1:7274").is_ok());
        assert!(parse_web("localhost:7274").is_ok());
        assert!(parse_web("10.20.0.5:7274").is_ok());
        assert!(parse_web("172.16.0.1:7274").is_ok());
        assert!(parse_web("192.168.1.9:7274").is_ok());
    }

    #[test]
    #[mvl::partial]
    fn server_web_refuses_public_and_unspecified_addresses() {
        assert!(parse_web("0.0.0.0:7274").is_err());
        assert!(parse_web("203.0.113.9:7274").is_err());
        assert!(parse_web("172.32.0.1:7274").is_err());
        assert!(parse_web("sluis.internal:7274").is_err());
        assert!(parse_web("10.20.0.5").is_err());
    }

    #[test]
    #[mvl::partial]
    fn dev_web_stays_loopback_only() {
        assert!(parse_dev_web("127.0.0.1:7275").is_ok());
        assert!(parse_dev_web("10.20.0.5:7275").is_err());
    }

    // MC/DC vectors for `!private && !["127.0.0.1", "localhost"].contains(&host)`
    // (ADR-0011): v1 is the refusal, v2 flips `private`, v3 flips the named host.

    #[test]
    #[mvl::partial]
    #[allow(
        non_snake_case,
        reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
    )]
    fn mcdc__cli_layers_parse_web_308b762b__v1_public_and_unnamed() {
        assert!(parse_web("203.0.113.9:7274").is_err());
    }

    #[test]
    #[mvl::partial]
    #[allow(
        non_snake_case,
        reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
    )]
    fn mcdc__cli_layers_parse_web_308b762b__v2_private_address() {
        assert!(parse_web("10.20.0.5:7274").is_ok());
    }

    #[test]
    #[mvl::partial]
    #[allow(
        non_snake_case,
        reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
    )]
    fn mcdc__cli_layers_parse_web_308b762b__v3_named_loopback() {
        assert!(parse_web("127.0.0.1:7274").is_ok());
    }
}
