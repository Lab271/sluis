//! Layer 1, upstream (ADR-0003): the only layer that talks to the outside
//! world. In MVP 1 it forwards a registry path to that registry's origin; the
//! registry-specific mapping arrives with the adapters (E1-S4, E1-S5), and
//! the mirror, retention and kill switch in E3 and E4.
//!
//! The kill switch (spec 002, Req 8) cuts a registry's public upstream, a
//! host or a jurisdiction: nothing is fetched from it, what the mirror kept
//! keeps answering, and anything else is refused with a body naming the cut.
//! It is the deliberate form of an origin that is down.
//!
//! A name in an internal namespace of the policy (spec 002, Req 20) is
//! fetched from that internal registry only: never from the public one, not
//! even when the internal registry doesn't have it or is down, and never
//! from a copy the mirror kept from another origin.

use crate::hash::Sha256;
use crate::http::Limits;
use crate::http::client::FetchError;
use crate::http::client::Pool;
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::http::tls::TlsClient;
use crate::inflate::{InflateError, gunzip};
use crate::json::Value;
use crate::logs::Log;
use crate::mirror::{Entry, Kind, Mirror};
use crate::policy::origin_key;
use crate::policy::watch::Watched;
use crate::protocol::{
    PROTOCOL_HEADER, PROTOCOL_VERSION, check_version_as, pass_back, registry_headers, require_get,
};
use crate::refusal::{Reason, Refusal};
use crate::registry::Registry;
use crate::registry::cargo;
use crate::registry::go;
use crate::registry::go::index::{self, Index as GoIndex, Published};
use crate::registry::go::sumdb::{self, Verifier};
use crate::registry::npm;
use crate::registry::pypi;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long an origin that timed out or refused connections is left alone
/// before the next request tries it again.
const DOWN_FOR: Duration = Duration::from_secs(30);

/// Consecutive failures of other kinds (a reset, a `5xx`) that also mark an
/// origin down.
const FAILURES_UNTIL_DOWN: u32 = 3;

/// How long a metadata copy confirmed against the origin counts as current.
const METADATA_TTL: Duration = Duration::from_secs(30);

/// What layer 1 remembers about one origin.
#[derive(Debug, Default, Clone, Copy)]
struct Health {
    failures: u32,
    down_until: Option<Instant>,
}

/// The header on a response from layer 1 that says how the mirror answered:
/// `miss` (fetched now), `hit` (kept earlier), `revalidated` (upstream said
/// nothing changed), `stale` (upstream failed; the kept copy is served) or
/// `removed` (upstream stopped serving it; the kept copy is served). Never
/// forwarded to a package manager.
pub const MIRROR_HEADER: &str = "Sluis-Mirror";

/// The header on a response from layer 1 that names the URL the bytes came
/// from, for the artifact's record. Never forwarded to a package manager.
pub const UPSTREAM_URL_HEADER: &str = "Sluis-Upstream-Url";

/// The header on a response served from the mirror after upstream stopped
/// serving the path: the status upstream answered with. Layer 1's log flags
/// it for review (spec 002, Req 7).
pub const REMOVED_HEADER: &str = "Sluis-Upstream-Removed";

/// The header on a Go `.info` or `@latest` response from layer 1: when the
/// version was first served, in unix seconds, if the Go index says. Never
/// forwarded to a package manager.
pub const PUBLISHED_HEADER: &str = "Sluis-Published";

/// The header on a response from layer 1 that is the first news of an
/// upstream removal (not a repeat), so the server logs it once.
pub const REMOVED_NEW_HEADER: &str = "Sluis-Upstream-Removed-New";

/// Where a registry is fetched from: `https://index.crates.io`, or a plain
/// `http://` origin for tests and internal registries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// Whether to use TLS.
    pub tls: bool,
    /// Host name.
    pub host: String,
    /// TCP port.
    pub port: u16,
}

impl Origin {
    /// Parse `https://host[:port]` or `http://host[:port]`, without a path.
    #[mvl::total]
    pub fn parse(url: &str) -> Result<Origin, String> {
        let (tls, rest, default_port) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest, 443)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest, 80)
        } else {
            return Err(format!("origin must start with https:// or http://: {url}"));
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.is_empty() || rest.contains('/') {
            return Err(format!(
                "origin must be scheme://host[:port] without a path: {url}"
            ));
        }
        let (host, port) = if let Some(bracketed) = rest.strip_prefix('[') {
            let (host, after) = bracketed
                .split_once(']')
                .ok_or_else(|| format!("unterminated IPv6 literal in origin: {url}"))?;
            let port = match after.strip_prefix(':') {
                Some(port) => port
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port in origin: {url}"))?,
                None if after.is_empty() => default_port,
                None => return Err(format!("invalid origin: {url}")),
            };
            (host, port)
        } else {
            match rest.rsplit_once(':') {
                Some((host, port)) => (
                    host,
                    port.parse::<u16>()
                        .map_err(|_| format!("invalid port in origin: {url}"))?,
                ),
                None => (rest, default_port),
            }
        };
        if host.is_empty() {
            return Err(format!("origin without a host: {url}"));
        }
        Ok(Origin {
            tls,
            host: host.to_string(),
            port,
        })
    }

    /// The public origin of each registry.
    #[mvl::total]
    pub fn default_for(registry: Registry) -> Origin {
        let host = match registry {
            Registry::Cargo => "index.crates.io",
            Registry::Npm => "registry.npmjs.org",
            Registry::Pypi => pypi::INDEX_HOST,
            Registry::Go => go::PROXY_HOST,
        };
        Origin {
            tls: true,
            host: host.to_string(),
            port: 443,
        }
    }

    /// The origin as a URL, for logs and messages.
    #[mvl::total]
    pub fn url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        if self.host.contains(':') {
            format!("{scheme}://[{}]:{}", self.host, self.port)
        } else {
            format!("{scheme}://{}:{}", self.host, self.port)
        }
    }
}

/// Layer 1.
#[derive(Clone)]
pub struct Upstream {
    origins: Vec<(Registry, Origin)>,
    tls: TlsClient,
    limits: Limits,
    /// The protocol version this layer speaks.
    protocol: u32,
    /// Keep-alive connections to the origins (spike 001, finding 9).
    pool: Pool,
    /// What has been fetched, kept for the next request (E3-S4).
    mirror: Option<Mirror>,
    /// Which origins are known to be down, by URL: a silent one costs the
    /// connect timeout on every request otherwise, even when a kept copy
    /// could answer at once.
    health: Arc<Mutex<HashMap<String, Health>>>,
    /// How long a down origin is left alone.
    down_for: Duration,
    /// When each metadata copy was last confirmed against the origin (a `200`
    /// or a `304`), and for how long that counts as current.
    confirmed: Arc<Mutex<HashMap<String, Instant>>>,
    metadata_ttl: Duration,
    /// The `upstream` log table: one event per fetch from a registry (E3-S8).
    log: Option<Arc<Log>>,
    /// One fetch per artifact at a time: the second request waits for the
    /// first and finds it in the mirror.
    inflight: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    /// The policy, for its internal namespaces.
    policy: Option<Arc<Watched>>,
    /// Metadata paths a public registry answered 404 for, and when: answered
    /// 404 again for [`NOT_FOUND_TTL`] without asking (spike 005, P15).
    not_found: Arc<Mutex<HashMap<String, Instant>>>,
    /// Checks Go's checksum database lookups (ADR-0015, decision 3).
    sumdb: Verifier,
    /// When each Go version was first served (ADR-0016); none until
    /// [`Upstream::with_go_index`].
    go_index: Option<GoIndex>,
    /// When the Go index was last brought up to date for a miss.
    go_refreshed: Arc<Mutex<Option<Instant>>>,
    /// Whether the thread that follows the Go index has been started: by the
    /// first Go request, so a machine that never uses Go never reads the feed.
    go_following: Arc<std::sync::atomic::AtomicBool>,
    /// How far behind the feed that thread is, for the readiness answer.
    go_follow: Arc<index::Follow>,
}

/// How long a miss in the Go index trusts the last time it was brought up to
/// date.
const GO_INDEX_REFRESH: Duration = Duration::from_secs(10);
/// How often the thread that follows the Go index reads the feed.
const GO_INDEX_POLL: Duration = Duration::from_secs(30);
/// How many entries a page of the feed holds at most.
const GO_INDEX_PAGE: usize = 2000;

/// How long a public registry's "no such package" is believed.
pub const NOT_FOUND_TTL: Duration = Duration::from_secs(30);

impl Upstream {
    /// Layer 1 with every registry at its public origin.
    #[mvl::total]
    pub fn public(tls: TlsClient, limits: Limits) -> Upstream {
        let origins = Registry::ALL
            .iter()
            .map(|r| (*r, Origin::default_for(*r)))
            .collect();
        Upstream {
            origins,
            tls,
            limits,
            protocol: PROTOCOL_VERSION,
            pool: Pool::empty(),
            mirror: None,
            log: None,
            health: Arc::new(Mutex::new(HashMap::new())),
            down_for: DOWN_FOR,
            confirmed: Arc::new(Mutex::new(HashMap::new())),
            metadata_ttl: METADATA_TTL,
            inflight: Arc::new(Mutex::new(HashMap::new())),
            policy: None,
            not_found: Arc::default(),
            sumdb: Verifier::go(),
            go_index: None,
            go_refreshed: Arc::default(),
            go_following: Arc::default(),
            go_follow: Arc::default(),
        }
    }

    /// The same layer, trusting the checksum database that signs with `key`
    /// (in Go's verifier-key syntax) in place of Go's: for a test server.
    #[mvl::total]
    pub fn with_sumdb_key(self, key: &str) -> Result<Upstream, String> {
        let sumdb =
            Verifier::new(key).ok_or_else(|| format!("not a checksum database key: {key}"))?;
        Ok(Upstream { sumdb, ..self })
    }

    /// The same layer, routing the internal namespaces of `policy` to their
    /// internal registries.
    #[mvl::total]
    pub fn with_policy(self, policy: Arc<Watched>) -> Upstream {
        Upstream {
            policy: Some(policy),
            ..self
        }
    }

    /// The internal registry that owns the package `rest` is about, if any:
    /// its origin, or the refusal for one the policy names but that can't be
    /// used.
    #[mvl::partial]
    fn internal_origin(&self, registry: Registry, rest: &str) -> Result<Option<Origin>, Response> {
        let Some(policy) = &self.policy else {
            return Ok(None);
        };
        let Some(package) = crate::references::package_name(registry, rest) else {
            return Ok(None);
        };
        // The gate in front has read the file for this request.
        let policy = policy.in_force();
        let Some(internal) = policy.internal_for(registry, &package) else {
            return Ok(None);
        };
        Origin::parse(&internal.origin).map(Some).map_err(|e| {
            internal_error(
                registry,
                &format!("the internal registry for {}: {e}", internal.namespace),
            )
        })
    }

    /// The same layer, keeping what it fetches in `mirror`.
    #[mvl::total]
    pub fn with_mirror(self, mirror: Mirror) -> Upstream {
        Upstream {
            mirror: Some(mirror),
            ..self
        }
    }

    /// The log every fetch from a registry is written to, if there is one.
    #[mvl::total]
    pub fn log(&self) -> Option<&Arc<Log>> {
        self.log.as_ref()
    }

    /// How far behind the Go feed the index is, shared with this layer's
    /// clones: the readiness answer reads it (#358).
    #[mvl::total]
    pub fn go_follow(&self) -> Arc<index::Follow> {
        Arc::clone(&self.go_follow)
    }

    /// The same layer, logging every fetch from a registry to `log`.
    #[mvl::total]
    pub fn with_log(self, log: Arc<Log>) -> Upstream {
        Upstream {
            log: Some(log),
            ..self
        }
    }

    /// The same layer, treating metadata confirmed against the origin within
    /// `ttl` as current: no request to the origin (0: revalidate every
    /// time). What is served downward is still built from the released set
    /// at serve time, so a recall doesn't wait for the TTL.
    #[mvl::total]
    pub fn with_metadata_ttl(self, ttl: Duration) -> Upstream {
        Upstream {
            metadata_ttl: ttl,
            ..self
        }
    }

    /// The same layer, leaving a down origin alone for `down_for`: for tests.
    #[mvl::total]
    pub fn with_down_for(self, down_for: Duration) -> Upstream {
        Upstream { down_for, ..self }
    }

    /// How many connections to origins this layer has opened.
    #[mvl::total]
    pub fn connections_opened(&self) -> usize {
        self.pool.opened()
    }

    /// The same layer, speaking another protocol version: for testing how
    /// adjacent versions work together (E3-S2).
    #[mvl::total]
    pub fn with_protocol_version(self, protocol: u32) -> Upstream {
        Upstream { protocol, ..self }
    }

    /// Point one registry at another origin.
    #[mvl::total]
    pub fn with_origin(mut self, registry: Registry, origin: Origin) -> Upstream {
        self.origins.retain(|(r, _)| *r != registry);
        self.origins.push((registry, origin));
        self
    }

    /// The origin a registry is fetched from.
    #[mvl::total]
    pub fn origin(&self, registry: Registry) -> Origin {
        self.origins
            .iter()
            .find(|(r, _)| *r == registry)
            .map(|(_, o)| o.clone())
            .unwrap_or_else(|| Origin::default_for(registry))
    }

    /// Where crate files are fetched from: static.crates.io, unless cargo was
    /// pointed at another origin, which then serves downloads as well as the
    /// index (a test server, or an internal registry).
    #[mvl::total]
    fn cargo_download_origin(&self) -> Origin {
        let origin = self.origin(Registry::Cargo);
        if origin == Origin::default_for(Registry::Cargo) {
            Origin {
                tls: true,
                host: cargo::DOWNLOAD_HOST.to_string(),
                port: 443,
            }
        } else {
            origin
        }
    }

    /// Where PyPI files are fetched from: files.pythonhosted.org, unless pypi
    /// was pointed at another origin, which then serves files as well as the
    /// pages (a test server, or an internal index).
    #[mvl::total]
    fn pypi_files_origin(&self) -> Origin {
        let origin = self.origin(Registry::Pypi);
        if origin == Origin::default_for(Registry::Pypi) {
            Origin {
                tls: true,
                host: pypi::FILES_HOST.to_string(),
                port: 443,
            }
        } else {
            origin
        }
    }

    /// Answer a request from layer 2.
    #[mvl::partial]
    pub fn handle(&self, request: RequestHead) -> Response {
        if let Err(refusal) =
            require_get(&request).and_then(|()| check_version_as(&request, self.protocol))
        {
            return refusal;
        }
        let Some((registry, rest)) = Registry::from_path(&request.path) else {
            return Refusal::not_found("sluis upstream: not a registry path\n".to_string())
                .into_response();
        };
        // An internal registry serves its names' metadata and artifacts both.
        let internal = match self.internal_origin(registry, rest) {
            Ok(internal) => internal,
            Err(refusal) => return refusal,
        };
        let metadata_origin = internal.clone().unwrap_or_else(|| self.origin(registry));
        match registry {
            Registry::Cargo => match cargo::route(rest) {
                Some(cargo::Route::Index(path)) => {
                    self.fetch_from(registry, Kind::Metadata, &metadata_origin, &path, &request)
                }
                Some(cargo::Route::Download(path)) => self.fetch_from(
                    registry,
                    Kind::Artifact,
                    &internal.unwrap_or_else(|| self.cargo_download_origin()),
                    &path,
                    &request,
                ),
                // `config.json` is answered by the downstream layer, which
                // knows its own address; it never reaches layer 1.
                Some(cargo::Route::Config) | None => {
                    Refusal::not_found("sluis upstream: not a cargo path\n".to_string())
                        .into_response_for(Some(registry))
                }
            },
            Registry::Npm => match npm::route(rest) {
                Some(npm::Route::Packument(path)) => {
                    self.fetch_from(registry, Kind::Metadata, &metadata_origin, &path, &request)
                }
                Some(npm::Route::Tarball(path)) => {
                    self.fetch_from(registry, Kind::Artifact, &metadata_origin, &path, &request)
                }
                None => Refusal::not_found("sluis upstream: not an npm path\n".to_string())
                    .into_response_for(Some(registry)),
            },
            Registry::Pypi => match pypi::route(rest) {
                // Always the JSON page, whatever the client asked for: it is
                // the only one sluis parses and rewrites, and one
                // representation keeps one mirror copy (spike 004, finding 2).
                Some(pypi::Route::Page(path)) => self.fetch_from(
                    registry,
                    Kind::Metadata,
                    &metadata_origin,
                    &path,
                    &asking_for(request, pypi::PAGE_TYPE),
                ),
                Some(pypi::Route::File(path)) => self.fetch_from(
                    registry,
                    Kind::Artifact,
                    &internal.unwrap_or_else(|| self.pypi_files_origin()),
                    &path,
                    &request,
                ),
                // An index that serves its own files: an internal one, or a
                // pypi origin that is not pypi.org. pypi.org's files are on
                // files.pythonhosted.org, never at a path a page chose.
                Some(pypi::Route::OriginFile(path)) => {
                    let own = internal.or_else(|| {
                        let origin = self.origin(Registry::Pypi);
                        (origin != Origin::default_for(Registry::Pypi)).then_some(origin)
                    });
                    match own {
                        Some(origin) => {
                            self.fetch_from(registry, Kind::Artifact, &origin, &path, &request)
                        }
                        None => Refusal::not_found(
                            "sluis upstream: pypi.org's files are not served from a path of its own\n"
                                .to_string(),
                        )
                        .into_response_for(Some(registry)),
                    }
                }
                None => Refusal::not_found("sluis upstream: not a PyPI path\n".to_string())
                    .into_response_for(Some(registry)),
            },
            Registry::Go => match go::route(rest) {
                Some(go::Route::Sumdb(route)) => self.sumdb(&request, &route),
                Some(route) => {
                    // The `.mod` and `.zip` are the verified artifacts; the
                    // rest is metadata. The upstream path is rebuilt in its
                    // canonical form from the parsed parts.
                    let kind = match route {
                        go::Route::Mod(_, _) | go::Route::Zip(_, _) => Kind::Artifact,
                        go::Route::List(_)
                        | go::Route::Latest(_)
                        | go::Route::Info(_, _)
                        | go::Route::Sumdb(_) => Kind::Metadata,
                    };
                    let response = self.fetch_from(
                        registry,
                        kind,
                        &metadata_origin,
                        &go::upstream_path(&route),
                        &request,
                    );
                    match (kind, response.status) {
                        (Kind::Metadata, 200) => self.go_stamped(&route, response),
                        _ => response,
                    }
                }
                None => Refusal::not_found("sluis upstream: not a Go path\n".to_string())
                    .into_response_for(Some(registry)),
            },
        }
    }

    /// The same layer, keeping when each Go version was first served in the
    /// table at `file` (or in memory), for the delay rule (ADR-0016).
    #[mvl::partial]
    pub fn with_go_index(self, file: Option<&std::path::Path>) -> Upstream {
        Upstream {
            go_index: Some(GoIndex::open(file)),
            ..self
        }
    }

    /// Follow the Go index in a thread of its own, for the life of the
    /// process: backfilled once, then read every 30 s. Started once, by the
    /// first Go request; does nothing without [`Upstream::with_go_index`].
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn follow_go_index(&self) {
        let started = self
            .go_following
            .swap(true, std::sync::atomic::Ordering::SeqCst);
        if [self.go_index.is_none(), started].contains(&true) {
            return;
        }
        let layer = self.clone();
        self.go_follow.started_at(crate::clock::now_unix());
        std::thread::spawn(move || {
            let mut pruned = Instant::now();
            loop {
                layer.read_go_index();
                if pruned.elapsed() > Duration::from_secs(6 * 3600) {
                    layer.prune_go_index();
                    pruned = Instant::now();
                }
                std::thread::sleep(GO_INDEX_POLL);
            }
        });
    }

    /// The days the delay needs the Go index to cover: none without a delay.
    #[mvl::total]
    fn go_window_start(&self) -> Option<i64> {
        let days = self
            .policy
            .as_ref()
            .map_or(crate::policy::Policy::default().delay_days, |p| {
                p.in_force().delay_days
            });
        (days > 0).then(|| {
            crate::clock::now_unix()
                .saturating_sub(i64::from(days.saturating_add(1)).saturating_mul(86_400))
        })
    }

    #[mvl::partial]
    fn prune_go_index(&self) {
        if let (Some(index), Some(start)) = (&self.go_index, self.go_window_start()) {
            index.prune(start);
        }
    }

    /// Read the feed up to the present: pages from the last entry read (or
    /// the start of the window), until one is short, which says the table
    /// is complete from the start of the window.
    #[mvl::partial]
    fn read_go_index(&self) {
        let (Some(index), Some(start)) = (&self.go_index, self.go_window_start()) else {
            // No delay, so nothing to follow and nothing to be behind on.
            self.go_follow.caught_up_at(crate::clock::now_unix());
            return;
        };
        let origin = self.go_index_origin();
        loop {
            let since = index.next_since(start);
            let path = format!(
                "/index?since={}&limit={GO_INDEX_PAGE}",
                crate::time::format_rfc3339(since)
            );
            let Ok(response) = self.fetch_raw(Registry::Go, &origin, &path, &[], false) else {
                return;
            };
            let entries = match (response.status, index::parse_page(&response.body)) {
                (200, Some(entries)) => entries,
                _ => return,
            };
            index.absorb(&entries);
            if entries.len() < GO_INDEX_PAGE {
                index.mark_covered(start);
                self.go_follow.caught_up_at(crate::clock::now_unix());
                return;
            }
            // A page that moved nothing would be read forever.
            if index.next_since(start) <= since {
                return;
            }
        }
    }

    /// Where the Go index is read from: index.golang.org, unless go was
    /// pointed at another origin (a test server).
    #[mvl::total]
    fn go_index_origin(&self) -> Origin {
        let origin = self.origin(Registry::Go);
        if origin == Origin::default_for(Registry::Go) {
            Origin {
                tls: true,
                host: "index.golang.org".to_string(),
                port: 443,
            }
        } else {
            origin
        }
    }

    /// When `version` of `module` was first served, in unix seconds, as far as
    /// the Go index tells: its time, or a time it is before. A version the
    /// table doesn't hold gets one catch-up read first, since it may have been
    /// first served a moment ago.
    #[mvl::partial]
    fn go_published(&self, module: &str, version: &str) -> Option<i64> {
        let index = self.go_index.as_ref()?;
        self.go_window_start()?;
        let mut found = index.published(module, version);
        let due = match found {
            Published::Before(_) => self.go_refresh_due(),
            Published::At(_) | Published::Unknown => false,
        };
        if due {
            self.read_go_index();
            found = index.published(module, version);
        }
        match found {
            Published::At(at) | Published::Before(at) => Some(at),
            Published::Unknown => None,
        }
    }

    /// Whether the Go index may be read again for a miss: not more than every
    /// ten seconds.
    #[mvl::total]
    fn go_refresh_due(&self) -> bool {
        let Ok(mut last) = self.go_refreshed.lock() else {
            return false;
        };
        let due = last.is_none_or(|at| at.elapsed() >= GO_INDEX_REFRESH);
        if due {
            *last = Some(Instant::now());
        }
        due
    }

    /// `response` (a 200 for Go's `list`, `.info` or `@latest`) with what the
    /// Go index says of when it was first served: the `list` with the time
    /// after each version, and `Sluis-Published` on the others (ADR-0016,
    /// decision 5).
    #[mvl::partial]
    fn go_stamped(&self, route: &go::Route, mut response: Response) -> Response {
        self.follow_go_index();
        match route {
            go::Route::List(module) => {
                let text = String::from_utf8_lossy(&response.body).into_owned();
                response.body =
                    go::augment_list(&text, |v| self.go_published(module, v)).into_bytes();
            }
            go::Route::Info(module, version) => {
                self.go_stamp_header(&mut response, module, version);
            }
            go::Route::Latest(module) => {
                let version = crate::json::parse(&response.body).ok().and_then(|v| {
                    v.get("Version")
                        .and_then(|v| v.as_str().map(str::to_string))
                });
                if let Some(version) = version {
                    self.go_stamp_header(&mut response, module, &version);
                }
            }
            go::Route::Mod(_, _) | go::Route::Zip(_, _) | go::Route::Sumdb(_) => {}
        }
        response
    }

    #[mvl::partial]
    fn go_stamp_header(&self, response: &mut Response, module: &str, version: &str) {
        if let Some(at) = self.go_published(module, version) {
            response
                .headers
                .push((PUBLISHED_HEADER.to_string(), at.to_string()));
        }
    }

    /// Where Go's checksum database is fetched from: sum.golang.org, unless
    /// go was pointed at another origin, which then serves the database as
    /// well as the modules (a test server).
    #[mvl::total]
    fn sumdb_origin(&self) -> Origin {
        let origin = self.origin(Registry::Go);
        if origin == Origin::default_for(Registry::Go) {
            Origin {
                tls: true,
                host: sumdb::HOST.to_string(),
                port: 443,
            }
        } else {
            origin
        }
    }

    /// Whether the policy names an internal registry for `package`.
    #[mvl::total]
    fn is_internal(&self, registry: Registry, package: &str) -> bool {
        self.policy
            .as_ref()
            .is_some_and(|p| p.in_force().internal_for(registry, package).is_some())
    }

    /// The checksum database through layer 1. A lookup is answered only once
    /// it is proven (signature, inclusion in the signed tree, consistency
    /// with the latest tree); tiles are immutable, so the mirror keeps them.
    #[mvl::partial]
    fn sumdb(&self, request: &RequestHead, route: &sumdb::Route) -> Response {
        let registry = Registry::Go;
        let origin = self.sumdb_origin();
        let path = sumdb::origin_path(route);
        match route {
            // The downstream layer answers this itself.
            sumdb::Route::Supported => Refusal::not_found(
                "sluis upstream: the downstream layer answers `supported`\n".to_string(),
            )
            .into_response_for(Some(registry)),
            sumdb::Route::Tile(_) => {
                self.fetch_from(registry, Kind::Artifact, &origin, &path, request)
            }
            // The public database is never asked about a module of an internal
            // namespace: it would learn the name, and could answer for it.
            sumdb::Route::Lookup(module, _) if self.is_internal(Registry::Go, module) => {
                Refusal::not_found(format!(
                    "sluis upstream: {module} is in an internal namespace; sluis never asks the public checksum database about it, so go must not either: set GONOSUMDB for the namespace, and go.sum holds the module's hash\n"
                ))
                .into_response_for(Some(registry))
            }
            sumdb::Route::Lookup(module, version) => {
                let response = self.fetch_from(registry, Kind::Metadata, &origin, &path, request);
                if response.status != 200 {
                    return response;
                }
                let tile_path = |tile: &sumdb::Tile| {
                    format!("/{}{}", Registry::Go.name(), sumdb::tile_request_path(tile))
                };
                let fetch = |tile: &sumdb::Tile| {
                    let asked = RequestHead {
                        path: tile_path(tile),
                        ..request.clone()
                    };
                    let upstream = format!("/{}", tile.path());
                    let tile =
                        self.fetch_from(registry, Kind::Artifact, &origin, &upstream, &asked);
                    match tile.status {
                        200 => Ok(tile.body),
                        status => Err(format!("status {status}")),
                    }
                };
                match self
                    .sumdb
                    .verify_lookup(module, version, &response.body, fetch)
                {
                    Ok(_) => response,
                    Err(why) => Refusal::new(
                        Reason::Integrity,
                        format!(
                            "sluis upstream: {module} {version}: {}; refused, nothing stored\n",
                            why.describe()
                        ),
                    )
                    .into_response_for(Some(registry)),
                }
            }
        }
    }

    /// Answer with `path` from `origin`: through the mirror when there is
    /// one, else straight from the origin.
    #[mvl::partial]
    fn fetch_from(
        &self,
        registry: Registry,
        kind: Kind,
        origin: &Origin,
        path: &str,
        request: &RequestHead,
    ) -> Response {
        let Some(mirror) = &self.mirror else {
            return match self.fetch_raw(registry, origin, path, &registry_headers(request), false) {
                Ok(response) => self.pass_on(response),
                Err(refusal) => refusal,
            };
        };
        match kind {
            Kind::Artifact => self.artifact(mirror, registry, origin, path, request),
            Kind::Metadata => self.metadata(mirror, registry, origin, path, request),
        }
    }

    /// An artifact: from the mirror if it's there, else fetched once (however
    /// many layers ask at the same time) and kept. Artifacts are immutable, so
    /// a kept one is never revalidated.
    #[mvl::partial]
    fn artifact(
        &self,
        mirror: &Mirror,
        registry: Registry,
        origin: &Origin,
        path: &str,
        request: &RequestHead,
    ) -> Response {
        let key = request.path.as_str();
        let lock = self.path_lock(key);
        let Ok(_turn) = lock.lock() else {
            return internal_error(registry, "the fetch lock is poisoned");
        };
        if let Some(entry) = mirror
            .get(Kind::Artifact, registry, key)
            .ok()
            .flatten()
            .filter(|e| self.may_stand_in(e, registry, origin))
        {
            return self.answer_from_mirror(entry, "hit");
        }
        let response =
            match self.fetch_raw(registry, origin, path, &registry_headers(request), false) {
                Ok(response) => response,
                Err(refusal) => return refusal,
            };
        if response.status != 200 {
            return self.pass_on(response);
        }
        let entry = entry_of(&response, format!("{}{path}", origin.url()));
        match mirror.put(Kind::Artifact, registry, key, &entry) {
            Ok(_) => self.answer_from_mirror(entry, "miss"),
            // The bytes are good even if the disk isn't: serve them.
            Err(_) => self.pass_on(response),
        }
    }

    /// Metadata: always asked of the origin (a new version may exist), with
    /// the kept copy's validators, so an unchanged answer costs a `304`. If
    /// the origin fails, or stops serving what it served before, the kept
    /// copy answers.
    #[mvl::partial]
    fn metadata(
        &self,
        mirror: &Mirror,
        registry: Registry,
        origin: &Origin,
        path: &str,
        request: &RequestHead,
    ) -> Response {
        let key = metadata_key(request);
        // One revalidation at a time per document: concurrent requests wait
        // for it and find the copy current.
        let lock = self.path_lock(&format!("metadata {key}"));
        let Ok(_turn) = lock.lock() else {
            return internal_error(registry, "the fetch lock is poisoned");
        };
        let kept = mirror
            .get(Kind::Metadata, registry, &key)
            .ok()
            .flatten()
            .filter(|e| self.may_stand_in(e, registry, origin));
        let public = origin_key(&origin.url()) == origin_key(&self.origin(registry).url());
        if let (None, true) = (&kept, public) {
            if self.recently_not_found(&key) {
                return Refusal::not_found(format!(
                    "sluis upstream: the {} registry has no {path} (it said so less than {} s ago)\n",
                    registry.name(),
                    NOT_FOUND_TTL.as_secs()
                ))
                .into_response_for(Some(registry));
            }
        }
        let mut headers = registry_headers(request);
        let conditional = request.header("if-none-match").is_some()
            || request.header("if-modified-since").is_some();
        if let (Some(entry), true) = (&kept, self.is_current(&key)) {
            return self.answer_current(entry.clone(), request);
        }
        if !conditional {
            if let Some(entry) = &kept {
                if let Some(etag) = &entry.etag {
                    headers.push(("if-none-match".to_string(), etag.clone()));
                } else if let Some(modified) = &entry.last_modified {
                    headers.push(("if-modified-since".to_string(), modified.clone()));
                }
            }
        }
        // Metadata is asked for compressed: npm's full packument is 7.8 times
        // smaller on the wire. Artifacts never are (they are compressed
        // already, and their bytes are what the hash is over).
        headers.push(("accept-encoding".to_string(), "gzip".to_string()));
        match self.fetch_raw(registry, origin, path, &headers, true) {
            Ok(response) if response.status == 200 => {
                let entry = entry_of(&response, format!("{}{path}", origin.url()));
                match mirror.put(Kind::Metadata, registry, &key, &entry) {
                    Ok(_) => {
                        self.confirm(&key);
                        self.answer_from_mirror(entry, "miss")
                    }
                    Err(_) => self.pass_on(response),
                }
            }
            Ok(response) if response.status == 304 => {
                // The origin says the copy is still current: that counts as a
                // confirmation, and starts the freshness clock again.
                self.confirm(&key);
                match (conditional, kept) {
                    // The caller's own conditional: it has the current copy.
                    (true, _) => self.pass_on(response),
                    (false, Some(entry)) => self.answer_from_mirror(entry, "revalidated"),
                    // A 304 nobody asked for.
                    (false, None) => self.pass_on(response),
                }
            }
            Ok(response) if matches!(response.status, 404 | 410) => match kept {
                Some(entry) => {
                    let news = mirror
                        .note_removed(Kind::Metadata, registry, &key, response.status)
                        .unwrap_or(false);
                    let mut answer = self.answer_from_mirror(entry, "removed");
                    answer
                        .headers
                        .push((REMOVED_HEADER.to_string(), response.status.to_string()));
                    if news {
                        answer
                            .headers
                            .push((REMOVED_NEW_HEADER.to_string(), path.to_string()));
                    }
                    answer
                }
                None => {
                    // Only a public registry's answer is believed for a while:
                    // an internal one's "not yet" may change any moment.
                    if public {
                        self.note_not_found(&key);
                    }
                    self.pass_on(response)
                }
            },
            Ok(response) => self.pass_on(response),
            Err(refusal) => match kept {
                Some(entry) => self.answer_from_mirror(entry, "stale"),
                None => refusal,
            },
        }
    }

    /// Whether the copy under `key` was confirmed against the origin within
    /// the TTL.
    #[mvl::total]
    fn is_current(&self, key: &str) -> bool {
        let Ok(confirmed) = self.confirmed.lock() else {
            return false;
        };
        confirmed
            .get(key)
            .is_some_and(|at| at.elapsed() < self.metadata_ttl)
    }

    /// Note that the copy under `key` was just confirmed. Entries past the TTL
    /// are forgotten, so the map doesn't grow with every document ever asked
    /// for.
    #[mvl::total]
    fn confirm(&self, key: &str) {
        let Ok(mut confirmed) = self.confirmed.lock() else {
            return;
        };
        let ttl = self.metadata_ttl;
        confirmed.retain(|_, at| at.elapsed() < ttl);
        confirmed.insert(key.to_string(), Instant::now());
    }

    /// A current copy, answered without asking the origin. A caller whose own
    /// `If-None-Match` names this copy gets a `304`.
    #[mvl::total]
    fn answer_current(&self, entry: Entry, request: &RequestHead) -> Response {
        let offered = request.header("if-none-match");
        let same = match (offered, &entry.etag) {
            (Some(offered), Some(etag)) => offered.split(',').any(|o| o.trim() == etag),
            _ => false,
        };
        if same {
            let mut answer = self.answer_from_mirror(
                Entry {
                    body: Vec::new(),
                    ..entry
                },
                "fresh",
            );
            answer.status = 304;
            answer.reason = "Not Modified".to_string();
            return answer;
        }
        self.answer_from_mirror(entry, "fresh")
    }

    /// A response answering from a mirrored entry.
    #[mvl::total]
    fn answer_from_mirror(&self, entry: Entry, how: &str) -> Response {
        crate::metrics::inc("sluis_mirror_total", &[("result", how)]);
        let mut headers = Vec::new();
        for (name, value) in [
            ("Content-Type", &entry.content_type),
            ("ETag", &entry.etag),
            ("Last-Modified", &entry.last_modified),
        ] {
            if let Some(value) = value {
                headers.push((name.to_string(), value.clone()));
            }
        }
        if let Some(url) = &entry.upstream_url {
            headers.push((UPSTREAM_URL_HEADER.to_string(), url.clone()));
        }
        headers.push((PROTOCOL_HEADER.to_string(), self.protocol.to_string()));
        headers.push((MIRROR_HEADER.to_string(), how.to_string()));
        Response {
            status: 200,
            reason: "OK".to_string(),
            headers,
            body: entry.body,
        }
    }

    /// An origin's response, reduced to what goes back to layer 2.
    #[mvl::total]
    fn pass_on(&self, response: Response) -> Response {
        let mut response = pass_back(response);
        response
            .headers
            .push((PROTOCOL_HEADER.to_string(), self.protocol.to_string()));
        response
    }

    /// Fetch `path` from `origin`, or the refusal explaining why not. A `5xx`
    /// is a refusal here; every other status is an answer.
    #[mvl::partial]
    fn fetch_raw(
        &self,
        registry: Registry,
        origin: &Origin,
        path: &str,
        headers: &[(String, String)],
        gzip: bool,
    ) -> Result<Response, Response> {
        if let Some(refusal) = self.cut_off(registry, origin) {
            return Err(refusal);
        }
        if let Some(wait) = self.down_for_another(origin) {
            return Err(Refusal::unreachable(
                "sluis upstream",
                &format!("the {} registry", registry.name()),
                &origin.url(),
                &FetchError::Io(format!(
                    "it didn't answer just now; not asking again for {} s",
                    wait.as_secs().saturating_add(1)
                )),
            )
            .into_response_for(Some(registry)));
        }
        let tls = origin.tls.then_some(&self.tls);
        let started = Instant::now();
        let result = self
            .pool
            .get(tls, &origin.host, origin.port, path, headers, &self.limits);
        self.log_fetch(origin, path, &result, started.elapsed());
        crate::metrics::observe_upstream(
            registry.name(),
            started.elapsed().as_secs_f64(),
            result.as_ref().is_ok_and(|r| r.status < 500),
        );
        self.note_health(origin, &result);
        match result {
            Ok(response) if response.status >= 500 => Err(Refusal::upstream_error(
                "sluis upstream",
                &format!("the {} registry", registry.name()),
                &origin.url(),
                response.status,
                &response.reason,
            )
            .into_response_for(Some(registry))),
            Ok(response) if gzip => self.decoded(registry, origin, response),
            Ok(response) => Ok(response),
            Err(e) => Err(Refusal::unreachable(
                "sluis upstream",
                &format!("the {} registry", registry.name()),
                &origin.url(),
                &e,
            )
            .into_response_for(Some(registry))),
        }
    }

    /// How much longer `origin` is known to be down, if it is.
    #[mvl::total]
    fn down_for_another(&self, origin: &Origin) -> Option<Duration> {
        let health = self.health.lock().ok()?;
        let until = health.get(&origin.url())?.down_until?;
        until.checked_duration_since(Instant::now())
    }

    /// Remember how a fetch went. A timeout or a refused connection marks the
    /// origin down at once; resets and `5xx` answers do after a run of
    /// them; anything that answers clears it. The next request after the
    /// pause is the probe: if it fails, the pause starts again.
    #[mvl::total]
    fn note_health(&self, origin: &Origin, result: &Result<Response, FetchError>) {
        let Ok(mut health) = self.health.lock() else {
            return;
        };
        let entry = health.entry(origin.url()).or_default();
        let (failed, at_once) = match result {
            Ok(response) => (response.status >= 500, false),
            Err(FetchError::Timeout | FetchError::Connect(_)) => (true, true),
            Err(_) => (true, false),
        };
        if !failed {
            *entry = Health::default();
            return;
        }
        entry.failures = entry.failures.saturating_add(1);
        if [at_once, entry.failures >= FAILURES_UNTIL_DOWN].contains(&true) {
            entry.down_until = Instant::now().checked_add(self.down_for);
        }
    }

    /// One event in the `upstream` log for a fetch from a registry: the URL, the
    /// status, the bytes and their hash, how long it took. A fetch that
    /// failed says why instead. Never a header, so never a credential.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn log_fetch(
        &self,
        origin: &Origin,
        path: &str,
        result: &Result<Response, FetchError>,
        took: Duration,
    ) {
        let Some(log) = &self.log else {
            return;
        };
        let text = |s: String| Value::String(s);
        let mut fields = vec![
            ("event".to_string(), text("fetch".to_string())),
            ("url".to_string(), text(format!("{}{path}", origin.url()))),
        ];
        match result {
            Ok(response) => {
                fields.push((
                    "status".to_string(),
                    Value::Number(f64::from(response.status)),
                ));
                fields.push((
                    "bytes".to_string(),
                    Value::Number(response.body.len() as f64),
                ));
                if response.status == 200 {
                    fields.push((
                        "sha256".to_string(),
                        text(Sha256::of(&response.body).hex().to_string()),
                    ));
                }
            }
            Err(e) => fields.push(("error".to_string(), text(format!("{e:?}")))),
        }
        fields.push((
            "duration-ms".to_string(),
            Value::Number(took.as_millis() as f64),
        ));
        match log.append(fields) {
            Ok(()) | Err(_) => {}
        }
    }

    /// A metadata response with its coding undone: what the mirror keeps and
    /// the layers above read is always the plain document. A coding other
    /// than gzip (nobody asked for one), a stream that isn't clean gzip, and
    /// one that expands past the body limit (a bomb) are refused.
    #[mvl::total]
    fn decoded(
        &self,
        registry: Registry,
        origin: &Origin,
        response: Response,
    ) -> Result<Response, Response> {
        let coding = response
            .header("content-encoding")
            .map(|c| c.trim().to_ascii_lowercase());
        let refuse = |why: &str| {
            Err(Refusal::upstream_error(
                "sluis upstream",
                &format!("the {} registry", registry.name()),
                &origin.url(),
                200,
                why,
            )
            .into_response_for(Some(registry)))
        };
        match coding.as_deref() {
            None | Some("" | "identity") => Ok(response),
            Some("gzip" | "x-gzip") => match gunzip(&response.body, self.limits.max_body_bytes) {
                Ok(body) => {
                    let headers = response
                        .headers
                        .into_iter()
                        .filter(|(k, _)| !k.eq_ignore_ascii_case("content-encoding"))
                        .collect();
                    Ok(Response {
                        headers,
                        body,
                        ..response
                    })
                }
                Err(InflateError::TooLarge) => {
                    refuse("it sent a compressed document that expands past the size limit")
                }
                Err(_) => refuse("it sent a compressed document that is not valid gzip"),
            },
            Some(_) => refuse("it answered in a content coding nobody asked for"),
        }
    }

    /// Whether a kept entry may answer for `origin`. For an internal
    /// registry only a copy kept from it may: one kept from the public
    /// registry (before the namespace became internal) never stands in.
    #[mvl::total]
    fn may_stand_in(&self, entry: &Entry, registry: Registry, origin: &Origin) -> bool {
        let wanted = origin_key(&origin.url());
        let internal = self.policy.as_ref().is_some_and(|policy| {
            policy
                .in_force()
                .internal
                .iter()
                .any(|i| i.registry == registry && origin_key(&i.origin) == wanted)
        });
        !internal || kept_from(entry, origin)
    }

    /// The refusal for an origin the kill switch cuts, if it does.
    #[mvl::total]
    fn cut_off(&self, registry: Registry, origin: &Origin) -> Option<Response> {
        let policy = self.policy.as_ref()?.in_force();
        let url = origin.url();
        let wanted = origin_key(&url);
        let public = [
            self.origin(registry),
            match registry {
                Registry::Cargo => self.cargo_download_origin(),
                Registry::Npm => self.origin(registry),
                Registry::Pypi => self.pypi_files_origin(),
                Registry::Go => self.origin(registry),
            },
        ]
        .iter()
        .any(|o| origin_key(&o.url()) == wanted);
        let cut = policy.cut_for(registry, &url, public)?;
        Some(
            Refusal::new(
                crate::refusal::Reason::Unreachable,
                format!(
                    "sluis upstream: the {} registry at {url} is cut off by the kill switch ({}); only what the mirror kept is served, and this isn't in it\n",
                    registry.name(),
                    cut.reason
                ),
            )
            .into_response_for(Some(registry)),
        )
    }

    /// Whether the public registry said "no such package" for this metadata
    /// key less than [`NOT_FOUND_TTL`] ago.
    #[mvl::partial]
    fn recently_not_found(&self, key: &str) -> bool {
        let Ok(mut seen) = self.not_found.lock() else {
            return false;
        };
        seen.retain(|_, at| at.elapsed() < NOT_FOUND_TTL);
        seen.contains_key(key)
    }

    #[mvl::partial]
    fn note_not_found(&self, key: &str) {
        if let Ok(mut seen) = self.not_found.lock() {
            seen.insert(key.to_string(), Instant::now());
        }
    }

    /// The lock for one path: requests for it take turns.
    #[mvl::partial]
    fn path_lock(&self, key: &str) -> Arc<Mutex<()>> {
        let Ok(mut locks) = self.inflight.lock() else {
            return Arc::new(Mutex::new(()));
        };
        // Locks nobody holds any more are forgotten, so the map doesn't grow
        // with every path ever asked for.
        locks.retain(|_, lock| Arc::strong_count(lock) > 1);
        Arc::clone(locks.entry(key.to_string()).or_default())
    }
}

/// Whether a kept entry was fetched from `origin`. An entry that doesn't say
/// (kept before sluis recorded it) is taken as from the registry's origin.
#[mvl::total]
fn kept_from(entry: &Entry, origin: &Origin) -> bool {
    entry
        .upstream_url
        .as_deref()
        .is_none_or(|url| origin_key(url) == origin_key(&origin.url()))
}

/// What the mirror keeps of a `200` fetched from `url`.
#[mvl::total]
fn entry_of(response: &Response, url: String) -> Entry {
    let header = |name: &str| response.header(name).map(str::to_string);
    Entry {
        body: response.body.clone(),
        content_type: header("content-type"),
        etag: header("etag"),
        last_modified: header("last-modified"),
        upstream_url: Some(url),
        removed_upstream: None,
    }
}

/// `request` with `accept` as its only `Accept` header.
#[mvl::total]
fn asking_for(mut request: RequestHead, accept: &str) -> RequestHead {
    request
        .headers
        .retain(|(k, _)| !k.eq_ignore_ascii_case("accept"));
    request
        .headers
        .push(("Accept".to_string(), accept.to_string()));
    request
}

/// The mirror key of a metadata request: its path and the representation
/// asked for (`Accept`), since npm serves a full and an abbreviated
/// packument at one path.
#[mvl::total]
fn metadata_key(request: &RequestHead) -> String {
    format!(
        "{}\naccept:{}",
        request.path,
        request.header("accept").unwrap_or("")
    )
}

#[mvl::total]
fn internal_error(registry: Registry, message: &str) -> Response {
    Refusal::unreachable(
        "sluis upstream",
        "the mirror",
        "locally",
        &crate::http::client::FetchError::Io(message.to_string()),
    )
    .into_response_for(Some(registry))
}
