//! `Upstream` (layer 1) paths the story tests don't reach: refusals for paths
//! that aren't a registry's, origin parsing, what the mirror does when a
//! registry answers 404 or goes away, internal registries, the kill switch
//! and the fetch log.

use crate::tmp::TempDir;
use sluis_core::http::Limits;
use sluis_core::http::request::RequestHead;
use sluis_core::http::response::Response;
use sluis_core::http::server::serve;
use sluis_core::http::tls::TlsClient;
use sluis_core::logs::{Log, SyncPolicy};
use sluis_core::mirror::Mirror;
use sluis_core::policy::{self, watch::Watched};
use sluis_core::protocol::PROTOCOL_HEADER;
use sluis_core::registry::Registry;
use sluis_core::upstream::{Origin, Upstream};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn reply(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Response {
    Response {
        status,
        reason: "Test".to_string(),
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: body.to_vec(),
    }
}

/// A registry answering through `answer`, counting what it was asked.
fn registry(
    answer: impl Fn(&RequestHead, usize) -> Response + Send + Sync + 'static,
) -> (Origin, Arc<AtomicUsize>) {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    let seen = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&seen);
    std::thread::spawn(move || {
        serve(listener, Limits::standard(), move |req| {
            let n = count.fetch_add(1, Ordering::SeqCst);
            answer(&req, n)
        })
    });
    (ok(Origin::parse(&format!("http://127.0.0.1:{port}"))), seen)
}

fn layer(registry: Registry, origin: Origin, dir: &TempDir) -> Upstream {
    Upstream::public(ok(TlsClient::with_mozilla_roots()), Limits::standard())
        .with_origin(registry, origin)
        .with_mirror(ok(Mirror::open(dir.path().to_path_buf())))
        .with_metadata_ttl(std::time::Duration::ZERO)
}

fn get(path: &str, headers: &[(&str, &str)]) -> RequestHead {
    let mut all = vec![(PROTOCOL_HEADER.to_string(), "1".to_string())];
    all.extend(headers.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    RequestHead {
        method: "GET".to_string(),
        path: path.to_string(),
        headers: all,
    }
}

fn text(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

#[test]
fn origins_that_cannot_be_used_are_rejected() {
    for (url, message) in [
        ("http://[::1]x", "invalid origin"),
        ("http://[::1", "unterminated IPv6"),
        ("http://:80", "without a host"),
        ("http://host:notaport", "invalid port"),
        ("http://[::1]:notaport", "invalid port"),
    ] {
        match Origin::parse(url) {
            Err(e) => assert!(e.contains(message), "{url}: {e}"),
            Ok(o) => unreachable!("{url} parsed as {o:?}"),
        }
    }
    assert!(Origin::parse("http://[::1]:8080").is_ok());
    assert!(Origin::parse("https://[::1]").is_ok());
}

#[test]
fn paths_that_are_not_a_registrys_are_refused() {
    let dir = TempDir::new("up-paths");
    let (origin, seen) = registry(|_, _| reply(200, &[], b"x"));
    let up = layer(Registry::Npm, origin, &dir);
    for path in [
        "/nothing",
        "/npm/",
        "/npm/a/../b",
        "/cargo/config.json",
        "/cargo/nope",
    ] {
        let r = up.handle(get(path, &[]));
        assert_eq!(r.status, 404, "{path}");
    }
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

#[test]
fn a_404_is_remembered_for_a_while() {
    let dir = TempDir::new("up-404");
    let (origin, seen) = registry(|_, _| reply(404, &[], b"{}"));
    let up = layer(Registry::Npm, origin, &dir);
    assert_eq!(up.handle(get("/npm/nope", &[])).status, 404);
    let again = up.handle(get("/npm/nope", &[]));
    assert_eq!(again.status, 404);
    assert!(
        text(&again).contains("said so less than"),
        "{}",
        text(&again)
    );
    assert_eq!(seen.load(Ordering::SeqCst), 1);
}

#[test]
fn a_kept_document_the_registry_stops_serving_is_answered_as_removed() {
    let dir = TempDir::new("up-removed");
    let (origin, _) = registry(|_, n| {
        if n == 0 {
            reply(
                200,
                &[("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT")],
                b"{}",
            )
        } else {
            reply(410, &[], b"gone")
        }
    });
    let up = layer(Registry::Npm, origin, &dir);
    assert_eq!(up.handle(get("/npm/ms", &[])).status, 200);
    let removed = up.handle(get("/npm/ms", &[]));
    assert_eq!(removed.status, 200);
    assert_eq!(removed.header("sluis-mirror"), Some("removed"));
    assert!(removed.header("sluis-upstream-removed").is_some());
    assert!(removed.header("sluis-upstream-removed-new").is_some());
    // Told once; the second time it isn't news.
    let again = up.handle(get("/npm/ms", &[]));
    assert!(again.header("sluis-upstream-removed").is_some());
    assert!(again.header("sluis-upstream-removed-new").is_none());
}

#[test]
fn last_modified_revalidates_a_document_without_an_etag() {
    let dir = TempDir::new("up-lm");
    let (origin, seen) = registry(|req, _| {
        if req.header("if-modified-since").is_some() {
            reply(304, &[], b"")
        } else {
            reply(
                200,
                &[("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT")],
                b"{}",
            )
        }
    });
    let up = layer(Registry::Npm, origin, &dir);
    up.handle(get("/npm/ms", &[]));
    let second = up.handle(get("/npm/ms", &[]));
    assert_eq!(second.header("sluis-mirror"), Some("revalidated"));
    // A caller's own conditional is passed through to the registry's answer.
    let theirs = up.handle(get(
        "/npm/ms",
        &[("If-Modified-Since", "Mon, 01 Jan 2024 00:00:00 GMT")],
    ));
    assert_eq!(theirs.status, 304);
    assert_eq!(seen.load(Ordering::SeqCst), 3);
}

#[test]
fn metadata_the_registry_cannot_answer_is_served_stale_or_refused() {
    let dir = TempDir::new("up-stale");
    let (origin, _) = registry(|_, _| reply(200, &[("ETag", "\"v1\"")], b"{}"));
    let up = layer(Registry::Npm, origin, &dir);
    // Nothing kept and the registry unreachable: refused.
    let dead = ok(Origin::parse("http://127.0.0.1:1"));
    let nothing = layer(Registry::Npm, dead.clone(), &TempDir::new("up-dead"));
    assert_eq!(nothing.handle(get("/npm/ms", &[])).status, 502);
    assert!(nothing.connections_opened() <= 1);
    // Kept, then the registry goes away: the copy answers.
    up.handle(get("/npm/ms", &[]));
    let stale = Upstream::public(ok(TlsClient::with_mozilla_roots()), Limits::standard())
        .with_origin(Registry::Npm, dead)
        .with_mirror(ok(Mirror::open(dir.path().to_path_buf())))
        .with_metadata_ttl(std::time::Duration::ZERO)
        .handle(get("/npm/ms", &[]));
    assert_eq!(stale.header("sluis-mirror"), Some("stale"));
    assert!(up.connections_opened() >= 1);
}

#[test]
fn artifacts_are_kept_and_other_answers_pass_through() {
    let dir = TempDir::new("up-artifact");
    let (origin, seen) = registry(|req, _| {
        if req.path.contains("missing") {
            reply(404, &[], b"no")
        } else {
            reply(200, &[], b"tarball")
        }
    });
    let up = layer(Registry::Npm, origin, &dir);
    let first = up.handle(get("/npm/ms/-/ms-1.0.0.tgz", &[]));
    assert_eq!(first.header("sluis-mirror"), Some("miss"));
    let second = up.handle(get("/npm/ms/-/ms-1.0.0.tgz", &[]));
    assert_eq!(second.header("sluis-mirror"), Some("hit"));
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert_eq!(up.handle(get("/npm/ms/-/missing-1.tgz", &[])).status, 404);
    // An unreachable registry is refused.
    let gone = layer(
        Registry::Npm,
        ok(Origin::parse("http://127.0.0.1:1")),
        &TempDir::new("up-artifact-dead"),
    );
    assert_eq!(gone.handle(get("/npm/ms/-/ms-2.0.0.tgz", &[])).status, 502);
}

#[test]
fn without_a_mirror_the_registry_answers_directly() {
    let (origin, _) = registry(|_, _| reply(200, &[], b"direct"));
    let up = Upstream::public(ok(TlsClient::with_mozilla_roots()), Limits::standard())
        .with_origin(Registry::Npm, origin);
    assert_eq!(text(&up.handle(get("/npm/ms", &[]))), "direct");
    let gone = Upstream::public(ok(TlsClient::with_mozilla_roots()), Limits::standard())
        .with_origin(Registry::Npm, ok(Origin::parse("http://127.0.0.1:1")));
    assert_eq!(gone.handle(get("/npm/ms", &[])).status, 502);
}

fn watched(text: &str) -> Arc<Watched> {
    Arc::new(Watched::fixed(ok(policy::parse(text))))
}

#[test]
fn an_internal_namespace_is_fetched_from_its_own_registry() {
    let dir = TempDir::new("up-internal");
    let (public, public_seen) = registry(|_, _| reply(200, &[], b"public"));
    let (internal, internal_seen) = registry(|_, _| reply(200, &[], b"internal"));
    let policy = format!(
        "[[internal]]\nregistry = \"npm\"\nnamespace = \"@acme\"\norigin = \"{}\"\n",
        internal.url()
    );
    let up = layer(Registry::Npm, public, &dir).with_policy(watched(&policy));
    assert_eq!(text(&up.handle(get("/npm/@acme%2fpkg", &[]))), "internal");
    assert_eq!(text(&up.handle(get("/npm/left-pad", &[]))), "public");
    // A path that names no package isn't routed anywhere special.
    assert_eq!(up.handle(get("/npm/", &[])).status, 404);
    assert_eq!(
        (
            internal_seen.load(Ordering::SeqCst),
            public_seen.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
}

#[test]
fn a_cut_upstream_is_refused_without_a_request() {
    let dir = TempDir::new("up-cut");
    let (origin, seen) = registry(|_, _| reply(200, &[], b"x"));
    let up = layer(Registry::Npm, origin, &dir).with_policy(watched(
        "[[cut]]\nhost = \"127.0.0.1\"\nreason = \"drill\"\n",
    ));
    let r = up.handle(get("/npm/ms", &[]));
    assert!(
        text(&r).contains("cut off by the kill switch (drill)"),
        "{}",
        text(&r)
    );
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

#[test]
fn every_fetch_is_logged() {
    let dir = TempDir::new("up-log");
    let logs = TempDir::new("up-log-dir");
    let log = Arc::new(ok(Log::open(logs.path(), "upstream", SyncPolicy::Every)));
    let (origin, _) = registry(|_, _| reply(200, &[], b"body"));
    let up = layer(Registry::Npm, origin, &dir).with_log(Arc::clone(&log));
    up.handle(get("/npm/ms", &[]));
    let gone = layer(
        Registry::Npm,
        ok(Origin::parse("http://127.0.0.1:1")),
        &TempDir::new("up-log-dead"),
    )
    .with_log(log);
    gone.handle(get("/npm/ms", &[]));
    let events = ok(sluis_core::logs::read(logs.path(), "upstream", 0));
    let lines: String = events.iter().map(|v| v.to_json()).collect();
    assert!(lines.contains("\"status\":200"), "{lines}");
    assert!(lines.contains("\"sha256\""), "{lines}");
    assert!(lines.contains("\"error\""), "{lines}");
    // The query screen lists these members of `fields` for the table: the
    // fetch that got an answer has most, the one that failed has `error`.
    for key in sluis_core::web::query::fields_of("upstream") {
        assert!(
            events.iter().any(|e| e.get(key).is_some()),
            "{key} in {lines}"
        );
    }
}

#[test]
fn pypi_org_is_never_asked_for_a_path_a_page_chose() {
    // The default origin, no internal index: a `/files/~/` path would send
    // pypi.org (or files.pythonhosted.org) a path of the page's choosing.
    let up = Upstream::public(ok(TlsClient::with_mozilla_roots()), Limits::standard());
    let r = up.handle(get(
        "/pypi/files/~/root/pypi/+f/ab/iniconfig-2.3.0-py3-none-any.whl",
        &[],
    ));
    assert_eq!(r.status, 404, "{}", text(&r));
    assert!(
        text(&r).contains("not served from a path of its own"),
        "{}",
        text(&r)
    );
    // Nothing of that shape is a PyPI path at all when it isn't a distribution.
    assert_eq!(
        up.handle(get("/pypi/files/~/../x-1.0-py3-none-any.whl", &[]))
            .status,
        404
    );
}

#[test]
fn an_index_that_is_not_pypi_org_serves_its_own_file_paths() {
    let (origin, seen) = registry(|req, _| {
        assert_eq!(req.path, "/root/pypi/+f/ab/acme_tools-1.0-py3-none-any.whl");
        reply(200, &[], b"wheel")
    });
    let dir = TempDir::new("up-own-files");
    let up = layer(Registry::Pypi, origin, &dir);
    let r = up.handle(get(
        "/pypi/files/~/root/pypi/+f/ab/acme_tools-1.0-py3-none-any.whl",
        &[],
    ));
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(r.body, b"wheel");
    assert_eq!(seen.load(Ordering::SeqCst), 1);
}
