//! The menu, the detail screens and sign-out (#302).

use crate::tmp::TempDir;
use sluis_core::book::Draft;
use sluis_core::http::request::RequestHead;
use sluis_core::http::response::Response;
use sluis_core::http::server::{Peer, Request};
use sluis_core::json::Value;
use sluis_core::logs::{Log, SyncPolicy};
use sluis_core::model::NativeHash;
use sluis_core::record::State;
use sluis_core::registry::Registry;
use sluis_core::sso::{Config, Credential, Http, Sso};
use sluis_core::web::{self, Cache, Details, Queries, Stats, signin};
use std::sync::Arc;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn cache() -> Cache<impl Fn(i64) -> Stats> {
    Cache::over(|now| Stats {
        taken: now,
        ..Stats::default()
    })
}

fn body(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

fn header<'a>(r: &'a Response, name: &str) -> Option<&'a str> {
    r.headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// A book with a blocked `@scope/pkg@1.0.0` (an npm name with a slash) and a
/// released `left-pad@2.0.0`, and a decisions log that logged the first.
fn fixture() -> (TempDir, Details) {
    let (dir, book) = crate::book::test_book("web-nav");
    let draft = |state: State, reason: &str| Draft {
        sluis_sha256: None,
        native: NativeHash::Cargo(sluis_core::hash::Sha256::of(b"x")),
        upstream_url: "https://registry.test/x".to_string(),
        published_at: Some(1_600_000_000),
        licence: Some("MIT".to_string()),
        yanked: None,
        install_code: None,
        advisories: vec!["GHSA-1".to_string()],
        state,
        reason: reason.to_string(),
    };
    let id = |p: &str, v: &str| (Registry::Npm, p.to_string(), v.to_string(), None);
    ok(book.write(
        &id("@scope/pkg", "1.0.0"),
        draft(State::Blocked, "known malware"),
    ));
    ok(book.write(&id("left-pad", "2.0.0"), draft(State::Released, "aged")));
    let decisions = Arc::new(ok(Log::open(dir.path(), "decisions", SyncPolicy::Every)));
    ok(decisions.append_at(
        1_000,
        vec![
            ("event".to_string(), Value::String("state".to_string())),
            (
                "purl".to_string(),
                Value::String("pkg:npm/%40scope/pkg@1.0.0".to_string()),
            ),
            ("to".to_string(), Value::String("blocked".to_string())),
            (
                "reason".to_string(),
                Value::String("known malware".to_string()),
            ),
        ],
    ));
    (dir, Details { book, decisions })
}

fn get(d: Option<&Details>, path: &str, cookie: Option<&str>) -> Response {
    let mut head = RequestHead::get(path);
    if let Some(c) = cookie {
        head.headers.push(("Cookie".to_string(), c.to_string()));
    }
    web::handle_full(head, &cache(), 2_000, None, None, d, None)
}

#[test]
fn every_html_page_has_the_menu_and_json_does_not() {
    let (_dir, d) = fixture();
    for path in ["/", "/artifacts", "/artifacts?state=blocked"] {
        let html = body(&get(Some(&d), path, None));
        assert!(html.contains("<main><nav>"), "{path}");
        assert!(html.contains("href=\"/\" class=\"here\"") == (path == "/"));
    }
    let json = body(&get(None, "/stats.json", None));
    assert!(!json.contains("<nav>"));
}

#[test]
fn sign_out_shows_only_with_a_session_and_posts_to_the_logout_route() {
    let without = body(&get(None, "/", None));
    assert!(!without.contains("Sign out"));
    let with = body(&get(None, "/", Some("a=b; sluis_session=tok")));
    assert!(with.contains("<form method=\"post\" action=\"/sso/logout\"><button>Sign out"));
}

#[test]
fn the_menu_lists_the_screens_the_mode_has() {
    let plain = body(&get(None, "/", None));
    assert!(!plain.contains("/served") && !plain.contains("/query"));
    let dir = TempDir::new("web-nav-served");
    let log = ok(Log::open(dir.path(), "served", SyncPolicy::Every));
    let queries = Queries::new(vec![("served".to_string(), Arc::new(log))]);
    let full = web::handle_full(
        RequestHead::get("/"),
        &cache(),
        2_000,
        None,
        Some(&queries),
        None,
        None,
    );
    assert!(body(&full).contains("href=\"/query\""));
}

#[test]
fn the_csp_lets_the_sign_out_form_post_to_this_site_only() {
    let csp = header(&get(None, "/", None), "Content-Security-Policy")
        .unwrap_or_default()
        .to_string();
    assert!(csp.contains("form-action 'self'"));
}

#[test]
fn the_list_filters_by_state_and_ecosystem_and_links_to_the_artifact() {
    let (_dir, d) = fixture();
    let blocked = body(&get(Some(&d), "/artifacts?state=blocked", None));
    assert!(blocked.contains("@scope/pkg") && !blocked.contains("left-pad"));
    assert!(blocked.contains("/artifact?eco=npm&amp;package=%40scope%2Fpkg&amp;version=1.0.0"));
    let npm = body(&get(Some(&d), "/artifacts?eco=npm", None));
    assert!(npm.contains("@scope/pkg") && npm.contains("left-pad"));
    let cargo = body(&get(Some(&d), "/artifacts?eco=cargo", None));
    assert!(!cargo.contains("left-pad"));
}

#[test]
fn an_unknown_state_or_ecosystem_is_a_404() {
    let (_dir, d) = fixture();
    assert_eq!(get(Some(&d), "/artifacts?state=nope", None).status, 404);
    assert_eq!(get(Some(&d), "/artifacts?eco=nope", None).status, 404);
}

#[test]
fn an_artifact_page_shows_the_record_and_its_history() {
    let (_dir, d) = fixture();
    let r = get(
        Some(&d),
        "/artifact?eco=npm&package=%40scope%2Fpkg&version=1.0.0",
        None,
    );
    assert_eq!(r.status, 200);
    let html = body(&r);
    for want in ["known malware", "GHSA-1", "MIT", "blocked", "registry.test"] {
        assert!(html.contains(want), "{want}");
    }
    let history = html.split("<h2>History</h2>").nth(1).unwrap_or_default();
    assert!(history.contains("known malware"));
}

#[test]
fn an_unknown_artifact_is_a_404_and_without_details_there_are_no_screens() {
    let (_dir, d) = fixture();
    let missing = "/artifact?eco=npm&package=nope&version=1";
    assert_eq!(get(Some(&d), missing, None).status, 404);
    assert_eq!(get(None, missing, None).status, 404);
    assert_eq!(get(None, "/artifacts", None).status, 404);
}

#[test]
fn the_dashboard_links_its_rows_only_where_the_details_are() {
    let linked = Cache::over(|now| {
        let mut s = Stats {
            taken: now,
            packages: true,
            ..Stats::default()
        };
        s.by_state.insert("blocked".to_string(), 1);
        s.by_ecosystem.insert("npm".to_string(), 1);
        s
    });
    let html = body(&web::handle_full(
        RequestHead::get("/"),
        &linked,
        2_000,
        None,
        None,
        None,
        None,
    ));
    assert!(html.contains("href=\"/artifacts?state=blocked\""));
    assert!(html.contains("href=\"/artifacts?eco=npm\""));
    assert!(!body(&get(None, "/", None)).contains("/artifacts?"));
}

struct NoIdp;
impl Http for NoIdp {
    fn get(&self, _: &str) -> Result<Vec<u8>, String> {
        Err("no network in this test".to_string())
    }
    fn post_form(&self, _: &str, _: &str, _: &str) -> Result<Vec<u8>, String> {
        Err("no network in this test".to_string())
    }
}

fn sso() -> Sso<NoIdp> {
    Sso::new(
        Config {
            issuer: "https://idp.test".to_string(),
            client_id: "c".to_string(),
            client_secret: Credential::new("s"),
            redirect_url: "https://sluis.test/sso/callback".to_string(),
            admin_group: "g".to_string(),
        },
        NoIdp,
    )
}

fn through_guard(method: &str, path: &str, origin: Option<&str>) -> Response {
    let mut head = RequestHead::get(path);
    head.method = method.to_string();
    if let Some(o) = origin {
        head.headers.push(("Origin".to_string(), o.to_string()));
    }
    let request = Request {
        head,
        body: Vec::new(),
        peer: Peer::default(),
    };
    signin::guard(&sso(), &request, 2_000, &|_| {}, |_, _| {
        unreachable!("no session: the inner handler must not run")
    })
}

#[test]
fn logout_redirects_to_a_signed_out_page_that_needs_no_session() {
    let out = through_guard("POST", "/sso/logout", Some("https://sluis.test"));
    assert_eq!(
        (out.status, header(&out, "Location")),
        (303, Some("/signed-out"))
    );
    assert!(header(&out, "Set-Cookie").is_some_and(|c| c.contains("Max-Age=0")));
    let page = through_guard("GET", "/signed-out", None);
    assert_eq!(page.status, 200);
    assert!(body(&page).contains("/sso/login"));
}

#[test]
fn logout_from_another_origin_is_refused() {
    assert_eq!(
        through_guard("POST", "/sso/logout", Some("https://evil.test")).status,
        403
    );
    assert_eq!(through_guard("POST", "/sso/logout", None).status, 403);
}

#[test]
fn the_host_prefixed_session_cookie_shows_sign_out_too() {
    let html = body(&get(None, "/", Some("__Host-sluis_session=tok")));
    assert!(html.contains("Sign out"));
    let lookalike = body(&get(None, "/", Some("x__Host-sluis_session=tok")));
    assert!(!lookalike.contains("Sign out"));
}

#[test]
fn a_lookalike_cookie_does_not_show_sign_out() {
    let html = body(&get(None, "/", Some("x_sluis_session=tok")));
    assert!(!html.contains("Sign out"));
}

#[test]
fn the_artifact_page_says_how_much_history_it_searched() {
    let (_dir, d) = fixture();
    let html = body(&get(
        Some(&d),
        "/artifact?eco=npm&package=%40scope%2Fpkg&version=1.0.0",
        None,
    ));
    assert!(html.contains("from the newest 1000 logged events"));
}

// #315: the external monitor's probe. It cannot sign in, so `/health` is
// answered before the session check, and carries nothing.
#[test]
fn health_needs_no_session_and_carries_nothing() {
    let out = through_guard("GET", "/health", None);
    assert_eq!(out.status, 200);
    assert_eq!(header(&out, "Content-Type"), Some("application/json"));
    assert_eq!(body(&out), "{\"status\":\"ok\"}");
    assert!(header(&out, "Set-Cookie").is_none());
    assert!(header(&out, "Location").is_none());
    assert!(!body(&out).contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn health_is_answered_without_sign_in_too() {
    let out = get(None, "/health", None);
    assert_eq!(
        (out.status, body(&out)),
        (200, "{\"status\":\"ok\"}".to_string())
    );
}

#[test]
fn health_head_has_no_body_and_other_methods_are_refused() {
    let head = through_guard("HEAD", "/health", None);
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty());
    let post = through_guard("POST", "/health", None);
    assert_eq!(post.status, 405);
    assert_eq!(header(&post, "Allow"), Some("GET, HEAD"));
}

#[test]
fn health_is_the_only_page_the_guard_opens_besides_signin() {
    // Without a session the inner handler is unreachable (it panics), so these
    // paths must be turned away: a redirect, or a 401 for JSON.
    for (path, status) in [
        ("/", 303),
        ("/stats.json", 401),
        ("/healthz", 303),
        ("/health/x", 303),
    ] {
        assert_eq!(through_guard("GET", path, None).status, status, "{path}");
    }
}

// #372: the help page for a machine that was just handed an invitation. It has
// no session and no certificate yet, so the guard lets `/help` (GET) through.
#[test]
fn help_explains_enrolling_and_cleaning_up_and_has_the_menu() {
    let out = get(None, "/help", None);
    assert_eq!(out.status, 200);
    let html = body(&out);
    for needle in [
        "sluis login --code",
        "sluis admin revoke NAME",
        "sluis admin enroll --withdraw ID",
        "sluis setup --undo",
        "sluis logout",
        "~/.local/share/sluis",
        "id=\"cleanup-machine\"",
    ] {
        assert!(html.contains(needle), "{needle}");
    }
    assert!(html.contains("<main><nav>") && html.contains("href=\"/help\" class=\"here\""));
    // No admin area on this listener: the page does not claim either way.
    assert!(!html.contains("This server enrolls") && !html.contains("enrollment off"));
}

#[test]
fn help_is_served_through_the_guard_without_a_session() {
    let mut head = RequestHead::get("/help");
    let request = |head: RequestHead| Request {
        head,
        body: Vec::new(),
        peer: Peer::default(),
    };
    let served = signin::guard(&sso(), &request(head.clone()), 2_000, &|_| {}, |r, who| {
        assert_eq!(who, "");
        web::handle_full(r.head.clone(), &cache(), 2_000, None, None, None, None)
    });
    assert_eq!(served.status, 200);
    assert!(body(&served).contains("sluis login --code"));
    assert!(header(&served, "Set-Cookie").is_none());
    // Only reading: anything else is turned away like every other page.
    head.method = "POST".to_string();
    let out = signin::guard(&sso(), &request(head), 2_000, &|_| {}, |_, _| {
        unreachable!("a write to /help has no session")
    });
    assert_eq!(out.status, 303);
}
