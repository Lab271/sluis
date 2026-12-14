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
        informational: Default::default(),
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
    (
        dir,
        Details {
            book,
            decisions,
            lister: None,
        },
    )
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
    // A package row links to its versions, not to one artifact.
    assert!(blocked.contains("/artifacts?eco=npm&amp;package=%40scope%2Fpkg"));
    let versions = body(&get(
        Some(&d),
        "/artifacts?package=%40scope%2Fpkg&state=",
        None,
    ));
    assert!(versions.contains("/artifact?eco=npm&amp;package=%40scope%2Fpkg&amp;version=1.0.0"));
    let npm = body(&get(Some(&d), "/artifacts?eco=npm&state=", None));
    assert!(npm.contains("@scope/pkg") && npm.contains("left-pad"));
    let cargo = body(&get(Some(&d), "/artifacts?eco=cargo", None));
    assert!(!cargo.contains("left-pad"));
}

#[test]
fn the_list_shows_released_by_default_and_the_empty_state_shows_all() {
    let (_dir, d) = fixture();
    // No state parameter: released only, and the select says so.
    let default = body(&get(Some(&d), "/artifacts", None));
    assert!(!default.contains("@scope/pkg"));
    assert!(default.contains("<option value=\"released\" selected>"));
    // `state=` is every state, and the select shows that too.
    let all = body(&get(Some(&d), "/artifacts?state=", None));
    assert!(all.contains("@scope/pkg") && all.contains("left-pad"));
    assert!(all.contains("<option value=\"\" selected>"));
    let blocked = body(&get(Some(&d), "/artifacts?state=blocked", None));
    assert!(blocked.contains("<option value=\"blocked\" selected>"));
    // The filters survive a search, and a search keeps the chosen state.
    let searched = body(&get(Some(&d), "/artifacts?state=blocked&q=scope", None));
    assert!(searched.contains("@scope/pkg"));
    assert!(searched.contains("<option value=\"blocked\" selected>"));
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
    assert!(html.contains("href=\"/artifacts?eco=npm&amp;state=\""));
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

// #358: the readiness answer. The clock is passed in, so each check is a
// row: what the reading holds, and what `/ready` says of it at `NOW`.
const NOW: i64 = 1_000_000;

/// A reading in which every check passes at `NOW`.
fn all_good() -> Stats {
    Stats {
        advisories_max_age: Some(90_000),
        advisories_oldest: Some(NOW - 3_600),
        snapshot_ok: true,
        store_ok: true,
        go_lag: Some(30),
        ..Stats::default()
    }
}

fn ready_through_the_page(stats: Stats, method: &str) -> Response {
    let cache = Cache::over(move |now| Stats {
        taken: now,
        ..stats.clone()
    });
    let mut head = RequestHead::get("/ready");
    head.method = method.to_string();
    web::handle_full(head, &cache, NOW, None, None, None, None)
}

#[test]
fn ready_says_so_when_nothing_fails_and_carries_nothing() {
    let out = ready_through_the_page(all_good(), "GET");
    assert_eq!(
        (out.status, body(&out)),
        (200, "{\"status\":\"ready\"}".to_string())
    );
    assert_eq!(header(&out, "Content-Type"), Some("application/json"));
    assert!(header(&out, "Set-Cookie").is_none());
    assert!(!body(&out).contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn not_ready_is_a_503_that_names_each_failing_check() {
    let stats = Stats {
        advisories_oldest: None,
        store_ok: false,
        ..all_good()
    };
    let out = ready_through_the_page(stats, "GET");
    assert_eq!(out.status, 503);
    assert_eq!(
        body(&out),
        "{\"status\":\"not_ready\",\"failing\":[\"advisories\",\"store\"]}"
    );
    assert_eq!(header(&out, "Content-Type"), Some("application/json"));
    assert!(header(&out, "Set-Cookie").is_none());
}

#[test]
fn ready_head_has_the_status_and_no_body_and_other_methods_are_refused() {
    let down = Stats {
        snapshot_ok: false,
        ..all_good()
    };
    let head = ready_through_the_page(down, "HEAD");
    assert_eq!(head.status, 503);
    assert!(head.body.is_empty());
    let post = ready_through_the_page(all_good(), "POST");
    assert_eq!(post.status, 405);
    assert_eq!(header(&post, "Allow"), Some("GET, HEAD"));
}

#[test]
fn each_check_fails_on_its_own_and_only_past_its_limit() {
    let with = |f: fn(&mut Stats)| {
        let mut s = all_good();
        f(&mut s);
        web::failing(&s, NOW)
    };
    assert!(web::failing(&all_good(), NOW).is_empty());
    // Advisory data: no data, or older than the limit; exactly the limit is fine.
    assert_eq!(with(|s| s.advisories_oldest = None), ["advisories"]);
    assert!(with(|s| s.advisories_oldest = Some(NOW - 90_000)).is_empty());
    assert_eq!(
        with(|s| s.advisories_oldest = Some(NOW - 90_001)),
        ["advisories"]
    );
    // Nothing refreshes it: not judged, however old.
    assert!(
        with(|s| {
            s.advisories_max_age = None;
            s.advisories_oldest = None;
        })
        .is_empty()
    );
    assert_eq!(with(|s| s.snapshot_ok = false), ["snapshot"]);
    assert_eq!(with(|s| s.store_ok = false), ["store"]);
    // The Go index: 15 minutes behind is fine, one second more is not; unused is fine.
    assert!(with(|s| s.go_lag = Some(900)).is_empty());
    assert_eq!(with(|s| s.go_lag = Some(901)), ["go_index"]);
    assert!(with(|s| s.go_lag = None).is_empty());
}

#[test]
fn a_reading_that_was_not_taken_is_not_ready() {
    assert_eq!(web::failing(&Stats::default(), NOW), ["snapshot", "store"]);
}

#[test]
fn the_advisory_limit_is_two_refreshes_and_an_hour_and_off_without_a_refresh() {
    assert_eq!(web::advisory_max_age(0), None);
    assert_eq!(web::advisory_max_age(86_400), Some(2 * 86_400 + 3_600));
    assert_eq!(web::advisory_max_age(u64::MAX), Some(i64::MAX));
}

#[test]
fn only_slash_ready_is_the_ready_path() {
    for (target, is) in [
        ("/ready", true),
        ("/ready?x=1", true),
        ("/readyz", false),
        ("/ready/x", false),
        ("/health", false),
        ("/", false),
    ] {
        assert_eq!(web::is_ready_path(target), is, "{target}");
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

#[test]
fn the_list_pages_searches_and_sorts_without_a_500() {
    let (_dir, d) = fixture();
    // Search is case-insensitive and literal; no match is an empty list.
    assert!(body(&get(Some(&d), "/artifacts?q=LEFT-PAD&state=", None)).contains("left-pad"));
    let none = body(&get(Some(&d), "/artifacts?q=a.*b&state=", None));
    assert!(none.contains("0 packages"));
    // Unknown sort, direction, page and size fall back; they are not errors.
    let odd = get(
        Some(&d),
        "/artifacts?state=&sort=bogus&dir=sideways&page=999999&per_page=0",
        None,
    );
    assert_eq!(odd.status, 200);
    // per_page=0 is one row a page, so the far page clamps to the last.
    assert!(body(&odd).contains("page 2 of 2 (2 total)"));
    // Sorting by a column links headers that keep the filters.
    let sorted = body(&get(
        Some(&d),
        "/artifacts?eco=npm&sort=package&dir=asc",
        None,
    ));
    assert!(sorted.contains("sort=package&amp;dir=desc"));
    assert!(sorted.contains("eco=npm"));
}

#[test]
fn the_dashboard_says_how_mixed_packages_count() {
    let (_dir, d) = fixture();
    let page = body(&get(Some(&d), "/", None));
    assert!(page.contains("counts once, under its worst state"));
}
