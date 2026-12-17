//! The admin screens (#309): the rules of the policy in force, and what the
//! baseline decides for a version the server has a record of. Read-only.

use crate::tmp::TempDir;
use sluis_core::book::Draft;
use sluis_core::http::request::RequestHead;
use sluis_core::http::response::Response;
use sluis_core::http::server::{Peer, Request};
use sluis_core::logs::{Log, SyncPolicy};
use sluis_core::model::{InstallCode, NativeHash};
use sluis_core::osv::db::Advisories;
use sluis_core::policy::baseline::{self, Verdict};
use sluis_core::policy::watch::Watched;
use sluis_core::policy::{self, Policy};
use sluis_core::record::State;
use sluis_core::registry::Registry;
use sluis_core::web::{self, Admin, Cache, Stats};
use std::sync::Arc;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn body(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

fn cache() -> Cache<impl Fn(i64) -> Stats> {
    Cache::over(|now| Stats {
        taken: now,
        ..Stats::default()
    })
}

const NOW: i64 = 2_000_000_000;

/// A book with `left-pad@2.0.0` (released, old) and `<b>evil@1.0.0` (a name
/// that needs escaping), and an admin view over `policy`.
fn fixture(policy: Policy) -> (TempDir, Admin) {
    let (dir, book) = crate::book::test_book("admin-screen");
    let draft = |state: State, install: Option<&str>| Draft {
        sluis_sha256: None,
        native: NativeHash::Cargo(sluis_core::hash::Sha256::of(b"x")),
        upstream_url: "https://registry.test/x".to_string(),
        published_at: Some(1_600_000_000),
        licence: None,
        yanked: None,
        install_code: install.map(str::to_string),
        advisories: Vec::new(),
        informational: Default::default(),
        state,
        reason: "stored reason".to_string(),
    };
    let id = |p: &str, v: &str| (Registry::Npm, p.to_string(), v.to_string(), None);
    ok(book.write(&id("left-pad", "2.0.0"), draft(State::Released, None)));
    ok(book.write(&id("<b>evil", "1.0.0"), draft(State::Released, None)));
    let admin = Admin {
        book,
        policy: Arc::new(Watched::fixed(policy)),
        advisories: Arc::new(Advisories::at(dir.path().join("no-osv-data"))),
        decisions: Arc::new(ok(Log::open(
            &dir.path().join("logs"),
            "decisions",
            SyncPolicy::Every,
        ))),
        enrollment: None,
        secure: false,
        scanner: None,
        fetcher: None,
        git: None,
    };
    (dir, admin)
}

fn get(admin: Option<&Admin>, path: &str) -> Response {
    web::handle_full(
        RequestHead::get(path),
        &cache(),
        NOW,
        None,
        None,
        None,
        admin,
    )
}

fn excluding(name: &str) -> Policy {
    ok(policy::parse(&format!(
        "[[exclude]]\nregistry = \"npm\"\nname = \"{name}\"\nreason = \"malicious <release>\"\ndate = 2026-01-02\n"
    )))
}

#[test]
fn the_admin_screens_exist_only_where_an_admin_view_is_given() {
    assert_eq!(get(None, "/admin").status, 404);
    assert_eq!(get(None, "/admin/explain").status, 404);
    let (_dir, admin) = fixture(Policy::default());
    assert_eq!(get(Some(&admin), "/admin").status, 200);
    let menu = body(&get(Some(&admin), "/"));
    assert!(menu.contains("href=\"/admin\""), "{menu}");
    assert!(!body(&get(None, "/")).contains("href=\"/admin\""));
}

#[test]
fn the_rules_page_lists_every_rule_and_escapes_what_is_typed_in_the_file() {
    let mut policy = excluding("left-pad");
    policy.delay_days = 9;
    let (_dir, admin) = fixture(policy);
    let html = body(&get(Some(&admin), "/admin"));
    assert!(html.contains("delay_days"), "{html}");
    assert!(html.contains("<td>9</td>"), "{html}");
    assert!(html.contains("left-pad"), "{html}");
    assert!(html.contains("2026-01-02"), "{html}");
    assert!(html.contains("malicious &lt;release&gt;"), "{html}");
    assert!(!html.contains("malicious <release>"), "{html}");
}

#[test]
fn explain_names_the_rule_that_decides() {
    let (_dir, admin) = fixture(excluding("left-pad"));
    let html = body(&get(
        Some(&admin),
        "/admin/explain?eco=npm&package=left-pad&version=2.0.0",
    ));
    assert!(html.contains("blocked it. Rule: <b>excluded</b>"), "{html}");
    // The record, which is not changed by asking, still says released.
    assert!(html.contains("The record says <b>released</b>"), "{html}");
}

#[test]
fn explain_without_advisory_data_holds_as_the_gate_does() {
    let (_dir, admin) = fixture(Policy::default());
    let html = body(&get(
        Some(&admin),
        "/admin/explain?eco=npm&package=left-pad&version=2.0.0",
    ));
    assert!(html.contains("held it. Rule: <b>advisories</b>"), "{html}");
}

#[test]
fn explain_agrees_with_the_baseline_on_the_same_facts() {
    let (_dir, admin) = fixture(excluding("left-pad"));
    let record = admin
        .book
        .records()
        .into_iter()
        .find(|r| r.package == "left-pad")
        .unwrap_or_else(|| unreachable!("the fixture wrote it"));
    let candidate = web::admin::candidate_of(&record, &admin.advisories);
    let verdict = baseline::judge(&admin.policy.in_force(), &candidate, NOW);
    let Verdict::Block(held) = verdict else {
        unreachable!("excluded must block, got {verdict:?}");
    };
    let html = body(&get(
        Some(&admin),
        "/admin/explain?eco=npm&package=left-pad&version=2.0.0",
    ));
    assert!(
        html.contains(&format!("Rule: <b>{}</b>", held.rule)),
        "{html}"
    );
}

#[test]
fn explain_says_so_for_a_version_the_server_never_saw_and_writes_nothing() {
    let (_dir, admin) = fixture(Policy::default());
    let before = admin.book.records().len();
    let html = body(&get(
        Some(&admin),
        "/admin/explain?eco=npm&package=nothing&version=1.0.0",
    ));
    assert!(html.contains("has no record of that version"), "{html}");
    // The form alone, with no package asked about.
    assert!(body(&get(Some(&admin), "/admin/explain")).contains("<form"));
    assert_eq!(admin.book.records().len(), before);
}

#[test]
fn what_is_asked_for_is_escaped() {
    let (_dir, admin) = fixture(Policy::default());
    let html = body(&get(
        Some(&admin),
        "/admin/explain?eco=npm&package=%3Cb%3Eevil&version=1.0.0",
    ));
    assert!(html.contains("&lt;b&gt;evil"), "{html}");
    assert!(!html.contains("<b>evil"), "{html}");
}

#[test]
fn the_admin_screens_are_read_only() {
    let (_dir, admin) = fixture(Policy::default());
    let mut post = RequestHead::get("/admin");
    post.method = "POST".to_string();
    let r = web::handle_full(post, &cache(), NOW, None, None, None, Some(&admin));
    assert_eq!(r.status, 405);
}

#[test]
fn a_records_install_code_text_reads_back() {
    let code = InstallCode {
        build: true,
        startup: vec!["a.pth".to_string(), "b.pth".to_string()],
    };
    let text = code.describe().unwrap_or_default();
    assert_eq!(InstallCode::from_description(&text), code);
    assert_eq!(InstallCode::from_description(""), InstallCode::default());
    let only_pth = InstallCode {
        build: false,
        startup: vec!["x.pth".to_string()],
    };
    let text = only_pth.describe().unwrap_or_default();
    assert_eq!(InstallCode::from_description(&text), only_pth);
}

// --- the write routes (#309, ADR-0027) ---

const SESSION: &str = "cookie-value";

/// An admin view over a policy file in the temp dir holding `text`.
fn with_file(text: &str) -> (TempDir, Admin, std::path::PathBuf) {
    let (dir, mut admin) = fixture(Policy::default());
    let path = dir.path().join("sluis-policy.toml");
    ok(std::fs::write(&path, text));
    admin.policy = Arc::new(ok(Watched::open(&path, true)));
    (dir, admin, path)
}

fn token() -> String {
    web::admin_form_token(SESSION)
}

fn hash_of(path: &std::path::Path) -> String {
    web::admin_file_hash(&std::fs::read_to_string(path).unwrap_or_default())
}

/// The session cookie as the browser sends it: `__Host-` over https.
fn session_cookie(admin: &Admin) -> String {
    let name = if admin.secure {
        "__Host-sluis_session"
    } else {
        "sluis_session"
    };
    format!("{name}={SESSION}")
}

fn post(admin: &Admin, path: &str, form: &str) -> Response {
    let mut head = RequestHead::get(path);
    head.method = "POST".to_string();
    head.headers
        .push(("Cookie".to_string(), session_cookie(admin)));
    let request = Request {
        head,
        body: form.as_bytes().to_vec(),
        peer: Peer::default(),
    };
    web::admin_write(admin, &request, "okta|sub-1", NOW)
}

fn with_session(admin: &Admin, path: &str) -> Response {
    let mut head = RequestHead::get(path);
    head.headers
        .push(("Cookie".to_string(), session_cookie(admin)));
    web::handle_full(head, &cache(), NOW, None, None, None, Some(admin))
}

fn exclude_form(path: &std::path::Path, extra: &str) -> String {
    format!(
        "form={}&hash={}&do=exclude&eco=npm&name=left-pad&versions=2.*&reason=bad+release{extra}",
        token(),
        hash_of(path)
    )
}

#[test]
fn a_signed_in_admin_adds_an_exclusion_and_it_is_recorded_with_who_and_the_hashes() {
    let (_dir, admin, path) = with_file("delay_days = 3\n");
    let before = hash_of(&path);
    let r = post(&admin, "/admin/policy", &exclude_form(&path, ""));
    assert_eq!(r.status, 303, "{}", body(&r));
    let text = ok(std::fs::read_to_string(&path));
    assert!(text.starts_with("delay_days = 3\n"), "{text}");
    assert!(text.contains("name = \"left-pad\""), "{text}");
    assert!(text.contains("reason = \"bad release\""), "{text}");
    let events = ok(admin.decisions.recent(10));
    let event = events
        .iter()
        .find(|e| e.get("event").and_then(|v| v.as_str()) == Some("admin"));
    let event = event.unwrap_or_else(|| unreachable!("no admin record: {events:?}"));
    let field = |k: &str| event.get(k).and_then(|v| v.as_str()).map(str::to_string);
    // A human is named by the Okta `sub` and the session, never an address
    // (#472).
    assert_eq!(field("identity-kind").as_deref(), Some("human"));
    assert_eq!(field("okta-sub").as_deref(), Some("okta|sub-1"));
    assert_eq!(field("name").as_deref(), Some("okta|sub-1"));
    assert_eq!(field("session-id").map(|s| s.len()), Some(16));
    assert!(field("who").is_none() && field("ip").is_none());
    assert_eq!(field("action").as_deref(), Some("exclude"));
    assert_eq!(field("reason").as_deref(), Some("bad release"));
    assert_eq!(field("before"), Some(before));
    assert_eq!(field("after"), Some(hash_of(&path)));
}

#[test]
fn over_https_the_session_is_the_host_prefixed_cookie() {
    let (_dir, mut admin, path) = with_file("");
    admin.secure = true;
    let page = body(&with_session(&admin, "/admin"));
    assert!(
        page.contains(&token()),
        "the form carries this session's token"
    );
    assert_eq!(
        post(&admin, "/admin/policy", &exclude_form(&path, "")).status,
        303
    );
    // The plain name is not a session there: a sibling site could have set it.
    let mut head = RequestHead::get("/admin/policy");
    head.method = "POST".to_string();
    head.headers
        .push(("Cookie".to_string(), format!("sluis_session={SESSION}")));
    let request = Request {
        head,
        body: exclude_form(&path, "").into_bytes(),
        peer: Peer::default(),
    };
    assert_eq!(
        web::admin_write(&admin, &request, "okta|sub-1", NOW).status,
        403
    );
}

#[test]
fn a_write_without_this_sessions_form_token_changes_nothing() {
    let (_dir, admin, path) = with_file("");
    let form = exclude_form(&path, "").replace(&token(), "forged");
    assert_eq!(post(&admin, "/admin/policy", &form).status, 403);
    assert_eq!(ok(std::fs::read_to_string(&path)), "");
    assert!(ok(admin.decisions.recent(10)).is_empty());
}

#[test]
fn a_write_after_the_file_changed_is_refused_and_shows_the_file_as_it_is() {
    let (_dir, admin, path) = with_file("");
    let form = exclude_form(&path, "");
    ok(std::fs::write(&path, "delay_days = 9\n"));
    let r = post(&admin, "/admin/policy", &form);
    assert_eq!(r.status, 409);
    assert!(
        body(&r).contains("changed since this page was loaded"),
        "{}",
        body(&r)
    );
    assert_eq!(ok(std::fs::read_to_string(&path)), "delay_days = 9\n");
    assert!(ok(admin.decisions.recent(10)).is_empty());
}

#[test]
fn a_write_needs_a_reason() {
    let (_dir, admin, path) = with_file("");
    let form = exclude_form(&path, "").replace("reason=bad+release", "reason=+");
    assert_eq!(post(&admin, "/admin/policy", &form).status, 400);
    assert_eq!(ok(std::fs::read_to_string(&path)), "");
}

#[test]
fn an_edit_the_policy_refuses_changes_nothing_and_says_why() {
    let (_dir, admin, path) = with_file("");
    let form = exclude_form(&path, "").replace("eco=npm", "eco=nope");
    let r = post(&admin, "/admin/policy", &form);
    assert_eq!(r.status, 400);
    assert!(body(&r).contains("unknown registry"), "{}", body(&r));
    assert_eq!(ok(std::fs::read_to_string(&path)), "");
    assert!(ok(admin.decisions.recent(10)).is_empty());
}

#[test]
fn allowances_and_removals_go_through_the_same_edits_as_the_cli() {
    let (_dir, admin, path) = with_file("");
    let form = |action: &str, fields: &str| {
        format!(
            "form={}&hash={}&do={action}&reason=ok&{fields}",
            token(),
            hash_of(&path)
        )
    };
    assert_eq!(
        post(
            &admin,
            "/admin/policy",
            &form("allow-name", "eco=npm&name=lodahs")
        )
        .status,
        303
    );
    assert_eq!(
        post(
            &admin,
            "/admin/policy",
            &form(
                "allow-source",
                "name=left-pad&source=git%2Bhttps%3A%2F%2Fx.test%2Fr"
            )
        )
        .status,
        303
    );
    let text = ok(std::fs::read_to_string(&path));
    assert!(
        text.contains("[[allow_name]]") && text.contains("[[allow_source]]"),
        "{text}"
    );
    assert_eq!(
        post(
            &admin,
            "/admin/policy",
            &form("unallow-name", "eco=npm&name=lodahs")
        )
        .status,
        303
    );
    assert_eq!(
        post(
            &admin,
            "/admin/policy",
            &form(
                "unallow-source",
                "name=left-pad&source=git%2Bhttps%3A%2F%2Fx.test%2Fr"
            )
        )
        .status,
        303
    );
    assert!(!ok(std::fs::read_to_string(&path)).contains("[["));
}

#[test]
fn the_rules_page_carries_forms_only_for_a_session_and_a_writable_file() {
    let (_dir, admin, path) = with_file("");
    let anon = body(&get(Some(&admin), "/admin"));
    assert!(!anon.contains("name=\"form\""), "{anon}");
    assert!(anon.contains("Read-only"), "{anon}");
    let page = body(&with_session(&admin, "/admin"));
    assert!(page.contains(&format!("value=\"{}\"", token())), "{page}");
    assert!(
        page.contains(&format!("value=\"{}\"", hash_of(&path))),
        "{page}"
    );
    use std::os::unix::fs::PermissionsExt;
    ok(std::fs::set_permissions(
        &path,
        std::fs::Permissions::from_mode(0o444),
    ));
    let locked = body(&with_session(&admin, "/admin"));
    assert!(locked.contains("Read-only"), "{locked}");
    assert!(!locked.contains("name=\"form\""), "{locked}");
    assert_eq!(
        post(&admin, "/admin/policy", &exclude_form(&path, "")).status,
        403
    );
}

#[test]
fn a_policy_file_in_a_directory_that_takes_no_new_file_is_read_only_not_a_500() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, admin, path) = with_file("");
    // A `:ro` bind mount: the file's own mode bits are writable, the
    // directory takes no new file (the write is a temp file and a rename).
    ok(std::fs::set_permissions(
        dir.path(),
        std::fs::Permissions::from_mode(0o555),
    ));
    let page = body(&with_session(&admin, "/admin"));
    let status = post(&admin, "/admin/policy", &exclude_form(&path, "")).status;
    ok(std::fs::set_permissions(
        dir.path(),
        std::fs::Permissions::from_mode(0o755),
    ));
    assert!(page.contains("Read-only"), "{page}");
    assert!(!page.contains("name=\"form\""), "{page}");
    assert_eq!(status, 403);
}

#[test]
fn a_version_is_recalled_from_its_explain_page_and_recorded() {
    let (_dir, admin) = fixture(Policy::default());
    let page = body(&with_session(
        &admin,
        "/admin/explain?eco=npm&package=left-pad&version=2.0.0",
    ));
    assert!(page.contains("name=\"was\" value=\"released\""), "{page}");
    let form = format!(
        "form={}&eco=npm&package=left-pad&version=2.0.0&was=released&do=recall&reason=seen+in+the+wild",
        token()
    );
    let r = post(&admin, "/admin/state", &form);
    assert_eq!(r.status, 303, "{}", body(&r));
    let id = (
        Registry::Npm,
        "left-pad".to_string(),
        "2.0.0".to_string(),
        None,
    );
    let record = admin
        .book
        .record(&id)
        .unwrap_or_else(|| unreachable!("record"));
    assert_eq!(record.state, State::Recalled);
    assert!(record.reason.contains("okta|sub-1"), "{}", record.reason);
    let events = ok(admin.decisions.recent(10));
    assert!(
        events
            .iter()
            .any(|e| e.get("event").and_then(|v| v.as_str()) == Some("admin")
                && e.get("okta-sub").and_then(|v| v.as_str()) == Some("okta|sub-1")),
        "{events:?}"
    );
    let audit = events
        .iter()
        .find(|e| e.get("action").and_then(|v| v.as_str()) == Some("recall"))
        .unwrap_or_else(|| unreachable!("no recall record: {events:?}"));
    assert_eq!(
        audit.get("before").and_then(|v| v.as_str()),
        Some("released")
    );
    assert_eq!(
        audit.get("after").and_then(|v| v.as_str()),
        Some("recalled")
    );
    // The page it saw is stale now: the same form again is refused.
    assert_eq!(post(&admin, "/admin/state", &form).status, 409);
}

/// An admin view with enrollment on: records in the temp dir.
fn with_enrollment() -> (TempDir, Admin) {
    let (dir, mut admin) = fixture(Policy::default());
    let records = ok(sluis_core::enroll::Enrollments::open(
        &dir.path().join("enroll"),
    ));
    admin.enrollment = Some(web::EnrollAdmin {
        records,
        files: sluis_core::serverconfig::EnrollFiles {
            ca: dir.path().join("ca.pem"),
            key: dir.path().join("ca.key"),
        },
        crl: (dir.path().join("a.crl"), dir.path().join("b.crl")),
        fingerprint: "ab".repeat(32),
        control_url: String::new(),
    });
    (dir, admin)
}

fn invite_form(extra: &str) -> String {
    format!(
        "form={}&name=laptop&url=https%3A%2F%2Fsluis.test%3A8443&hours=2&reason=new+laptop{extra}",
        token()
    )
}

fn secret_in(page: &str) -> String {
    let start = page.find("sluis-invite:").unwrap_or_default();
    let tail = page.get(start..).unwrap_or_default();
    tail.split('<').next().unwrap_or_default().to_string()
}

#[test]
fn an_invitation_is_minted_once_shown_once_and_recorded() {
    let (_dir, admin) = with_enrollment();
    let r = post(&admin, "/admin/invite", &invite_form(""));
    assert_eq!(r.status, 200, "{}", body(&r));
    let page = body(&r);
    let invitation = secret_in(&page);
    assert!(invitation.starts_with("sluis-invite:https://sluis.test:8443#"));
    let secret = invitation
        .rsplit(':')
        .next()
        .unwrap_or_default()
        .to_string();
    assert!(secret.len() >= 16, "{invitation}");
    // The same line is offered as a file.
    assert!(page.contains("download=\"laptop.invite\""), "{page}");
    assert!(
        page.contains("href=\"data:text/plain;charset=utf-8,sluis-invite%3A"),
        "{page}"
    );
    // No page shows it again.
    for path in ["/admin/invitations", "/admin/clients", "/admin"] {
        let again = body(&with_session(&admin, path));
        assert!(!again.contains(&secret), "{path} leaks the secret");
    }
    assert!(body(&with_session(&admin, "/admin/invitations")).contains("laptop"));
    let events = ok(admin.decisions.recent(10));
    let audit = events
        .iter()
        .find(|e| e.get("action").and_then(|v| v.as_str()) == Some("mint-invitation"))
        .unwrap_or_else(|| unreachable!("no record: {events:?}"));
    assert_eq!(
        audit.get("okta-sub").and_then(|v| v.as_str()),
        Some("okta|sub-1")
    );
    assert_eq!(
        audit.get("subject").and_then(|v| v.as_str()),
        Some("laptop")
    );
    assert!(!format!("{audit:?}").contains(&secret));
}

/// The Clients screen lists who holds an unused token with its expiry, and
/// Expire there withdraws it and returns to the Clients screen.
#[test]
fn the_clients_screen_shows_open_tokens_and_expires_them() {
    let (_dir, admin) = with_enrollment();
    assert_eq!(post(&admin, "/admin/invite", &invite_form("")).status, 200);
    let page = body(&with_session(&admin, "/admin/clients"));
    assert!(page.contains("<td>laptop</td><td class=\"nw\">"), "{page}");
    assert!(!page.contains("no open tokens"), "{page}");
    assert!(page.contains("Expire</button>"), "{page}");
    let id = page
        .split("name=\"id\" value=\"")
        .nth(1)
        .and_then(|t| t.split('"').next())
        .unwrap_or_else(|| unreachable!("no expire form: {page}"))
        .to_string();
    let form = format!("form={}&id={id}&from=clients&reason=changed+mind", token());
    let r = post(&admin, "/admin/invite/withdraw", &form);
    assert_eq!(r.status, 303);
    assert!(
        r.headers
            .iter()
            .any(|(k, v)| k == "Location" && v.starts_with("/admin/clients?done=")),
        "{:?}",
        r.headers
    );
    assert!(body(&with_session(&admin, "/admin/clients")).contains("no open tokens"));
}

/// Clients (with the mint form) is in the menu, Invitations is not, Admin is last.
#[test]
fn the_menu_has_clients_not_invitations_and_ends_with_admin() {
    let (_dir, admin) = with_enrollment();
    let page = body(&with_session(&admin, "/admin/clients"));
    let at = |label: &str| page.find(&format!(">{label}</a>")).unwrap_or(usize::MAX);
    assert!(at("Overview") < at("Clients"), "{page}");
    assert!(at("Clients") < at("Admin"), "{page}");
    assert!(page.contains("Mint an invitation"), "{page}");
    assert!(!page.contains(">Invitations</a>"), "{page}");
}

/// #332: the mint form starts with the control URL the server was told, and
/// is empty (and required) where it was not.
#[test]
fn the_mint_form_prefills_the_control_url() {
    let (_dir, mut admin) = with_enrollment();
    let page = body(&with_session(&admin, "/admin/clients"));
    assert!(page.contains("name=\"url\" value=\"\""), "{page}");
    if let Some(e) = admin.enrollment.as_mut() {
        e.control_url = "https://sluis.example.org:7273".to_string();
    }
    let page = body(&with_session(&admin, "/admin/clients"));
    assert!(
        page.contains("name=\"url\" value=\"https://sluis.example.org:7273\""),
        "{page}"
    );
    assert!(page.contains("required"), "{page}");
}

#[test]
fn the_default_control_url_is_the_signin_host_and_the_control_port() {
    let url = web::default_control_url;
    assert_eq!(
        url("https://sluis.example.org/sso/callback", 7273),
        "https://sluis.example.org:7273"
    );
    assert_eq!(
        url("https://sluis.example.org:8443/sso/callback", 7273),
        "https://sluis.example.org:7273"
    );
    assert_eq!(url("https://[::1]:8443/cb", 7273), "https://[::1]:7273");
    assert_eq!(url("", 7273), "");
    assert_eq!(url("https:///cb", 7273), "");
}

#[test]
fn an_unused_invitation_is_withdrawn_from_its_page() {
    let (_dir, admin) = with_enrollment();
    assert_eq!(post(&admin, "/admin/invite", &invite_form("")).status, 200);
    let listing = body(&with_session(&admin, "/admin/invitations"));
    let id = listing
        .split("name=\"id\" value=\"")
        .nth(1)
        .and_then(|t| t.split('"').next())
        .unwrap_or_else(|| unreachable!("no withdraw form: {listing}"))
        .to_string();
    let form = format!("form={}&id={id}&reason=changed+mind", token());
    assert_eq!(post(&admin, "/admin/invite/withdraw", &form).status, 303);
    let after = body(&with_session(&admin, "/admin/invitations"));
    assert!(!after.contains(&format!("value=\"{id}\"")), "{after}");
    assert_eq!(post(&admin, "/admin/invite/withdraw", &form).status, 409);
}

#[test]
fn enrollment_writes_need_the_token_a_reason_and_a_sane_lifetime() {
    let (_dir, admin) = with_enrollment();
    let forged = invite_form("").replace(&token(), "forged");
    assert_eq!(post(&admin, "/admin/invite", &forged).status, 403);
    let no_reason = invite_form("").replace("reason=new+laptop", "reason=");
    assert_eq!(post(&admin, "/admin/invite", &no_reason).status, 400);
    let long = invite_form("").replace("hours=2", "hours=99");
    assert_eq!(post(&admin, "/admin/invite", &long).status, 400);
    assert!(ok(admin.decisions.recent(10)).is_empty());
}

/// A URL the invitation format cannot name is refused, and the invitation
/// minted for it is withdrawn again.
#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_enrolling_mint_1ccf2461__v1_a_url_with_a_space_is_refused_and_withdrawn() {
    let (_dir, admin) = with_enrollment();
    let form = invite_form("").replace(
        "url=https%3A%2F%2Fsluis.test%3A8443",
        "url=https%3A%2F%2Fsluis.test%2Fa%20b",
    );
    assert_eq!(post(&admin, "/admin/invite", &form).status, 400);
    let listing = body(&with_session(&admin, "/admin/invitations"));
    assert!(!listing.contains("laptop"), "{listing}");
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_enrolling_mint_1ccf2461__v2_a_server_url_is_accepted() {
    let (_dir, admin) = with_enrollment();
    assert_eq!(post(&admin, "/admin/invite", &invite_form("")).status, 200);
}

#[test]
fn the_enrollment_screens_exist_only_where_enrollment_is_on() {
    let (_dir, admin) = fixture(Policy::default());
    for path in ["/admin/invitations", "/admin/clients"] {
        let off = with_session(&admin, path);
        assert_eq!(off.status, 200, "an explanation, not a missing page");
        assert!(body(&off).contains("init-enroll"), "{}", body(&off));
    }
    assert_eq!(post(&admin, "/admin/invite", &invite_form("")).status, 404);
}

#[test]
fn a_state_change_for_a_version_without_a_record_is_refused() {
    let (_dir, admin) = fixture(Policy::default());
    let form = format!(
        "form={}&eco=npm&package=ghost&version=1.0.0&was=released&do=block&reason=x",
        token()
    );
    assert_eq!(post(&admin, "/admin/state", &form).status, 404);
}

// == fetch and vet (#387) ====================================================

fn fetch_form_for(eco: &str, package: &str, version: &str) -> String {
    format!(
        "form={}&eco={eco}&package={package}&version={version}&reason=needed+for+build",
        token()
    )
}

/// An admin whose gate has nothing behind it: a fetch reaches the gate and
/// finds no upstream, so it leaves no record (the full path, with a record,
/// is tested against a real server in `sso.rs`).
fn fetching() -> (TempDir, Admin) {
    let (dir, mut admin) = fixture(Policy::default());
    let gone = {
        let listener = ok(std::net::TcpListener::bind(("127.0.0.1", 0)));
        ok(listener.local_addr()).port()
    };
    let gate = sluis_core::gate::Gate::in_front_of(
        sluis_core::protocol::LayerAddr {
            host: "127.0.0.1".to_string(),
            port: gone,
        },
        sluis_core::http::Limits::standard(),
        Arc::clone(&admin.book),
    );
    admin.fetcher = Some(web::Fetcher::new(Arc::new(gate)));
    (dir, admin)
}

#[test]
fn the_fetch_paths_are_the_ones_a_package_manager_asks_for() {
    use sluis_core::web::admin_fetch_path as path;
    assert_eq!(
        path(Registry::Cargo, "cfg-if", "1.0.0").as_deref(),
        Some("/cargo/dl/cfg-if/1.0.0/download")
    );
    assert_eq!(
        path(Registry::Npm, "left-pad", "1.3.0").as_deref(),
        Some("/npm/left-pad/-/left-pad-1.3.0.tgz")
    );
    assert_eq!(
        path(Registry::Npm, "@scope/pkg", "2.0.0-rc.1+b5").as_deref(),
        Some("/npm/@scope/pkg/-/pkg-2.0.0-rc.1+b5.tgz")
    );
    for bad in [
        (Registry::Npm, "../x", "1.0.0"),
        (Registry::Npm, "a/b", "1.0.0"),
        (Registry::Npm, "@s/../x", "1.0.0"),
        (Registry::Cargo, "a/b", "1.0.0"),
        (Registry::Cargo, "ok", "1.0/../x"),
        (Registry::Cargo, "", "1.0.0"),
        (Registry::Cargo, "ok", ""),
        (Registry::Pypi, "requests", "2.0.0"),
        (Registry::Go, "golang.org/x/text", "v0.1.0"),
    ] {
        assert_eq!(path(bad.0, bad.1, bad.2), None, "{bad:?}");
    }
}

#[test]
fn a_version_without_a_record_offers_fetch_and_vet_only_to_a_session_that_can() {
    let (_dir, admin) = fetching();
    let page = body(&with_session(
        &admin,
        "/admin/explain?eco=npm&package=ghost&version=1.0.0",
    ));
    assert!(page.contains("Fetch and vet"), "{page}");
    let (_dir, plain) = fixture(Policy::default());
    let page = body(&with_session(
        &plain,
        "/admin/explain?eco=npm&package=ghost&version=1.0.0",
    ));
    assert!(!page.contains("Fetch and vet"), "{page}");
}

#[test]
fn a_fetch_is_recorded_first_with_who_and_a_fetch_that_leaves_no_record_is_failed() {
    let (_dir, admin) = fetching();
    let r = post(
        &admin,
        "/admin/fetch",
        &fetch_form_for("npm", "ghost", "1.0.0"),
    );
    assert_eq!(r.status, 502, "{}", body(&r));
    let events = ok(admin.decisions.recent(10));
    let actions: Vec<(String, String)> = events
        .iter()
        .map(|e| {
            let f = |k: &str| e.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
            (f("action"), f("okta-sub"))
        })
        .collect();
    assert!(
        actions.contains(&("fetch".to_string(), "okta|sub-1".to_string())),
        "{actions:?}"
    );
    assert!(actions.iter().any(|(a, _)| a == "failed"), "{actions:?}");
    let text = format!("{events:?}");
    assert!(text.contains("needed for build"), "{text}");
    assert!(text.contains("pkg:npm/ghost@1.0.0"), "{text}");
}

#[test]
fn a_fetch_is_refused_for_a_stale_page_a_plain_registry_or_a_server_that_cannot() {
    let (_dir, admin) = fetching();
    // The page is stale: the version has a record now.
    let r = post(
        &admin,
        "/admin/fetch",
        &fetch_form_for("npm", "left-pad", "2.0.0"),
    );
    assert_eq!(r.status, 409, "{}", body(&r));
    // PyPI and Go are not fetched from here.
    let r = post(
        &admin,
        "/admin/fetch",
        &fetch_form_for("pypi", "requests", "2.0.0"),
    );
    assert_eq!(r.status, 400, "{}", body(&r));
    let r = post(
        &admin,
        "/admin/fetch",
        &fetch_form_for("npm", "..%2Fx", "1.0.0"),
    );
    assert_eq!(r.status, 400, "{}", body(&r));
    assert!(
        ok(admin.decisions.recent(10)).is_empty(),
        "nothing was recorded or fetched"
    );
    // No gate to ask.
    let (_dir, plain) = fixture(Policy::default());
    let r = post(
        &plain,
        "/admin/fetch",
        &fetch_form_for("npm", "ghost", "1.0.0"),
    );
    assert_eq!(r.status, 404, "{}", body(&r));
    // The form token and the reason are required, as for every write.
    let r = post(
        &admin,
        "/admin/fetch",
        "form=nope&eco=npm&package=ghost&version=1.0.0&reason=x",
    );
    assert_eq!(r.status, 403, "{}", body(&r));
    let r = post(
        &admin,
        "/admin/fetch",
        &format!(
            "form={}&eco=npm&package=ghost&version=1.0.0&reason=",
            token()
        ),
    );
    assert_eq!(r.status, 400, "{}", body(&r));
}

// == MC/DC vectors (ADR-0011) for the admin decisions ========================

// web_admin_answer_c04e1c2d: !package.is_empty() && !version.is_empty()
#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_admin_answer_c04e1c2d__v1_package_and_version_are_given() {
    let (_dir, admin) = fixture(Policy::default());
    let page = body(&get(
        Some(&admin),
        "/admin/explain?eco=npm&package=left-pad&version=2.0.0",
    ));
    assert!(page.contains("left-pad"), "{page}");
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_admin_answer_c04e1c2d__v2_a_package_without_a_version_asks_nothing() {
    let (_dir, admin) = fixture(Policy::default());
    let page = body(&get(
        Some(&admin),
        "/admin/explain?eco=npm&package=left-pad",
    ));
    assert!(!page.contains("no record of that version"), "{page}");
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_admin_answer_c04e1c2d__v3_no_package_asks_nothing() {
    let (_dir, admin) = fixture(Policy::default());
    let page = body(&get(Some(&admin), "/admin/explain?eco=npm&version=2.0.0"));
    assert!(!page.contains("no record of that version"), "{page}");
}

// web_admin_write_write_486f2882: reason.is_empty() || too long
#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_admin_write_write_486f2882__v1_an_empty_reason_is_refused() {
    let (_dir, admin, path) = with_file("");
    let form = exclude_form(&path, "").replace("reason=bad+release", "reason=");
    assert_eq!(post(&admin, "/admin/policy", &form).status, 400);
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_admin_write_write_486f2882__v2_a_reason_over_500_is_refused() {
    let (_dir, admin, path) = with_file("");
    let long = "x".repeat(501);
    let form = exclude_form(&path, "").replace("reason=bad+release", &format!("reason={long}"));
    assert_eq!(post(&admin, "/admin/policy", &form).status, 400);
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_admin_write_write_486f2882__v3_a_fair_reason_goes_through() {
    let (_dir, admin, path) = with_file("");
    let form = exclude_form(&path, "");
    assert_eq!(post(&admin, "/admin/policy", &form).status, 303);
}

// web_admin_write_state_change_8086a1e8: target == Released && blocked
fn state_form_for(was: &str, action: &str) -> String {
    format!(
        "form={}&eco=npm&package=left-pad&version=2.0.0&was={was}&do={action}&reason=because",
        token()
    )
}

fn left_pad() -> (Registry, String, String, Option<String>) {
    (
        Registry::Npm,
        "left-pad".to_string(),
        "2.0.0".to_string(),
        None,
    )
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_admin_write_state_change_8086a1e8__v1_a_blocked_version_goes_the_exception_way() {
    // No bytes were kept for the fixture, so the exception is refused and the block stands.
    let (_dir, admin) = fixture(Policy::default());
    ok(admin.book.set_state(&left_pad(), State::Blocked, "policy"));
    let r = post(
        &admin,
        "/admin/state",
        &state_form_for("blocked", "release"),
    );
    assert_eq!(r.status, 409, "{}", body(&r));
    let state = admin.book.record(&left_pad()).map(|r| r.state);
    assert_eq!(state, Some(State::Blocked));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_admin_write_state_change_8086a1e8__v2_a_recalled_version_is_released_plainly() {
    // Releasing needs kept bytes; with none the plain release is refused and the recall stands.
    let (_dir, admin) = fixture(Policy::default());
    ok(admin.book.set_state(&left_pad(), State::Recalled, "policy"));
    let r = post(
        &admin,
        "/admin/state",
        &state_form_for("recalled", "release"),
    );
    assert_eq!(r.status, 409, "{}", body(&r));
    let state = admin.book.record(&left_pad()).map(|r| r.state);
    assert_eq!(state, Some(State::Recalled));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_admin_write_state_change_8086a1e8__v3_a_block_is_a_plain_state_change() {
    let (_dir, admin) = fixture(Policy::default());
    let r = post(&admin, "/admin/state", &state_form_for("released", "block"));
    assert_eq!(r.status, 303, "{}", body(&r));
    let state = admin.book.record(&left_pad()).map(|r| r.state);
    assert_eq!(state, Some(State::Blocked));
}

fn cut_form(path: &std::path::Path, fields: &str) -> String {
    format!(
        "form={}&hash={}&do=cut&reason=incident&{fields}",
        token(),
        hash_of(path)
    )
}

#[test]
fn the_kill_switch_is_activated_and_lifted_and_both_are_recorded() {
    let (_dir, admin, path) = with_file("delay_days = 3\n");
    let r = post(
        &admin,
        "/admin/policy",
        &cut_form(&path, "kind=registry&value=pypi&confirm=yes"),
    );
    assert_eq!(r.status, 303, "{}", body(&r));
    let text = ok(std::fs::read_to_string(&path));
    assert!(text.starts_with("delay_days = 3\n"), "{text}");
    assert!(
        text.contains("[[cut]]\nregistry = \"pypi\"\nreason = \"incident\""),
        "{text}"
    );
    let page = body(&with_session(&admin, "/admin"));
    assert!(page.contains("registry pypi"));
    assert!(page.contains("<button>Lift</button>"));
    let lift = format!(
        "form={}&hash={}&do=uncut&reason=resolved&kind=registry&value=pypi&confirm=yes",
        token(),
        hash_of(&path)
    );
    assert_eq!(post(&admin, "/admin/policy", &lift).status, 303);
    assert!(!ok(std::fs::read_to_string(&path)).contains("[[cut]]"));
    let events = ok(admin.decisions.recent(10));
    let actions: Vec<String> = events
        .iter()
        .filter(|e| e.get("event").and_then(|v| v.as_str()) == Some("admin"))
        .filter_map(|e| e.get("subject").and_then(|v| v.as_str()))
        .map(str::to_string)
        .collect();
    assert!(
        actions.contains(&"cut registry pypi".to_string()),
        "{actions:?}"
    );
    assert!(
        actions.contains(&"uncut registry pypi".to_string()),
        "{actions:?}"
    );
}

#[test]
fn cutting_or_lifting_without_the_confirmation_changes_nothing() {
    let (_dir, admin, path) = with_file("");
    let before = hash_of(&path);
    let r = post(
        &admin,
        "/admin/policy",
        &cut_form(&path, "kind=registry&value=pypi"),
    );
    assert_eq!(r.status, 400, "{}", body(&r));
    assert!(body(&r).contains("confirm"), "{}", body(&r));
    assert_eq!(hash_of(&path), before);
    let (_dir, admin, path) = with_file("[[cut]]\nregistry = \"npm\"\nreason = \"x\"\n");
    let before = hash_of(&path);
    let lift = format!(
        "form={}&hash={before}&do=uncut&reason=ok&kind=registry&value=npm",
        token()
    );
    assert_eq!(post(&admin, "/admin/policy", &lift).status, 400);
    assert_eq!(hash_of(&path), before);
}

#[test]
fn a_cut_that_names_nothing_sensible_is_refused_and_says_why() {
    let (_dir, admin, path) = with_file("");
    let before = hash_of(&path);
    for fields in [
        "kind=registry&value=maven",
        "kind=host&value=https%3A%2F%2Fevil.test%2Fpath",
        "kind=host&value=",
        "kind=jurisdiction&value=a+very+long+jurisdiction+name",
        "kind=everything&value=all",
    ] {
        let r = post(
            &admin,
            "/admin/policy",
            &cut_form(&path, &format!("{fields}&confirm=yes")),
        );
        assert_eq!(r.status, 400, "{fields}: {}", body(&r));
        assert!(body(&r).contains("Nothing was changed"), "{fields}");
    }
    assert_eq!(hash_of(&path), before);
    let twice = cut_form(&path, "kind=host&value=Example.com&confirm=yes");
    assert_eq!(post(&admin, "/admin/policy", &twice).status, 303);
    let again = cut_form(&path, "kind=host&value=example.com&confirm=yes");
    let r = post(&admin, "/admin/policy", &again);
    assert_eq!(r.status, 400);
    assert!(body(&r).contains("already cut"), "{}", body(&r));
}

#[test]
fn the_cut_form_is_on_the_page_only_with_a_session_and_a_writable_file() {
    let (_dir, admin, _path) = with_file("");
    let anon = body(&get(Some(&admin), "/admin"));
    assert!(!anon.contains("<button>Cut</button>"), "{anon}");
    let page = body(&with_session(&admin, "/admin"));
    assert!(page.contains("<button>Cut</button>"), "{page}");
    assert!(page.contains("name=\"confirm\""), "{page}");
}

#[test]
#[mvl::partial]
fn the_help_page_is_served_with_the_admin_screens_and_covers_every_section() {
    assert_eq!(get(None, "/admin/help").status, 404);
    let (_dir, admin) = fixture(Policy::default());
    let response = get(Some(&admin), "/admin/help");
    assert_eq!(response.status, 200);
    let help = body(&response);
    let rules = body(&get(Some(&admin), "/admin"));
    for id in [
        "keys",
        "exclusions",
        "allowed-names",
        "allowed-sources",
        "internal",
        "kill-switch",
    ] {
        assert!(help.contains(&format!("id=\"{id}\"")), "no help for {id}");
        // The (i) panel on the rules page links to the matching anchor.
        assert!(
            rules.contains(&format!("href=\"/admin/help#{id}\"")),
            "no link to {id}"
        );
    }
    assert!(help.contains("sluis server reload"));
    assert!(help.contains("git</code> revert") || help.contains("git revert"));
    assert!(rules.contains("href=\"/admin/help\""));
}

fn cut_jurisdiction(value: &str) -> u16 {
    let (_dir, admin, path) = with_file("");
    let form = cut_form(
        &path,
        &format!("kind=jurisdiction&value={value}&confirm=yes"),
    );
    post(&admin, "/admin/policy", &form).status
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_admin_write_cut_target_e21d2987__v1_a_code_with_a_bad_character_is_refused() {
    assert_eq!(cut_jurisdiction("U%21"), 400);
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_admin_write_cut_target_e21d2987__v2_a_code_that_is_too_long_is_refused() {
    assert_eq!(cut_jurisdiction("ABCDEFGHIJKLMNOPQ"), 400);
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__web_admin_write_cut_target_e21d2987__v3_a_short_code_is_accepted() {
    assert_eq!(cut_jurisdiction("eu"), 303);
}

// #372: `/help` says whether this server enrolls, without a session.
#[test]
fn the_help_page_says_whether_enrollment_is_on() {
    let (_off_dir, off) = fixture(Policy::default());
    let page = body(&get(Some(&off), "/help"));
    assert!(page.contains("This server has enrollment off"));
    assert!(!page.contains("This server enrolls machines"));
    let (_on_dir, on) = with_enrollment();
    let page = body(&get(Some(&on), "/help"));
    assert!(page.contains("This server enrolls machines"));
    assert!(!page.contains("enrollment off"));
}

#[test]
fn git_owners_are_allowed_denied_and_taken_off_from_the_page() {
    let (_dir, admin, path) = with_file("");
    let form = |action: &str, fields: &str| {
        format!(
            "form={}&hash={}&do={action}&reason=ok&{fields}",
            token(),
            hash_of(&path)
        )
    };
    let go = |action: &str, fields: &str| post(&admin, "/admin/policy", &form(action, fields));
    assert_eq!(go("allow-git", "owner=MVL-Lang").status, 303);
    assert_eq!(go("deny-git", "owner=mvl-lang&repo=Bad").status, 303);
    let text = ok(std::fs::read_to_string(&path));
    assert!(
        text.contains("[[allow_git]]") && text.contains("[[deny_git]]"),
        "{text}"
    );
    // Written lower case, the host defaulted.
    assert!(
        text.contains("owner = \"mvl-lang\"") && text.contains("host = \"github.com\""),
        "{text}"
    );
    // The page lists both, each with a remove button.
    let page = body(&with_session(&admin, "/admin"));
    assert!(
        page.contains("Allowed git owners") && page.contains("Denied git owners"),
        "{page}"
    );
    assert!(page.contains("mvl-lang") && page.contains("bad"), "{page}");
    assert!(
        page.contains("value=\"unallow-git\"") && page.contains("value=\"undeny-git\""),
        "{page}"
    );
    // The same owner twice is refused, and nothing changes.
    let before = ok(std::fs::read_to_string(&path));
    let again = go("allow-git", "owner=mvl-lang");
    assert_eq!(again.status, 400);
    assert!(body(&again).contains("already allowed"), "{}", body(&again));
    assert_eq!(ok(std::fs::read_to_string(&path)), before);
    // An owner with a slash is no owner.
    assert_eq!(go("allow-git", "owner=a%2Fb").status, 400);
    assert_eq!(go("unallow-git", "owner=mvl-lang").status, 303);
    assert_eq!(go("undeny-git", "owner=mvl-lang&repo=bad").status, 303);
    assert!(!ok(std::fs::read_to_string(&path)).contains("[["));
}

// #427: the Release action on the quarantine list.
fn quarantine_fixture() -> (TempDir, Admin) {
    let (dir, admin) = fixture(Policy::default());
    let id = (
        Registry::Npm,
        "held-pkg".to_string(),
        "3.0.0".to_string(),
        None,
    );
    ok(admin.book.write(
        &id,
        Draft {
            sluis_sha256: Some(sluis_core::hash::Sha256::of(b"x")),
            native: NativeHash::Cargo(sluis_core::hash::Sha256::of(b"x")),
            upstream_url: "https://registry.test/x".to_string(),
            published_at: Some(1_600_000_000),
            licence: None,
            yanked: None,
            install_code: None,
            advisories: Vec::new(),
            informational: Default::default(),
            state: State::Quarantined,
            reason: "delay".to_string(),
        },
    ));
    (dir, admin)
}

fn list_page(admin: &Admin, cookie: Option<String>) -> String {
    list_page_at(admin, cookie, "/artifacts?state=quarantined")
}

fn list_page_at(admin: &Admin, cookie: Option<String>, path: &str) -> String {
    let details = web::Details {
        book: admin.book.clone(),
        decisions: admin.decisions.clone(),
        lister: None,
    };
    let mut head = RequestHead::get(path);
    if let Some(c) = cookie {
        head.headers.push(("Cookie".to_string(), c));
    }
    body(&web::handle_full(
        head,
        &cache(),
        NOW,
        None,
        None,
        Some(&details),
        Some(admin),
    ))
}

#[test]
fn a_quarantined_row_has_a_release_form_for_a_session_only() {
    let (_dir, admin) = quarantine_fixture();
    let page = list_page(&admin, Some(session_cookie(&admin)));
    assert!(page.contains("action=\"/admin/state\""), "{page}");
    assert!(
        page.contains("name=\"was\" value=\"quarantined\""),
        "{page}"
    );
    assert!(page.contains("value=\"held-pkg\""), "{page}");
    assert!(!list_page(&admin, None).contains("/admin/state"));
}

#[test]
fn the_release_form_is_on_a_paged_sorted_searched_list() {
    let (_dir, admin) = quarantine_fixture();
    let cookie = Some(session_cookie(&admin));
    let page = list_page_at(
        &admin,
        cookie,
        "/artifacts?state=quarantined&q=held&sort=package&dir=asc&per_page=1&page=1",
    );
    assert!(page.contains("action=\"/admin/state\""), "{page}");
    assert!(page.contains("value=\"held-pkg\""), "{page}");
}

#[test]
fn a_quarantined_version_is_released_from_the_list_and_recorded() {
    let (_dir, admin) = quarantine_fixture();
    let form = format!(
        "form={}&eco=npm&package=held-pkg&version=3.0.0&was=quarantined&do=release&reason=fixed+upstream",
        token()
    );
    // No reason, and a stale page, change nothing.
    let bare = form.replace("reason=fixed+upstream", "reason=");
    assert_eq!(post(&admin, "/admin/state", &bare).status, 400);
    let stale = form.replace("was=quarantined", "was=released");
    assert_eq!(post(&admin, "/admin/state", &stale).status, 409);
    let r = post(&admin, "/admin/state", &form);
    assert_eq!(r.status, 303, "{}", body(&r));
    let id = (
        Registry::Npm,
        "held-pkg".to_string(),
        "3.0.0".to_string(),
        None,
    );
    let record = admin
        .book
        .record(&id)
        .unwrap_or_else(|| unreachable!("record"));
    assert_eq!(record.state, State::Released);
    let events = ok(admin.decisions.recent(10));
    assert!(
        events
            .iter()
            .any(|e| e.get("action").and_then(|v| v.as_str()) == Some("release")),
        "{events:?}"
    );
}

// #428: the Release action on a quarantined version's artifact page.
fn artifact_page(admin: &Admin, package: &str, cookie: Option<String>) -> String {
    let details = web::Details {
        book: admin.book.clone(),
        decisions: admin.decisions.clone(),
        lister: None,
    };
    let mut head = RequestHead::get(&format!(
        "/artifact?eco=npm&package={package}&version={}",
        if package == "held-pkg" {
            "3.0.0"
        } else {
            "2.0.0"
        }
    ));
    if let Some(c) = cookie {
        head.headers.push(("Cookie".to_string(), c));
    }
    body(&web::handle_full(
        head,
        &cache(),
        NOW,
        None,
        None,
        Some(&details),
        Some(admin),
    ))
}

#[test]
fn the_artifact_page_of_a_quarantined_version_offers_release_to_an_administrator_only() {
    let (_dir, admin) = quarantine_fixture();
    let page = artifact_page(&admin, "held-pkg", Some(session_cookie(&admin)));
    assert!(page.contains("action=\"/admin/state\""), "{page}");
    assert!(
        page.contains("name=\"was\" value=\"quarantined\""),
        "{page}"
    );
    assert!(!artifact_page(&admin, "held-pkg", None).contains("/admin/state"));
    // A released version has nothing to release.
    let released = artifact_page(&admin, "left-pad", Some(session_cookie(&admin)));
    assert!(!released.contains("/admin/state"), "{released}");
    // Releasing without a reason is refused; the page's form needs one.
    assert!(page.contains("name=\"reason\" placeholder=\"reason (required)\" required"));
    let form = format!(
        "form={}&eco=npm&package=held-pkg&version=3.0.0&was=quarantined&do=release&reason=",
        token()
    );
    assert_eq!(post(&admin, "/admin/state", &form).status, 400);
    let ok_form = format!("{form}fixed");
    assert_eq!(post(&admin, "/admin/state", &ok_form).status, 303);
    let after = artifact_page(&admin, "held-pkg", Some(session_cookie(&admin)));
    assert!(after.contains("<td>released</td>"), "{after}");
    assert!(!after.contains("/admin/state"), "{after}");
}
