//! The admin screens (#309): the rules of the policy in force, and what the
//! baseline decides for a version the server has a record of. Read-only.

use crate::tmp::TempDir;
use sluis_core::book::Draft;
use sluis_core::http::request::RequestHead;
use sluis_core::http::response::Response;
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
