//! The served screen (#290): the newest artifacts handed out, newest first,
//! with the package taken apart and who asked, by identity (#472); never
//! from which address.

use crate::tmp::TempDir;
use sluis_core::http::request::RequestHead;
use sluis_core::http::response::Response;
use sluis_core::json::Value;
use sluis_core::logs::{Log, SyncPolicy};
use sluis_core::web::{self, Cache, Stats};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn text(s: &str) -> Value {
    Value::String(s.to_string())
}

/// A `served` log with `n` events for `iniconfig@1.<i>`, oldest first, each
/// from `alice` at a private address.
fn log_of(dir: &TempDir, n: i64) -> Log {
    let log = ok(Log::open(dir.path(), "served", SyncPolicy::Every));
    for i in 0..n {
        ok(log.append_at(
            1_000i64.saturating_add(i),
            vec![
                ("event".to_string(), text("served")),
                ("who".to_string(), text("alice")),
                ("peer".to_string(), text("10.1.2.3")),
                (
                    "purl".to_string(),
                    text(&format!(
                        "pkg:pypi/iniconfig@1.{i}?file_name=iniconfig-1.{i}.whl"
                    )),
                ),
                ("cache".to_string(), text("hit")),
                ("state".to_string(), text("released")),
            ],
        ));
    }
    log
}

fn cache() -> Cache<impl Fn(i64) -> Stats> {
    Cache::over(|now| Stats {
        taken: now,
        ..Stats::default()
    })
}

fn get(log: Option<&Log>, path: &str) -> Response {
    web::handle_with(RequestHead::get(path), &cache(), 2_000, log, None)
}

fn body(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

#[test]
fn the_newest_artifacts_come_first_and_the_limit_cuts() {
    let dir = TempDir::new("served-screen-order");
    let log = log_of(&dir, 5);
    let json = body(&get(Some(&log), "/served.json?limit=2"));
    assert!(json.contains("\"version\":\"1.4\""), "{json}");
    assert!(json.contains("\"version\":\"1.3\""), "{json}");
    assert!(!json.contains("\"version\":\"1.2\""), "{json}");
    assert!(json.find("1.4") < json.find("1.3"), "{json}");
    assert!(json.contains("\"ecosystem\":\"pypi\""), "{json}");
    assert!(json.contains("\"package\":\"iniconfig\""), "{json}");
    assert!(json.contains("\"cache\":\"hit\""), "{json}");
}

#[test]
fn an_old_row_shows_its_name_is_marked_legacy_and_hides_its_address() {
    let dir = TempDir::new("served-screen-who");
    let log = log_of(&dir, 2);
    for path in ["/served", "/served.json"] {
        let page = get(Some(&log), path);
        assert_eq!(page.status, 200, "{path}");
        let text = body(&page);
        assert!(text.contains("iniconfig"), "{path}");
        assert!(text.contains("alice"), "{path}");
        // Rows from before #472 are not rewritten, only marked (ADR-0036).
        assert!(!text.contains("10.1.2.3"), "{path}: {text}");
        assert!(page.header("content-security-policy").is_some());
    }
    assert!(body(&get(Some(&log), "/served")).contains("before #472"));
    assert!(body(&get(Some(&log), "/served.json")).contains("\"legacy\":true"));
}

#[test]
fn a_machine_row_shows_its_fingerprint_and_enrolment() {
    let dir = TempDir::new("served-screen-machine");
    let log = ok(Log::open(dir.path(), "downloads", SyncPolicy::Every));
    let fingerprint = "ab".repeat(32);
    ok(log.append_at(
        1_000,
        vec![
            ("event".to_string(), text("downloaded")),
            ("identity-kind".to_string(), text("machine")),
            ("name".to_string(), text("build-7")),
            ("cert-fingerprint".to_string(), text(&fingerprint)),
            (
                "enrolment-id".to_string(),
                text("0f2c9a4e-1111-4222-8333-444455556666"),
            ),
            ("purl".to_string(), text("pkg:cargo/rand@0.9.5")),
        ],
    ));
    let page = body(&get(Some(&log), "/served"));
    assert!(page.contains("build-7"), "{page}");
    assert!(
        page.contains("machine abababababababab (enrolment 0f2c9a4e)"),
        "{page}"
    );
    assert!(!page.contains("before #472"), "{page}");
    let json = body(&get(Some(&log), "/served.json"));
    assert!(json.contains(&fingerprint), "{json}");
    assert!(json.contains("\"identity-kind\":\"machine\""), "{json}");
    assert!(json.contains("\"legacy\":false"), "{json}");
}

#[test]
fn an_empty_column_is_left_out() {
    let dir = TempDir::new("served-screen-columns");
    let log = ok(Log::open(dir.path(), "downloads", SyncPolicy::Every));
    ok(log.append_at(
        1_000,
        vec![
            ("event".to_string(), text("downloaded")),
            ("who".to_string(), text("alice")),
            ("purl".to_string(), text("pkg:cargo/rand@0.9.5")),
        ],
    ));
    let page = body(&get(Some(&log), "/served"));
    assert!(page.contains("<td>alice</td>"), "{page}");
    assert!(page.contains("<th>name</th>"), "{page}");
    assert!(!page.contains("<th>cache</th>"), "{page}");
    assert!(!page.contains("<td>-</td>"), "{page}");
}

#[test]
fn the_limit_has_a_default_and_a_cap() {
    assert_eq!(web::limit_of(""), 50);
    assert_eq!(web::limit_of("limit=7"), 7);
    assert_eq!(web::limit_of("a=1&limit=9"), 9);
    assert_eq!(web::limit_of("limit=0"), 1);
    assert_eq!(web::limit_of("limit=100000"), 200);
    assert_eq!(web::limit_of("limit=x"), 50);
}

#[test]
fn without_a_served_table_the_screen_is_not_there() {
    assert_eq!(get(None, "/served").status, 404);
    assert_eq!(get(None, "/served.json").status, 404);
}

#[test]
fn an_event_without_a_package_url_is_left_out() {
    let event = |purl: &str| Value::Object(vec![("purl".to_string(), text(purl))]);
    assert!(web::served_row(&event("pkg:npm/%40scope/name@2.0.0")).is_some());
    for bad in ["", "npm/x@1", "pkg:npm", "pkg:npm/x"] {
        assert!(web::served_row(&event(bad)).is_none(), "{bad}");
    }
    assert!(web::served_row(&Value::Object(vec![])).is_none());
}
