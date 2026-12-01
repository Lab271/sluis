//! The query screen (#291): one read-only SELECT over a log table, bounded in
//! text, rows, time and concurrency.

use crate::tmp::TempDir;
use db_core::engine::QueryResult;
use sluis_core::http::request::RequestHead;
use sluis_core::http::response::Response;
use sluis_core::json::Value;
use sluis_core::logs::{Log, SyncPolicy};
use sluis_core::web::query::{self, Outcome};
use sluis_core::web::{self, Cache, Queries, Stats};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn log_of(dir: &TempDir, n: i64) -> Arc<Log> {
    let log = ok(Log::open(dir.path(), "served", SyncPolicy::Every));
    for i in 0..n {
        ok(log.append_at(
            1_000i64.saturating_add(i),
            vec![(
                "purl".to_string(),
                Value::String(format!("pkg:pypi/iniconfig@1.{i}")),
            )],
        ));
    }
    Arc::new(log)
}

fn queries(log: Arc<Log>) -> Queries {
    Queries::new(vec![(log.name().to_string(), log)])
}

fn get(queries: Option<&Queries>, path: &str) -> Response {
    let cache = Cache::over(|now| Stats {
        taken: now,
        ..Stats::default()
    });
    web::handle_with(RequestHead::get(path), &cache, 2_000, None, queries)
}

fn body(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

#[test]
fn only_one_select_statement_is_accepted() {
    assert_eq!(query::check_sql(" SELECT 1 ; "), Ok("SELECT 1".to_string()));
    assert_eq!(query::check_sql("select 1"), Ok("select 1".to_string()));
    for bad in [
        "INSERT INTO served VALUES (1)",
        "DROP TABLE served",
        "DELETE FROM served",
        "SELECT 1; DROP TABLE served",
        "SELECT 1;;",
        "",
        "   ",
        "selectx 1",
    ] {
        assert!(query::check_sql(bad).is_err(), "{bad}");
    }
    let long = format!("SELECT '{}'", "a".repeat(query::SQL_MAX));
    assert!(query::check_sql(&long).is_err());
}

#[test]
fn a_query_string_is_percent_decoded() {
    let q = "table=served&sql=SELECT+%22at%22%2C+1+FROM+served&x=%zz";
    assert_eq!(query::param(q, "table").as_deref(), Some("served"));
    assert_eq!(
        query::param(q, "sql").as_deref(),
        Some("SELECT \"at\", 1 FROM served")
    );
    assert_eq!(query::param(q, "x").as_deref(), Some("%zz"));
    assert_eq!(query::param(q, "y"), None);
}

#[test]
fn a_select_over_the_table_answers_with_rows() {
    let dir = TempDir::new("query-screen-rows");
    let q = queries(log_of(&dir, 5));
    let r = get(
        Some(&q),
        "/query.json?table=served&sql=SELECT+%22at%22+FROM+served+ORDER+BY+%22at%22+DESC+LIMIT+2",
    );
    assert_eq!(r.status, 200, "{}", body(&r));
    let json = body(&r);
    assert!(json.contains("\"columns\":[\"at\"]"), "{json}");
    assert!(json.contains("\"truncated\":false"), "{json}");
    let page = get(
        Some(&q),
        "/query?table=served&sql=SELECT+%22fields%22+FROM+served+LIMIT+1",
    );
    assert_eq!(page.status, 200);
    assert!(body(&page).contains("iniconfig"), "{}", body(&page));
    assert!(page.header("content-security-policy").is_some());
}

#[test]
fn the_table_is_named_as_its_log_whatever_that_is() {
    let dir = TempDir::new("query-screen-downloads");
    let log = ok(Log::open(dir.path(), "downloads", SyncPolicy::Every));
    ok(log.append_at(1_000, vec![]));
    let q = queries(Arc::new(log));
    let page = get(Some(&q), "/query");
    assert!(!body(&page).contains("<select"), "{}", body(&page));
    let r = get(
        Some(&q),
        "/query.json?table=downloads&sql=SELECT+%22at%22+FROM+downloads",
    );
    assert_eq!(r.status, 200, "{}", body(&r));
}

#[test]
fn writes_and_several_statements_are_refused_and_change_nothing() {
    let dir = TempDir::new("query-screen-refused");
    let q = queries(log_of(&dir, 3));
    for sql in [
        "INSERT+INTO+served+VALUES+(1)",
        "DROP+TABLE+served",
        "SELECT+1%3B+DROP+TABLE+served",
    ] {
        let r = get(Some(&q), &format!("/query.json?table=served&sql={sql}"));
        assert_eq!(r.status, 400, "{sql}");
        assert!(body(&r).contains("\"error\""), "{sql}");
    }
    let r = get(Some(&q), "/query.json?table=nope&sql=SELECT+1");
    assert_eq!(r.status, 400);
    let after = get(
        Some(&q),
        "/query.json?table=served&sql=SELECT+%22at%22+FROM+served",
    );
    assert_eq!(after.status, 200);
    assert_eq!(body(&after).matches("],[").count(), 2, "{}", body(&after));
}

#[test]
fn the_rows_are_cut_at_the_cap() {
    let dir = TempDir::new("query-screen-cap");
    let q = queries(log_of(&dir, 600));
    let r = get(
        Some(&q),
        "/query.json?table=served&sql=SELECT+%22at%22+FROM+served",
    );
    assert_eq!(r.status, 200);
    let json = body(&r);
    assert!(json.contains("\"truncated\":true"), "{json}");
    assert_eq!(json.matches("],[").count(), query::ROWS_MAX - 1);
}

#[test]
fn a_slow_query_times_out_and_holds_the_slot_until_it_ends() {
    let busy = Arc::new(AtomicBool::new(false));
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let slow = move || -> std::io::Result<QueryResult> {
        wait.recv().ok();
        Ok(QueryResult::default())
    };
    let first = query::bounded(&busy, Duration::from_millis(50), slow);
    assert_eq!(first, Outcome::TimedOut);
    let second = query::bounded(&busy, Duration::from_millis(50), || {
        Ok(QueryResult::default())
    });
    assert_eq!(second, Outcome::Busy);
    assert_eq!(query::status(&second).0, 429);
    assert_eq!(query::status(&first).0, 504);
    ok(release.send(()));
    let mut free = false;
    for _ in 0..100 {
        let r = query::bounded(&busy, Duration::from_secs(5), || Ok(QueryResult::default()));
        if matches!(r, Outcome::Rows { .. }) {
            free = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(free, "the slot stayed taken");
}

#[test]
fn an_empty_form_shows_examples_and_without_queries_there_is_no_screen() {
    let dir = TempDir::new("query-screen-form");
    let q = queries(log_of(&dir, 1));
    let page = get(Some(&q), "/query");
    assert_eq!(page.status, 200);
    assert!(body(&page).contains("<textarea"), "{}", body(&page));
    assert!(body(&page).contains("LIMIT 20"));
    assert_eq!(get(None, "/query").status, 404);
    assert_eq!(get(None, "/query.json").status, 404);
}

#[test]
fn the_table_is_the_one_the_sql_reads_from() {
    assert_eq!(
        query::table_of("SELECT 1 FROM served"),
        Some("served".into())
    );
    assert_eq!(
        query::table_of("select \"at\" from \"decisions\" limit 1;"),
        Some("decisions".into())
    );
    assert_eq!(query::table_of("SELECT 1"), None);
    let dir = TempDir::new("query-screen-infer");
    let q = queries(log_of(&dir, 2));
    let r = get(Some(&q), "/query.json?sql=SELECT+%22at%22+FROM+served");
    assert_eq!(r.status, 200, "{}", body(&r));
    let r = get(Some(&q), "/query.json?sql=SELECT+%22at%22+FROM+nope");
    assert_eq!(r.status, 400);
    let r = get(Some(&q), "/query.json?sql=SELECT+1");
    assert_eq!(r.status, 400);
}

#[test]
fn every_example_runs_and_is_linked_without_a_table() {
    let dir = TempDir::new("query-screen-examples");
    let mut tables = Vec::new();
    for name in ["served", "decisions"] {
        let log = ok(Log::open(dir.path(), name, SyncPolicy::Every));
        for i in 0..3 {
            ok(log.append_at(
                1_000i64.saturating_add(i),
                vec![
                    ("event".to_string(), Value::String("state".to_string())),
                    ("who".to_string(), Value::String("me".to_string())),
                    ("cache".to_string(), Value::String("miss".to_string())),
                    ("to".to_string(), Value::String("blocked".to_string())),
                    (
                        "purl".to_string(),
                        Value::String(format!("pkg:pypi/iniconfig@1.{i}")),
                    ),
                ],
            ));
        }
        tables.push((name.to_string(), Arc::new(log)));
    }
    let q = Queries::new(tables);
    let page = get(Some(&q), "/query");
    for (label, sql) in query::EXAMPLES {
        let link = query::example_link(sql);
        assert!(body(&page).contains(&format!("href=\"{link}\"")), "{label}");
        assert!(!link.contains("table="), "{label}");
        let r = get(Some(&q), &link.replace("/query?", "/query.json?"));
        assert_eq!(r.status, 200, "{label}: {}", body(&r));
        assert!(body(&r).contains("\"rows\""), "{label}");
    }
}
