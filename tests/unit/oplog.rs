//! Operational log lines and the request id (#202, ADR-0018).

use sluis_core::http::request::RequestHead;
use sluis_core::logs::{Log, SyncPolicy};
use sluis_core::oplog::{
    Layer, Level, REQUEST_ID_HEADER, current, format_line, id_of, new_request_id, scoped, valid_id,
};

fn head(headers: &[(&str, &str)]) -> RequestHead {
    RequestHead {
        method: "GET".to_string(),
        path: "/".to_string(),
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    }
}

#[test]
fn a_line_has_time_level_layer_event_id_and_fields() {
    let line = format_line(
        0,
        Level::Warn,
        Layer::Two,
        "decision",
        Some("ab12"),
        &[
            ("path", "/npm/x".to_string()),
            ("reason", "a b=\"c\"".to_string()),
        ],
    );
    assert_eq!(
        line,
        "ts=1970-01-01T00:00:00Z level=warn layer=2 event=decision req=ab12 path=/npm/x reason=\"a b=\\\"c\\\"\""
    );
}

#[test]
fn a_line_without_a_request_has_no_id_and_an_empty_value_is_quoted() {
    let line = format_line(
        0,
        Level::Info,
        Layer::Server,
        "rescan",
        None,
        &[("n", String::new())],
    );
    assert_eq!(
        line,
        "ts=1970-01-01T00:00:00Z level=info layer=server event=rescan n=\"\""
    );
}

#[test]
fn a_newline_in_a_value_cannot_forge_a_second_line() {
    let line = format_line(
        0,
        Level::Info,
        Layer::One,
        "e",
        None,
        &[("v", "a\nb".to_string())],
    );
    assert!(
        !line.contains('\n') && line.ends_with("v=\"a\\nb\""),
        "{line}"
    );
}

#[test]
fn ids_are_fresh_and_a_foreign_one_is_kept_only_when_safe() {
    assert_ne!(new_request_id(), new_request_id());
    assert!(valid_id("ab12-CD_9"));
    for bad in ["", "a b", "a\nb", &"x".repeat(65)] {
        assert!(!valid_id(bad), "{bad:?}");
    }
    assert_eq!(id_of(&head(&[(REQUEST_ID_HEADER, "abc123")])), "abc123");
    let replaced = id_of(&head(&[(REQUEST_ID_HEADER, "a b")]));
    assert!(valid_id(&replaced) && replaced != "a b");
    assert!(valid_id(&id_of(&head(&[]))));
}

#[test]
fn the_id_is_scoped_to_the_closure() {
    assert_eq!(current(), None);
    scoped("outer", || {
        assert_eq!(current().as_deref(), Some("outer"));
        scoped("inner", || assert_eq!(current().as_deref(), Some("inner")));
        assert_eq!(current().as_deref(), Some("outer"));
    });
    assert_eq!(current(), None);
}

#[test]
fn a_logged_event_carries_the_request_id_when_there_is_one() {
    let dir = std::env::temp_dir().join(format!("sluis-oplog-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or(());
    std::fs::remove_dir_all(&dir).unwrap_or(());
    let Ok(log) = Log::open(&dir, "t", SyncPolicy::Every) else {
        unreachable!("cannot open the log");
    };
    scoped("req-1", || log.append_at(10, Vec::new()).unwrap_or(()));
    log.append_at(11, Vec::new()).unwrap_or(());
    let lines = log.lines(0).unwrap_or_default();
    let [first, second] = lines.as_slice() else {
        unreachable!("expected two entries in {lines:?}");
    };
    assert_eq!(
        first.get("request-id").and_then(|v| v.as_str()),
        Some("req-1"),
        "{first:?}"
    );
    assert!(second.get("request-id").is_none(), "{second:?}");
    // The request id is a column of its own, for a query to join on.
    let Ok(rows) = log.query("SELECT \"fields\" FROM t WHERE request_id = 'req-1'") else {
        unreachable!("the query should run");
    };
    assert_eq!(rows.rows.len(), 1);
    log.close().unwrap_or(());
    std::fs::remove_dir_all(&dir).unwrap_or(());
}

#[test]
fn a_finished_web_request_is_a_sign_in_or_a_sign_out_only_on_a_redirect() {
    use sluis_core::web::signin::audit_event;
    assert_eq!(audit_event("GET", "/sso/callback", 303), Some("sign-in"));
    assert_eq!(
        audit_event("GET", "/sso/callback?code=SECRET&state=S", 303),
        Some("sign-in")
    );
    assert_eq!(audit_event("POST", "/sso/logout", 303), Some("sign-out"));
    assert_eq!(audit_event("GET", "/sso/callback", 403), None);
    assert_eq!(audit_event("GET", "/", 303), None);
    assert_eq!(audit_event("GET", "/sso/logout", 303), None);
}
