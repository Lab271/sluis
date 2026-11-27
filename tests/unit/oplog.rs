//! Operational log lines and the request id (#202, ADR-0018).

use sluis_core::http::request::RequestHead;
use sluis_core::logs::{JsonlLog, SyncPolicy};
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
fn a_json_lines_entry_carries_the_request_id_when_there_is_one() {
    let dir = std::env::temp_dir().join(format!("sluis-oplog-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or(());
    let Ok(log) = JsonlLog::open(&dir, "t", SyncPolicy::Every) else {
        unreachable!("cannot open the log");
    };
    scoped("req-1", || log.append(Vec::new()).unwrap_or(()));
    log.append(Vec::new()).unwrap_or(());
    let text = std::fs::read_to_string(log.path()).unwrap_or_default();
    let mut lines = text.lines();
    let (Some(first), Some(second), None) = (lines.next(), lines.next(), lines.next()) else {
        unreachable!("expected two entries in:\n{text}");
    };
    assert!(first.contains("\"request-id\":\"req-1\""), "{first}");
    assert!(!second.contains("request-id"), "{second}");
    std::fs::remove_dir_all(&dir).unwrap_or(());
}
