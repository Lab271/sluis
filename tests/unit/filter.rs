//! Metadata built from the released set (E3-S5): held versions leave the
//! cargo index file and the npm packument, and the ETag follows the set.

use sluis_core::filter::{FilterError, etag_for};
use sluis_core::json::{self, Value};
use sluis_core::registry::cargo::filter_index as cargo_index;
use sluis_core::registry::npm::filter_packument as npm_packument;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn held(versions: &[&str]) -> Vec<String> {
    versions.iter().map(|v| v.to_string()).collect()
}

const INDEX: &str = "{\"name\":\"x\",\"vers\":\"1.0.0\",\"cksum\":\"aa\"}\n{\"name\":\"x\",\"vers\":\"1.1.0\",\"cksum\":\"bb\"}\n{\"name\":\"x\",\"vers\":\"2.0.0-rc.1\",\"cksum\":\"cc\"}\n";

#[test]
fn held_versions_leave_the_cargo_index_and_the_rest_is_byte_for_byte() {
    let out = ok(cargo_index(INDEX.as_bytes(), &held(&["1.1.0"])));
    let expected = "{\"name\":\"x\",\"vers\":\"1.0.0\",\"cksum\":\"aa\"}\n{\"name\":\"x\",\"vers\":\"2.0.0-rc.1\",\"cksum\":\"cc\"}\n";
    assert_eq!(String::from_utf8_lossy(&out), expected);
    assert_eq!(ok(cargo_index(INDEX.as_bytes(), &[])), INDEX.as_bytes());
    let all = held(&["1.0.0", "1.1.0", "2.0.0-rc.1"]);
    assert_eq!(ok(cargo_index(INDEX.as_bytes(), &all)), b"");
}

#[test]
fn a_cargo_index_that_does_not_parse_is_refused_not_guessed() {
    for bad in ["not json\n", "{\"vers\":\"1.0.0\"}\nnot json\n"] {
        assert!(matches!(
            cargo_index(bad.as_bytes(), &held(&["1.0.0"])),
            Err(FilterError::Unparsable(_))
        ));
    }
    assert!(matches!(
        cargo_index(&[0xff, 0xfe], &[]),
        Err(FilterError::Unparsable(_))
    ));
}

fn packument() -> Vec<u8> {
    br#"{"name":"p","dist-tags":{"latest":"2.0.0","next":"3.0.0-beta.1","old":"1.0.0"},"versions":{"1.0.0":{"version":"1.0.0"},"1.5.0":{"version":"1.5.0"},"2.0.0":{"version":"2.0.0"},"3.0.0-beta.1":{"version":"3.0.0-beta.1"}},"time":{"1.0.0":"2020-01-01T00:00:00Z","1.5.0":"2020-02-01T00:00:00Z","2.0.0":"2020-03-01T00:00:00Z","created":"2019-01-01T00:00:00Z"},"readme":"hello"}"#.to_vec()
}

fn keys(doc: &Value, field: &str) -> Vec<String> {
    match doc.get(field) {
        Some(Value::Object(entries)) => entries.iter().map(|(k, _)| k.clone()).collect(),
        _ => Vec::new(),
    }
}

fn tag(doc: &Value, name: &str) -> Option<String> {
    doc.get("dist-tags")
        .and_then(|t| t.get(name))
        .and_then(Value::as_str)
        .map(str::to_string)
}

#[test]
fn a_held_version_leaves_the_packument_and_latest_moves_to_the_previous_release() {
    let out = ok(npm_packument(&packument(), &held(&["2.0.0"])));
    let doc = ok(json::parse(&out));
    assert_eq!(keys(&doc, "versions"), ["1.0.0", "1.5.0", "3.0.0-beta.1"]);
    assert_eq!(keys(&doc, "time"), ["1.0.0", "1.5.0", "created"]);
    assert_eq!(tag(&doc, "latest").as_deref(), Some("1.5.0"));
    assert_eq!(tag(&doc, "old").as_deref(), Some("1.0.0"));
    assert_eq!(tag(&doc, "next").as_deref(), Some("3.0.0-beta.1"));
    assert_eq!(doc.get("readme").and_then(Value::as_str), Some("hello"));
    assert_eq!(doc.get("name").and_then(Value::as_str), Some("p"));
}

#[test]
fn a_tag_with_nothing_left_to_point_at_goes() {
    let all = held(&["1.0.0", "1.5.0", "2.0.0", "3.0.0-beta.1"]);
    let doc = ok(json::parse(&ok(npm_packument(&packument(), &all))));
    assert_eq!(keys(&doc, "versions"), Vec::<String>::new());
    assert_eq!(keys(&doc, "dist-tags"), Vec::<String>::new());
}

#[test]
fn a_tag_never_jumps_to_a_newer_line_than_it_was_on() {
    // latest pointed at 2.0.0; everything at or below it is held: the tag
    // goes, rather than moving up to the 3.0 pre-release.
    let doc = ok(json::parse(&ok(npm_packument(
        &packument(),
        &held(&["1.0.0", "1.5.0", "2.0.0"]),
    ))));
    assert_eq!(tag(&doc, "latest"), None);
    assert_eq!(tag(&doc, "next").as_deref(), Some("3.0.0-beta.1"));
    // A release is preferred to a pre-release at or below the held version.
    let doc = ok(json::parse(&ok(npm_packument(
        &packument(),
        &held(&["3.0.0-beta.1"]),
    ))));
    assert_eq!(tag(&doc, "next").as_deref(), Some("2.0.0"));
}

#[test]
fn nothing_held_changes_no_version() {
    let doc = ok(json::parse(&ok(npm_packument(&packument(), &[]))));
    assert_eq!(keys(&doc, "versions").len(), 4);
    assert_eq!(tag(&doc, "latest").as_deref(), Some("2.0.0"));
}

#[test]
fn an_unparsable_packument_is_refused() {
    for bad in [&b"nope"[..], b"[1,2]", b"\"x\"", b""] {
        assert!(matches!(
            npm_packument(bad, &held(&["1.0.0"])),
            Err(FilterError::Unparsable(_))
        ));
    }
}

#[test]
fn the_etag_follows_what_is_served() {
    let a = etag_for(b"one");
    assert_eq!(a, etag_for(b"one"));
    assert_ne!(a, etag_for(b"two"));
    assert!(a.starts_with("\"sluis-") && a.ends_with('"'));
    let without = ok(cargo_index(INDEX.as_bytes(), &held(&["1.1.0"])));
    assert_ne!(etag_for(INDEX.as_bytes()), etag_for(&without));
}
