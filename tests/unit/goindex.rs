//! Go's index feed and the list helpers behind the delay rule (E6-S4,
//! ADR-0016).

use sluis_core::registry::go::index::{Entry, Index, Published, parse_page};
use sluis_core::registry::go::{augment_list, filter_list, latest_of, list_times};

fn entry(module: &str, version: &str, at: i64) -> Entry {
    Entry {
        module: module.to_string(),
        version: version.to_string(),
        at,
    }
}

#[test]
fn a_page_of_the_feed_is_a_json_object_a_line() {
    let page = b"{\"Path\":\"golang.org/x/net\",\"Version\":\"v0.1.0\",\"Timestamp\":\"2019-04-10T19:08:52.997264Z\"}\n{\"Path\":\"a.io/m\",\"Version\":\"v1.0.0\",\"Timestamp\":\"2019-04-10T19:08:53Z\"}\n";
    let entries = parse_page(page).unwrap_or_default();
    assert_eq!(entries.len(), 2);
    let [first, second] = entries.as_slice() else {
        unreachable!("two entries")
    };
    assert_eq!(first.module, "golang.org/x/net");
    assert_eq!(first.at, 1_554_923_332);
    assert_eq!(second.version, "v1.0.0");
    assert_eq!(parse_page(b"").map(|e| e.len()), Some(0));
    for bad in [
        &b"not json\n"[..],
        b"{\"Path\":\"a\"}\n",
        b"{\"Path\":\"a\",\"Version\":\"v1.0.0\",\"Timestamp\":\"yesterday\"}\n",
        b"\xff\xfe",
    ] {
        assert_eq!(parse_page(bad), None, "{:?}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn the_table_says_when_holds_it_and_nothing_until_it_is_complete() {
    let index = Index::open(None);
    index.absorb(&[entry("a.io/m", "v1.1.0", 1000)]);
    assert_eq!(index.published("a.io/m", "v1.1.0"), Published::At(1000));
    // Not complete: an absent version is not known to be old.
    assert_eq!(index.published("a.io/m", "v1.0.0"), Published::Unknown);
    index.mark_covered(500);
    assert_eq!(index.published("a.io/m", "v1.0.0"), Published::Before(500));
    assert_eq!(
        index.published("a.io/other", "v1.1.0"),
        Published::Before(500)
    );
    assert_eq!(index.published("a.io/m", "v1.1.0"), Published::At(1000));
    // The module and the version are both part of the key.
    assert_eq!(index.published("a.io", "m v1.1.0"), Published::Before(500));
}

#[test]
fn reading_resumes_from_the_last_entry_and_never_before_the_window() {
    let index = Index::open(None);
    assert_eq!(index.next_since(100), 100);
    index.absorb(&[entry("a", "v1.0.0", 300), entry("b", "v1.0.0", 400)]);
    assert_eq!(index.next_since(100), 400);
    assert_eq!(index.next_since(900), 900);
}

#[test]
fn a_window_that_grows_past_what_is_covered_is_read_again() {
    let index = Index::open(None);
    index.absorb(&[entry("a", "v1.0.0", 300)]);
    index.mark_covered(200);
    assert_eq!(index.covered_since(), Some(200));
    // The delay grew: the window now starts at 100, before what is covered.
    assert_eq!(index.next_since(100), 100);
    assert_eq!(index.covered_since(), None);
    assert_eq!(index.published("zzz", "v1.0.0"), Published::Unknown);
}

#[test]
fn the_table_survives_a_restart_and_is_trimmed() {
    let dir = std::env::temp_dir().join(format!("sluis-goindex-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    let file = dir.join("go-index");
    let index = Index::open(Some(&file));
    index.absorb(&[entry("a", "v1.0.0", 300), entry("b", "v2.0.0", 900)]);
    index.mark_covered(250);
    let again = Index::open(Some(&file));
    assert_eq!(again.published("a", "v1.0.0"), Published::At(300));
    assert_eq!(again.published("b", "v2.0.0"), Published::At(900));
    assert_eq!(again.covered_since(), Some(250));
    assert_eq!(again.next_since(250), 900);
    // Trimmed: what is older than the window goes, from memory and from the file.
    again.prune(500);
    let trimmed = Index::open(Some(&file));
    assert_eq!(trimmed.published("a", "v1.0.0"), Published::Before(250));
    assert_eq!(trimmed.published("b", "v2.0.0"), Published::At(900));
    assert_eq!(trimmed.covered_since(), Some(250));
    // A table made incomplete stays so.
    again.forget_coverage();
    assert_eq!(Index::open(Some(&file)).covered_since(), None);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_damaged_table_file_is_read_as_far_as_it_goes() {
    let dir = std::env::temp_dir().join(format!("sluis-goindex-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).ok();
    let file = dir.join("go-index");
    std::fs::write(&file, [7u8; 21]).ok();
    // A partial record is ignored; nothing panics.
    let index = Index::open(Some(&file));
    assert_eq!(index.published("a", "v1.0.0"), Published::Unknown);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_list_carries_the_times_to_the_gate_and_loses_them_on_the_way_down() {
    let augmented = augment_list("v1.0.0\nv1.1.0\nnot a version\n\n", |v| {
        (v == "v1.1.0").then_some(1234)
    });
    assert_eq!(augmented, "v1.0.0\nv1.1.0 1234\n");
    assert_eq!(
        list_times(augmented.as_bytes()),
        [
            ("v1.0.0".to_string(), None),
            ("v1.1.0".to_string(), Some(1234))
        ]
    );
    assert_eq!(filter_list(augmented.as_bytes(), &[]), b"v1.0.0\nv1.1.0\n");
    assert_eq!(
        filter_list(augmented.as_bytes(), &["v1.1.0".to_string()]),
        b"v1.0.0\n"
    );
    assert!(filter_list(b"\xff", &[]).is_empty());
}

#[test]
fn latest_is_the_highest_release_else_the_highest_pre_release() {
    let list = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(
        latest_of(&list(&["v1.2.0", "v1.10.0", "v1.9.0"])).as_deref(),
        Some("v1.10.0")
    );
    assert_eq!(
        latest_of(&list(&["v1.0.0", "v2.0.0-rc.1"])).as_deref(),
        Some("v1.0.0"),
        "a release beats a higher pre-release"
    );
    assert_eq!(
        latest_of(&list(&["v1.0.0-beta.1", "v1.0.0-beta.2"])).as_deref(),
        Some("v1.0.0-beta.2")
    );
    assert_eq!(
        latest_of(&list(&[
            "v0.0.0-20200101000000-aaaaaaaaaaaa",
            "v0.0.0-20210101000000-bbbbbbbbbbbb"
        ]))
        .as_deref(),
        Some("v0.0.0-20210101000000-bbbbbbbbbbbb")
    );
    assert_eq!(
        latest_of(&list(&["v1.0.0+incompatible", "v2.0.0+incompatible"])).as_deref(),
        Some("v2.0.0+incompatible")
    );
    assert_eq!(latest_of(&[]), None);
}

/// #358: how far behind the Go feed is, for `/ready`.
#[test]
fn the_follower_reports_how_long_since_it_caught_up() {
    use sluis_core::registry::go::index::Follow;
    let follow = Follow::default();
    // Not started (Go unused, or the delay is off): nothing to be late.
    assert_eq!(follow.lag(1_000), None);
    follow.started_at(1_000);
    // Started and not yet caught up: measured from the start.
    assert_eq!(follow.lag(1_100), Some(100));
    follow.caught_up_at(1_500);
    assert_eq!(follow.lag(1_560), Some(60));
    // A clock that went back is no lag.
    assert_eq!(follow.lag(1_400), Some(0));
}
