use sluis_core::setup::{revert_ini_key, revert_toml_key, set_ini_key, set_toml_key};

#[test]
fn toml_creates_a_missing_table_and_reverts_it_away() {
    let (after, edit) = set_toml_key("", "source.crates-io", "replace-with", "sluis");
    assert_eq!(after, "[source.crates-io]\nreplace-with = \"sluis\"\n");
    let back = revert_toml_key(&after, &edit);
    assert_eq!(back, "");
}

#[test]
fn toml_adds_a_key_to_an_existing_table_without_touching_the_rest() {
    let original = "[registries.mine]\nindex = \"sparse+https://example.com\"\n\n[source.crates-io]\nreplace-with = \"vendor\"\n";
    let (after, edit) = set_toml_key(original, "source.crates-io", "replace-with", "sluis");
    assert_eq!(
        after,
        "[registries.mine]\nindex = \"sparse+https://example.com\"\n\n[source.crates-io]\nreplace-with = \"sluis\"\n"
    );
    let back = revert_toml_key(&after, &edit);
    assert_eq!(back, original);
}

#[test]
fn toml_appends_a_new_table_after_existing_content_and_reverts_cleanly() {
    let original = "[registries.mine]\nindex = \"sparse+https://example.com\"\n";
    let (after, edit) = set_toml_key(
        original,
        "source.sluis",
        "registry",
        "sparse+http://127.0.0.1:7271/cargo/",
    );
    assert_eq!(
        after,
        "[registries.mine]\nindex = \"sparse+https://example.com\"\n\n[source.sluis]\nregistry = \"sparse+http://127.0.0.1:7271/cargo/\"\n"
    );
    let back = revert_toml_key(&after, &edit);
    assert_eq!(back, original);
}

#[test]
fn toml_set_is_idempotent_on_repeated_calls() {
    let (once, _) = set_toml_key("", "source.crates-io", "replace-with", "sluis");
    let (twice, edit) = set_toml_key(&once, "source.crates-io", "replace-with", "sluis");
    assert_eq!(once, twice);
    // The second call found the key already set to the same value, so
    // reverting it restores that same line, leaving the first call's table.
    let back = revert_toml_key(&twice, &edit);
    assert_eq!(back, once);
}

#[test]
fn toml_preserves_a_missing_trailing_newline_through_a_round_trip() {
    let original = "[registries.mine]\nindex = \"sparse+https://example.com\"";
    let (after, edit) = set_toml_key(
        original,
        "source.sluis",
        "registry",
        "sparse+http://127.0.0.1:7271/cargo/",
    );
    let back = revert_toml_key(&after, &edit);
    assert_eq!(back, original);
}

#[test]
fn ini_sets_and_reverts_a_missing_key() {
    let (after, edit) = set_ini_key("", "registry", "http://127.0.0.1:7271/npm/");
    assert_eq!(after, "registry=http://127.0.0.1:7271/npm/\n");
    let back = revert_ini_key(&after, &edit);
    assert_eq!(back, "");
}

#[test]
fn ini_replaces_an_existing_key_and_reverts_it_to_its_old_value() {
    let original =
        "always-auth=true\nregistry=https://registry.npmjs.org/\n//example.com/:_authToken=abc\n";
    let (after, edit) = set_ini_key(original, "registry", "http://127.0.0.1:7271/npm/");
    assert_eq!(
        after,
        "always-auth=true\nregistry=http://127.0.0.1:7271/npm/\n//example.com/:_authToken=abc\n"
    );
    let back = revert_ini_key(&after, &edit);
    assert_eq!(back, original);
}
