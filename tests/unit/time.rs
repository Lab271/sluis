//! RFC 3339 timestamps as Unix seconds (E2b-S4).

use sluis_core::time::parse_rfc3339;

#[test]
fn timestamps_as_registries_write_them() {
    for (text, expected) in [
        ("1970-01-01T00:00:00Z", 0),
        ("2000-02-29T23:59:59Z", 951_868_799),
        ("2020-10-06T18:44:12Z", 1_602_009_852),
        ("2020-12-08T13:54:35.223Z", 1_607_435_675),
        ("2026-09-29T14:00:00+02:00", 1_790_683_200),
        ("2026-09-29T12:00:00-00:00", 1_790_683_200),
        ("2026-09-29t12:00:00z", 1_790_683_200),
    ] {
        assert_eq!(parse_rfc3339(text), Some(expected), "{text}");
    }
}

#[test]
fn anything_else_is_none() {
    for text in [
        "",
        "2026-09-29",
        "2026-09-29T12:00",
        "2026-09-29T12:00:00",
        "2026-13-01T00:00:00Z",
        "2026-02-30T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2100-02-29T00:00:00Z",
        "2026-09-29T24:00:00Z",
        "2026-09-29T12:60:00Z",
        "2026-09-29T12:00:00.Z",
        "2026-09-29T12:00:00+2:00",
        "2026-09-29T12:00:00+24:00",
        "1969-12-31T23:59:59Z",
        "20260929T120000Z",
        "9999999999-01-01T00:00:00Z",
        "2026-9-29T12:00:00Z",
        "\u{0}",
    ] {
        assert_eq!(parse_rfc3339(text), None, "{text:?}");
    }
}

#[test]
fn seconds_format_as_rfc3339_and_parse_back() {
    use sluis_core::time::format_rfc3339;
    assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
    assert_eq!(format_rfc3339(1_000_000_000), "2001-09-09T01:46:40Z");
    assert_eq!(format_rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    assert_eq!(
        format_rfc3339(1_785_000_000 - 86_400 * 100),
        "2026-04-16T17:20:00Z"
    );
    assert_eq!(format_rfc3339(-5), "1970-01-01T00:00:00Z");
    for seconds in [
        0,
        59,
        86_399,
        86_400,
        951_782_400,
        1_582_934_400,
        1_700_000_000,
        4_102_444_800,
    ] {
        assert_eq!(
            parse_rfc3339(&format_rfc3339(seconds)),
            Some(seconds),
            "{seconds}"
        );
    }
}
