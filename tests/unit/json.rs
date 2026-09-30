//! The in-tree JSON parser (ADR-0001): every value kind, every escape, and
//! every way hostile input is refused without a panic.

use sluis_core::json::{self, JsonError, Value, parse};

fn string(s: &str) -> Value {
    Value::String(s.to_string())
}

#[test]
fn parses_scalars_and_whitespace() {
    assert_eq!(parse(b"  null "), Ok(Value::Null));
    assert_eq!(parse(b"true"), Ok(Value::Bool(true)));
    assert_eq!(parse(b"false"), Ok(Value::Bool(false)));
    assert_eq!(parse(b"-12"), Ok(Value::Number(-12.0)));
    assert_eq!(parse(b"0.25"), Ok(Value::Number(0.25)));
    assert_eq!(parse(b"1E2"), Ok(Value::Number(100.0)));
    assert_eq!(parse(b"2e+2"), Ok(Value::Number(200.0)));
    assert_eq!(parse(b"5e-1"), Ok(Value::Number(0.5)));
}

#[test]
fn parses_every_string_escape() {
    assert_eq!(
        parse(br#""\" \\ \/ \n \t \r \b \f""#),
        Ok(string("\" \\ / \n \t \r \u{8} \u{c}"))
    );
    assert_eq!(parse(br#""\u0041\u00e9""#), Ok(string("A\u{e9}")));
    assert_eq!(
        parse(br#""\ud800""#),
        Ok(string("\u{fffd}")),
        "an unpaired surrogate becomes the replacement character"
    );
}

#[test]
fn parses_nested_containers_and_looks_fields_up() {
    let doc = parse(br#" { "a" : [ 1 , { "b" : null } , [ ] ] , "c" : { } , "s" : "x" } "#);
    let Ok(doc) = doc else {
        unreachable!("the document is valid")
    };
    assert_eq!(doc.get("s").and_then(Value::as_str), Some("x"));
    assert_eq!(doc.get("c"), Some(&Value::Object(Vec::new())));
    assert_eq!(doc.get("missing"), None);
    assert_eq!(Value::Null.get("a"), None, "only objects have fields");
    assert_eq!(Value::Bool(true).as_str(), None);
    let Some(Value::Array(items)) = doc.get("a") else {
        unreachable!("a is an array")
    };
    assert_eq!(items.len(), 3);
    assert_eq!(items.get(2), Some(&Value::Array(Vec::new())));
}

#[test]
fn refuses_malformed_documents_with_the_matching_error() {
    for (doc, error) in [
        ("", JsonError::UnexpectedEnd),
        ("   ", JsonError::UnexpectedEnd),
        ("{", JsonError::UnexpectedEnd),
        ("[", JsonError::UnexpectedEnd),
        ("[1", JsonError::UnexpectedEnd),
        ("[1,", JsonError::UnexpectedEnd),
        ("{\"a\":1", JsonError::UnexpectedEnd),
        ("{\"a\"", JsonError::UnexpectedEnd),
        ("\"open", JsonError::UnexpectedEnd),
        ("\"\\", JsonError::UnexpectedEnd),
        ("\"\\u12", JsonError::UnexpectedEnd),
        ("tru", JsonError::UnexpectedEnd),
        ("-", JsonError::UnexpectedEnd),
        ("[1;2]", JsonError::UnexpectedChar(';')),
        ("{\"a\":1;}", JsonError::UnexpectedChar(';')),
        ("{\"a\" 1}", JsonError::UnexpectedChar('1')),
        ("{1:1}", JsonError::UnexpectedChar('1')),
        ("trux", JsonError::UnexpectedChar('x')),
        ("\"\\q\"", JsonError::UnexpectedChar('q')),
        ("\"\\u12g4\"", JsonError::UnexpectedChar('g')),
        ("?", JsonError::UnexpectedChar('?')),
        ("1 2", JsonError::UnexpectedChar('2')),
        ("[1,]", JsonError::UnexpectedChar(']')),
        ("1e999", JsonError::UnexpectedChar('0')),
    ] {
        assert_eq!(parse(doc.as_bytes()), Err(error), "document {doc:?}");
    }
}

#[test]
fn refuses_bad_utf8_and_deep_nesting() {
    assert_eq!(parse(&[b'"', 0xff, b'"']), Err(JsonError::InvalidUtf8));
    let deep = format!("{}1{}", "{\"a\":".repeat(100), "}".repeat(100));
    assert_eq!(parse(deep.as_bytes()), Err(JsonError::TooDeep));
}

#[test]
fn a_value_serializes_to_compact_deterministic_json() {
    let value = Value::Object(vec![
        ("b".to_string(), Value::Number(1.0)),
        (
            "a".to_string(),
            Value::Array(vec![Value::Null, Value::Bool(true), Value::Number(-2.5)]),
        ),
        (
            "s".to_string(),
            Value::String("q\"\\\n\t\u{1}é".to_string()),
        ),
    ]);
    let text = value.to_json();
    assert_eq!(
        text,
        "{\"b\":1,\"a\":[null,true,-2.5],\"s\":\"q\\\"\\\\\\n\\t\\u0001é\"}"
    );
    assert_eq!(parse(text.as_bytes()), Ok(value));
}

#[test]
fn numbers_that_json_cannot_write_become_null() {
    assert_eq!(Value::Number(f64::NAN).to_json(), "null");
    assert_eq!(Value::Number(f64::INFINITY).to_json(), "null");
    assert_eq!(Value::Number(1e300).to_json(), format!("{}", 1e300));
    assert_eq!(Value::Number(1_700_000_000.0).to_json(), "1700000000");
    assert_eq!(json::quote("a\"b"), "\"a\\\"b\"");
}
