//! A small in-tree JSON parser, `#[mvl::total]`, for npm packuments and later
//! OIDC and PyPI (ADR-0001). Never panics on hostile input: invalid UTF-8,
//! deeply nested structures and huge numbers all come back as [`JsonError`],
//! never a crash.
//!
//! Every scan uses a `for _ in 0..max` loop bounded by the document's own
//! length, rather than `while`/`loop` (rust-total requires a proved
//! termination measure for those; a `for` over a fixed range needs none).

use std::iter::Peekable;
use std::str::Chars;

/// A parsed JSON value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// Every JSON number, as `f64` (its native precision; large integers keep
    /// their sign and magnitude but may lose exactness, same as every other
    /// JSON parser without an arbitrary-precision mode).
    Number(f64),
    String(String),
    Array(Vec<Value>),
    /// Insertion order preserved; npm packuments are small enough that a
    /// linear scan by key is fine, and it avoids pulling in a map's
    /// non-determinism (ADR-0001).
    Object(Vec<(String, Value)>),
}

impl Value {
    /// This value's field, if it is an object and has one.
    #[mvl::total]
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// This value as a string slice, if it is one.
    #[mvl::total]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// This value as compact JSON, with object fields in insertion order, so
    /// the same value always serializes to the same bytes (a signature is
    /// made over them). Integers up to 2^53 print without a fraction.
    #[mvl::total]
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        write_value(self, &mut out);
        out
    }
}

/// A string as a JSON string literal, quotes included.
#[mvl::total]
pub fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len().saturating_add(2));
    write_string(text, &mut out);
    out
}

#[mvl::total]
fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[mvl::total]
fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&format_number(*n)),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => write_array(items, out),
        Value::Object(fields) => write_object(fields, out),
    }
}

#[mvl::total]
fn write_array(items: &[Value], out: &mut String) {
    out.push('[');
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        write_value(item, out);
    }
    out.push(']');
}

#[mvl::total]
fn write_object(fields: &[(String, Value)], out: &mut String) {
    out.push('{');
    for (index, (key, item)) in fields.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        write_string(key, out);
        out.push(':');
        write_value(item, out);
    }
    out.push('}');
}

/// JSON has no NaN or infinity; they become `null`.
#[mvl::total]
fn format_number(n: f64) -> String {
    let integral = ![n.fract() == 0.0, n.abs() < 9_007_199_254_740_992.0].contains(&false);
    match (n.is_finite(), integral) {
        (false, _) => "null".to_string(),
        (true, true) => format!("{n:.0}"),
        (true, false) => format!("{n}"),
    }
}

/// Why parsing failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    InvalidUtf8,
    UnexpectedEnd,
    UnexpectedChar(char),
    TooDeep,
    TrailingData,
}

/// How deeply arrays and objects may nest, so hostile input errors out
/// instead of exhausting the stack.
const MAX_DEPTH: u32 = 64;

/// Parse a complete JSON document from bytes. Never panics: invalid UTF-8 and
/// malformed or hostile JSON both come back as [`JsonError`].
#[mvl::total]
pub fn parse(input: &[u8]) -> Result<Value, JsonError> {
    let text = std::str::from_utf8(input).map_err(|_| JsonError::InvalidUtf8)?;
    // One character can never take more than its own count of scan steps to
    // pass, so `char_count + 1` bounds every loop below, no matter which
    // function is scanning.
    let max = text.chars().count().saturating_add(1);
    let mut chars = text.chars().peekable();
    let value = parse_value(&mut chars, 0, max)?;
    skip_whitespace(&mut chars, max);
    match chars.next() {
        None => Ok(value),
        Some(c) => Err(JsonError::UnexpectedChar(c)),
    }
}

#[mvl::total]
fn skip_whitespace(chars: &mut Peekable<Chars>, max: usize) {
    for _ in 0..max {
        match chars.peek() {
            Some(c) if c.is_whitespace() => {
                chars.next();
            }
            _ => break,
        }
    }
}

#[mvl::total]
fn parse_value(chars: &mut Peekable<Chars>, depth: u32, max: usize) -> Result<Value, JsonError> {
    if depth > MAX_DEPTH {
        return Err(JsonError::TooDeep);
    }
    skip_whitespace(chars, max);
    match chars.peek() {
        None => Err(JsonError::UnexpectedEnd),
        Some('"') => parse_string(chars, max).map(Value::String),
        Some('{') => parse_object(chars, depth, max),
        Some('[') => parse_array(chars, depth, max),
        Some('t') => parse_literal(chars, "true", Value::Bool(true)),
        Some('f') => parse_literal(chars, "false", Value::Bool(false)),
        Some('n') => parse_literal(chars, "null", Value::Null),
        Some(c) if *c == '-' || c.is_ascii_digit() => parse_number(chars, max),
        Some(c) => Err(JsonError::UnexpectedChar(*c)),
    }
}

#[mvl::total]
fn parse_literal(
    chars: &mut Peekable<Chars>,
    literal: &str,
    value: Value,
) -> Result<Value, JsonError> {
    for expected in literal.chars() {
        match chars.next() {
            Some(c) if c == expected => {}
            Some(c) => return Err(JsonError::UnexpectedChar(c)),
            None => return Err(JsonError::UnexpectedEnd),
        }
    }
    Ok(value)
}

#[mvl::total]
fn expect(chars: &mut Peekable<Chars>, expected: char) -> Result<(), JsonError> {
    match chars.next() {
        Some(c) if c == expected => Ok(()),
        Some(c) => Err(JsonError::UnexpectedChar(c)),
        None => Err(JsonError::UnexpectedEnd),
    }
}

#[mvl::total]
fn parse_string(chars: &mut Peekable<Chars>, max: usize) -> Result<String, JsonError> {
    expect(chars, '"')?;
    let mut out = String::new();
    for _ in 0..max {
        match chars.next() {
            None => return Err(JsonError::UnexpectedEnd),
            Some('"') => return Ok(out),
            Some('\\') => match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('b') => out.push('\u{8}'),
                Some('f') => out.push('\u{c}'),
                Some('u') => out.push(parse_unicode_escape(chars)?),
                Some(c) => return Err(JsonError::UnexpectedChar(c)),
                None => return Err(JsonError::UnexpectedEnd),
            },
            Some(c) => out.push(c),
        }
    }
    Err(JsonError::UnexpectedEnd)
}

#[mvl::total]
fn parse_unicode_escape(chars: &mut Peekable<Chars>) -> Result<char, JsonError> {
    let mut code: u32 = 0;
    for _ in 0..4 {
        let c = chars.next().ok_or(JsonError::UnexpectedEnd)?;
        let digit = c.to_digit(16).ok_or(JsonError::UnexpectedChar(c))?;
        code = code.checked_mul(16).ok_or(JsonError::TooDeep)?;
        code = code.checked_add(digit).ok_or(JsonError::TooDeep)?;
    }
    // An unpaired surrogate isn't a valid `char`; hostile input just becomes
    // the replacement character rather than a panic.
    Ok(char::from_u32(code).unwrap_or('\u{fffd}'))
}

#[mvl::total]
fn parse_number(chars: &mut Peekable<Chars>, max: usize) -> Result<Value, JsonError> {
    let mut raw = String::new();
    if chars.peek() == Some(&'-') {
        raw.push(chars.next().unwrap_or('-'));
    }
    let mut saw_digit = false;
    for _ in 0..max {
        match chars.peek() {
            Some(c) if c.is_ascii_digit() => {
                saw_digit = true;
                raw.push(*c);
                chars.next();
            }
            _ => break,
        }
    }
    if !saw_digit {
        return Err(JsonError::UnexpectedEnd);
    }
    if chars.peek() == Some(&'.') {
        raw.push('.');
        chars.next();
        for _ in 0..max {
            match chars.peek() {
                Some(c) if c.is_ascii_digit() => {
                    raw.push(*c);
                    chars.next();
                }
                _ => break,
            }
        }
    }
    if matches!(chars.peek(), Some('e') | Some('E')) {
        raw.push(chars.next().unwrap_or('e'));
        if matches!(chars.peek(), Some('+') | Some('-')) {
            raw.push(chars.next().unwrap_or('+'));
        }
        for _ in 0..max {
            match chars.peek() {
                Some(c) if c.is_ascii_digit() => {
                    raw.push(*c);
                    chars.next();
                }
                _ => break,
            }
        }
    }
    let n: f64 = raw.parse().unwrap_or(f64::NAN);
    if n.is_finite() {
        Ok(Value::Number(n))
    } else {
        // A number too large or malformed to represent finitely: hostile
        // input, refused rather than silently turned into infinity.
        Err(JsonError::UnexpectedChar('0'))
    }
}

#[mvl::total]
fn parse_array(chars: &mut Peekable<Chars>, depth: u32, max: usize) -> Result<Value, JsonError> {
    expect(chars, '[')?;
    let mut items = Vec::new();
    skip_whitespace(chars, max);
    if chars.peek() == Some(&']') {
        chars.next();
        return Ok(Value::Array(items));
    }
    let next_depth = depth.saturating_add(1);
    for _ in 0..max {
        items.push(parse_value(chars, next_depth, max)?);
        skip_whitespace(chars, max);
        match chars.next() {
            Some(',') => continue,
            Some(']') => return Ok(Value::Array(items)),
            Some(c) => return Err(JsonError::UnexpectedChar(c)),
            None => return Err(JsonError::UnexpectedEnd),
        }
    }
    Err(JsonError::UnexpectedEnd)
}

#[mvl::total]
fn parse_object(chars: &mut Peekable<Chars>, depth: u32, max: usize) -> Result<Value, JsonError> {
    expect(chars, '{')?;
    let mut fields = Vec::new();
    skip_whitespace(chars, max);
    if chars.peek() == Some(&'}') {
        chars.next();
        return Ok(Value::Object(fields));
    }
    let next_depth = depth.saturating_add(1);
    for _ in 0..max {
        skip_whitespace(chars, max);
        let key = parse_string(chars, max)?;
        skip_whitespace(chars, max);
        expect(chars, ':')?;
        let value = parse_value(chars, next_depth, max)?;
        fields.push((key, value));
        skip_whitespace(chars, max);
        match chars.next() {
            Some(',') => continue,
            Some('}') => return Ok(Value::Object(fields)),
            Some(c) => return Err(JsonError::UnexpectedChar(c)),
            None => return Err(JsonError::UnexpectedEnd),
        }
    }
    Err(JsonError::UnexpectedEnd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[mvl::total]
    fn parses_every_value_kind() {
        assert_eq!(parse(b"null"), Ok(Value::Null));
        assert_eq!(parse(b"true"), Ok(Value::Bool(true)));
        assert_eq!(parse(b"false"), Ok(Value::Bool(false)));
        assert_eq!(parse(b"1.5e2"), Ok(Value::Number(150.0)));
        assert_eq!(parse(b"\"a\\nb\""), Ok(Value::String("a\nb".to_string())));
        assert_eq!(
            parse(b"[1, 2]"),
            Ok(Value::Array(vec![Value::Number(1.0), Value::Number(2.0)]))
        );
        let obj = parse(b"{\"a\": 1}").unwrap_or(Value::Null);
        assert_eq!(obj.get("a"), Some(&Value::Number(1.0)));
    }

    #[test]
    #[mvl::total]
    fn a_packument_shaped_document_parses() {
        let doc = br#"{"name":"left-pad","time":{"1.3.0":"2015-02-24T16:54:33.291Z"},"versions":{"1.3.0":{"dist":{"integrity":"sha512-abc"}}}}"#;
        let value = parse(doc).unwrap_or(Value::Null);
        assert_eq!(
            value
                .get("time")
                .and_then(|t| t.get("1.3.0"))
                .and_then(Value::as_str),
            Some("2015-02-24T16:54:33.291Z")
        );
    }

    #[test]
    #[mvl::total]
    fn invalid_utf8_is_an_error_not_a_panic() {
        assert_eq!(parse(&[0xff, 0xfe, 0xfd]), Err(JsonError::InvalidUtf8));
    }

    #[test]
    #[mvl::total]
    fn deeply_nested_arrays_are_refused_not_overflowed() {
        let mut doc = "[".repeat(10_000);
        doc.push_str(&"]".repeat(10_000));
        assert_eq!(parse(doc.as_bytes()), Err(JsonError::TooDeep));
    }

    #[test]
    #[mvl::total]
    fn a_huge_number_is_refused_not_infinite() {
        let doc = "1".repeat(400);
        assert_eq!(parse(doc.as_bytes()), Err(JsonError::UnexpectedChar('0')));
    }

    #[test]
    #[mvl::total]
    fn truncated_and_malformed_input_never_panics() {
        for doc in [
            "",
            "{",
            "[",
            "\"unterminated",
            "{\"a\":}",
            "tru",
            "{\"a\": 1,}",
            "[1,]",
            "\"\\u12\"",
            "01",
            "--1",
        ] {
            let outcome = parse(doc.as_bytes());
            assert!(matches!(outcome, Ok(_) | Err(_)));
        }
    }
}
