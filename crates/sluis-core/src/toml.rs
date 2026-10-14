//! A small in-tree reader for the TOML subset sluis's own files use (ADR-0001):
//! `key = value` lines at the top, `[[name]]` array-of-tables sections and
//! `[name]` tables (each at most once, never nested).
//! Values are basic strings (`\"` and `\\` escapes only), integers and
//! `YYYY-MM-DD` dates. Comments run from `#` to the end of the line.
//!
//! Anything else is an error with its line, never a guess: sluis reads
//! policy files from git, and a silently misread rule is a hole.
//! `#[mvl::total]`: no scan loops beyond a `for` over the input.

/// A value in a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Str(String),
    Int(i64),
    /// A calendar date as written, `YYYY-MM-DD`, month and day in range.
    Date(String),
}

/// One `key = value` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub key: String,
    pub value: Value,
    /// 1-based line of the field.
    pub line: usize,
}

/// The keys before the first `[[…]]` (name empty), or one `[[name]]` or
/// `[name]` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    pub name: String,
    /// `[[name]]`, one of a list; `false` for `[name]` and the top.
    pub array: bool,
    /// 1-based line of the header (1 for the top of the file).
    pub line: usize,
    pub fields: Vec<Field>,
}

/// Why a file couldn't be read: the 1-based line and what is wrong there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TomlError {
    pub line: usize,
    pub what: &'static str,
}

/// Read a whole file into its tables, the top one first, the `[[…]]` ones in
/// file order.
#[mvl::total]
pub fn read(text: &str) -> Result<Vec<Table>, TomlError> {
    let mut tables = vec![Table {
        name: String::new(),
        array: false,
        line: 1,
        fields: Vec::new(),
    }];
    for (index, raw) in text.lines().enumerate() {
        let line = index.saturating_add(1);
        let trimmed = raw.trim();
        if [trimmed.is_empty(), trimmed.starts_with('#')].contains(&true) {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("[[") {
            let name = rest
                .strip_suffix("]]")
                .map(str::trim)
                .filter(|n| is_bare_key(n))
                .ok_or(TomlError {
                    line,
                    what: "malformed table header",
                })?;
            tables.push(Table {
                name: name.to_string(),
                array: true,
                line,
                fields: Vec::new(),
            });
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('[') {
            let name = rest
                .strip_suffix(']')
                .map(str::trim)
                .filter(|n| is_bare_key(n))
                .ok_or(TomlError {
                    line,
                    what: "malformed table header",
                })?;
            if tables.iter().any(|t| !t.array && t.name == name) {
                return Err(TomlError {
                    line,
                    what: "a [table] appears twice",
                });
            }
            tables.push(Table {
                name: name.to_string(),
                array: false,
                line,
                fields: Vec::new(),
            });
            continue;
        }
        let (key, value) = trimmed.split_once('=').ok_or(TomlError {
            line,
            what: "expected `key = value`",
        })?;
        let key = key.trim();
        if !is_bare_key(key) {
            return Err(TomlError {
                line,
                what: "malformed key",
            });
        }
        let value = parse_value(value.trim(), line)?;
        let Some(table) = tables.last_mut() else {
            return Err(TomlError {
                line,
                what: "no table",
            });
        };
        if table.fields.iter().any(|f| f.key == key) {
            return Err(TomlError {
                line,
                what: "duplicate key",
            });
        }
        table.fields.push(Field {
            key: key.to_string(),
            value,
            line,
        });
    }
    Ok(tables)
}

#[mvl::total]
fn is_bare_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .chars()
            .all(|c| matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9' | '_' | '-'))
}

#[mvl::total]
fn parse_value(value: &str, line: usize) -> Result<Value, TomlError> {
    if let Some(rest) = value.strip_prefix('"') {
        return parse_string(rest, line).map(Value::Str);
    }
    let bare = value.split('#').next().unwrap_or("").trim();
    if is_date(bare) {
        return Ok(Value::Date(bare.to_string()));
    }
    let digits = bare.strip_prefix('-').unwrap_or(bare);
    if ![
        !digits.is_empty(),
        digits.chars().all(|c| c.is_ascii_digit()),
    ]
    .contains(&false)
    {
        return bare.parse().map(Value::Int).map_err(|_| TomlError {
            line,
            what: "integer out of range",
        });
    }
    Err(TomlError {
        line,
        what: "expected a string, integer or date",
    })
}

/// The text after an opening quote, up to the closing one; only a comment
/// may follow it.
#[mvl::total]
fn parse_string(rest: &str, line: usize) -> Result<String, TomlError> {
    let mut out = String::new();
    let mut escaped = false;
    for (index, c) in rest.char_indices() {
        if escaped {
            match c {
                '"' | '\\' => out.push(c),
                _ => {
                    return Err(TomlError {
                        line,
                        what: "unsupported escape",
                    });
                }
            }
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            let after = rest.get(index.saturating_add(1)..).unwrap_or("").trim();
            if [after.is_empty(), after.starts_with('#')].contains(&true) {
                return Ok(out);
            }
            return Err(TomlError {
                line,
                what: "unexpected text after the string",
            });
        } else {
            out.push(c);
        }
    }
    Err(TomlError {
        line,
        what: "unterminated string",
    })
}

/// `YYYY-MM-DD`, with month 01-12 and day 01-31.
#[mvl::total]
fn is_date(text: &str) -> bool {
    let number = |range: std::ops::Range<usize>| {
        text.get(range)
            .filter(|s| s.chars().all(|c| c.is_ascii_digit()))
            .and_then(|s| s.parse::<u32>().ok())
    };
    let shape = matches!(text.as_bytes(), [_, _, _, _, b'-', _, _, b'-', _, _]);
    let month = matches!(number(5..7), Some(1..=12));
    let day = matches!(number(8..10), Some(1..=31));
    shape && month && day && number(0..4).is_some()
}
