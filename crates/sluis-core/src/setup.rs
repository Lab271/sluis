//! Editing cargo's `config.toml`, npm's `.npmrc`, uv's `uv.toml`, pip's
//! `pip.conf` and Go's env file for `sluis setup` / `--undo` (spec 001, Req 2): merging a
//! single `key = "value"` into an existing (or new) flat TOML table or the
//! top of a TOML file, a `key = value` into an ini section, and a
//! `key=value` into a flat ini file, precisely enough that undoing restores
//! the file byte for byte. No general TOML/ini parsing: only what source
//! replacement, `registry=` and `index-url` need. No effects: these functions take and return file contents as
//! strings; `src/cli/setup.rs` does the reading and writing.

/// One key `sluis setup` set, and enough to put it back: the table it lives
/// in (`None` for npm's flat file, `""` for the top of a TOML file), whether `sluis setup` created that table,
/// the line that was there before (`None` if the key didn't exist), and
/// whether the file ended with a newline before this edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    pub table: Option<String>,
    pub created_table: bool,
    pub key: String,
    pub previous: Option<String>,
    pub had_trailing_newline: bool,
}

/// The `key` name of a `key = value` / `key=value` line, or `None` for a
/// comment, a table header or a blank line.
#[mvl::total]
fn key_name(line: &str) -> Option<String> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
        return None;
    }
    trimmed.split('=').next().map(|k| k.trim().to_string())
}

#[mvl::total]
fn had_trailing_newline(content: &str) -> bool {
    content.is_empty() || content.ends_with('\n')
}

/// Joins `lines`, ending with a newline unless `lines` is empty or
/// `trailing` is false.
#[mvl::total]
fn join(lines: &[String], trailing: bool) -> String {
    let mut out = lines.join("\n");
    if !out.is_empty() && trailing {
        out.push('\n');
    }
    out
}

/// The half-open line range of table `[table]` in `lines` (its header up to,
/// but not including, the next table header or the end of the file), and the
/// index of the header line itself.
#[mvl::total]
fn table_range(lines: &[String], table: &str) -> Option<(usize, usize)> {
    let header = format!("[{table}]");
    let start = lines.iter().position(|l| l.trim() == header)?;
    let end = lines
        .iter()
        .enumerate()
        .skip(start.saturating_add(1))
        .find(|(_, l)| l.trim_start().starts_with('['))
        .map(|(i, _)| i)
        .unwrap_or(lines.len());
    Some((start, end))
}

/// The half-open line range holding `table`'s keys: after its header, or for
/// `""` the top of the file, before any table header.
#[mvl::total]
fn key_range(lines: &[String], table: &str) -> Option<(usize, usize)> {
    if table.is_empty() {
        let end = lines
            .iter()
            .position(|l| l.trim_start().starts_with('['))
            .unwrap_or(lines.len());
        return Some((0, end));
    }
    table_range(lines, table).map(|(start, end)| (start.saturating_add(1), end))
}

#[mvl::total]
fn find_key(lines: &[String], start: usize, end: usize, key: &str) -> Option<usize> {
    lines
        .iter()
        .enumerate()
        .skip(start)
        .take(end.saturating_sub(start))
        .find(|(_, l)| key_name(l).as_deref() == Some(key))
        .map(|(i, _)| i)
}

/// Sets `key = "value"` inside `[table]` in `content` (or at the top of the
/// file, for `""`), creating the table (with a blank separator line before
/// it, if the file is non-empty) when it doesn't already exist. Idempotent to
/// call again with the same arguments, modulo the `Edit`'s `previous` field
/// reflecting whatever was there.
#[mvl::total]
pub fn set_toml_key(content: &str, table: &str, key: &str, value: &str) -> (String, Edit) {
    set_line(content, table, key, format!("{key} = \"{value}\""))
}

/// Sets `key = value` (unquoted, as ini files write it) inside `[section]`
/// in `content`, like [`set_toml_key`]: pip's `pip.conf`.
#[mvl::total]
pub fn set_section_key(content: &str, section: &str, key: &str, value: &str) -> (String, Edit) {
    set_line(content, section, key, format!("{key} = {value}"))
}

/// Puts `new_line` for `key` into `table`, replacing the key's line if there
/// is one.
#[mvl::total]
fn set_line(content: &str, table: &str, key: &str, new_line: String) -> (String, Edit) {
    let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
    let created_table = match key_range(&lines, table) {
        Some(_) => false,
        None => {
            if !lines.is_empty() {
                lines.push(String::new());
            }
            lines.push(format!("[{table}]"));
            true
        }
    };
    let (key_start, end) = key_range(&lines, table).unwrap_or((lines.len(), lines.len()));
    let previous = find_key(&lines, key_start, end, key).and_then(|i| lines.get(i).cloned());
    match find_key(&lines, key_start, end, key) {
        Some(i) => {
            if let Some(slot) = lines.get_mut(i) {
                *slot = new_line;
            }
        }
        None => {
            // After the table's last line, before the blank lines that
            // separate it from the next table.
            let at = lines
                .iter()
                .enumerate()
                .take(end)
                .skip(key_start)
                .rfind(|(_, l)| !l.trim().is_empty())
                .map_or(key_start, |(i, _)| i.saturating_add(1));
            lines.insert(at, new_line);
        }
    }
    let edit = Edit {
        table: Some(table.to_string()),
        created_table,
        key: key.to_string(),
        previous,
        had_trailing_newline: had_trailing_newline(content),
    };
    (join(&lines, true), edit)
}

/// Reverts one `Edit` made by [`set_toml_key`] or [`set_section_key`]
/// against its (possibly further edited) current `content`. A no-op if the
/// table is already gone.
#[mvl::total]
pub fn revert_toml_key(content: &str, edit: &Edit) -> String {
    let Some(table) = edit.table.as_deref() else {
        return content.to_string();
    };
    let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
    let Some((key_start, end)) = key_range(&lines, table) else {
        return content.to_string();
    };
    if let Some(i) = find_key(&lines, key_start, end, &edit.key) {
        match &edit.previous {
            Some(prev) => {
                if let Some(slot) = lines.get_mut(i) {
                    *slot = prev.clone();
                }
            }
            None => {
                lines.remove(i);
            }
        }
    }
    if edit.created_table {
        if let Some((header, _)) = table_range(&lines, table) {
            lines.remove(header);
            if let Some(before) = header.checked_sub(1) {
                if lines.get(before).is_some_and(|l| l.is_empty()) {
                    lines.remove(before);
                }
            }
        }
    }
    join(&lines, edit.had_trailing_newline)
}

/// Sets `key=value` in `content` (npm's flat `.npmrc` style: no tables),
/// appending it if it doesn't already exist.
#[mvl::total]
pub fn set_ini_key(content: &str, key: &str, value: &str) -> (String, Edit) {
    let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
    let new_line = format!("{key}={value}");
    let previous = lines
        .iter()
        .position(|l| key_name(l).as_deref() == Some(key))
        .and_then(|i| lines.get(i).cloned());
    match lines
        .iter()
        .position(|l| key_name(l).as_deref() == Some(key))
    {
        Some(i) => {
            if let Some(slot) = lines.get_mut(i) {
                *slot = new_line;
            }
        }
        None => lines.push(new_line),
    }
    let edit = Edit {
        table: None,
        created_table: false,
        key: key.to_string(),
        previous,
        had_trailing_newline: had_trailing_newline(content),
    };
    (join(&lines, true), edit)
}

/// Reverts one `Edit` made by [`set_ini_key`] against its current `content`.
#[mvl::total]
pub fn revert_ini_key(content: &str, edit: &Edit) -> String {
    let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
    if let Some(i) = lines
        .iter()
        .position(|l| key_name(l).as_deref() == Some(edit.key.as_str()))
    {
        match &edit.previous {
            Some(prev) => {
                if let Some(slot) = lines.get_mut(i) {
                    *slot = prev.clone();
                }
            }
            None => {
                lines.remove(i);
            }
        }
    }
    join(&lines, edit.had_trailing_newline)
}

/// The value of `key` in a flat `KEY=value` file (Go's env file), if set and
/// not empty.
#[mvl::total]
fn flat_value(file: &str, key: &str) -> Option<String> {
    file.lines()
        .filter_map(|line| line.split_once('='))
        .find(|(name, _)| name.trim() == key)
        .map(|(_, value)| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// What in a Go setup lets modules go around sluis, as sentences for
/// `sluis setup` to print (ADR-0015, decision 5). `environment` has the
/// `(name, value)` of the Go variables set in the environment; `file` is the
/// go env file as it was before setup. The environment wins over the file,
/// as it does for `go`.
#[mvl::total]
pub fn go_warnings(environment: &[(String, String)], file: &str) -> Vec<String> {
    let from_environment = |name: &str| {
        environment
            .iter()
            .find(|(n, v)| ![n == name, !v.is_empty()].contains(&false))
            .map(|(_, v)| v.clone())
    };
    let value = |name: &str| from_environment(name).or_else(|| flat_value(file, name));
    let mut out = Vec::new();
    for (name, consequence) in [
        (
            "GOPRIVATE",
            "modules matching it are fetched around sluis and not checked against the checksum database",
        ),
        ("GONOPROXY", "modules matching it are fetched around sluis"),
        (
            "GONOSUMDB",
            "modules matching it are not checked against the checksum database",
        ),
    ] {
        if let Some(value) = value(name) {
            out.push(format!("{name} is set ({value}): {consequence}"));
        }
    }
    if let Some(sumdb) = value("GOSUMDB") {
        if ![
            sumdb != "sum.golang.org",
            !sumdb.starts_with("sum.golang.org+"),
        ]
        .contains(&false)
        {
            out.push(format!(
                "GOSUMDB is {sumdb}: sluis serves only sum.golang.org, so go contacts it directly (or, for off, checks nothing)"
            ));
        }
    }
    if let Some(proxy) = from_environment("GOPROXY") {
        out.push(format!(
            "GOPROXY is set in the environment ({proxy}) and overrides the go env file; unset it for go to use sluis"
        ));
    }
    out
}
