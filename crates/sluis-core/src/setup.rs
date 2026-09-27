//! Editing cargo's `config.toml` and npm's `.npmrc` for `sluis setup` /
//! `--undo` (spec 001, Req 2): merging a single `key = "value"` into an
//! existing (or new) flat TOML table, and a single `key=value` into an ini
//! file, precisely enough that undoing restores the file byte for byte. No
//! general TOML/ini parsing: only what source replacement and `registry=`
//! need. No effects: these functions take and return file contents as
//! strings; `src/cli/setup.rs` does the reading and writing.

/// One key `sluis setup` set, and enough to put it back: the table it lives
/// in (`None` for npm's flat file), whether `sluis setup` created that table,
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

/// Sets `key = "value"` inside `[table]` in `content`, creating the table
/// (with a blank separator line before it, if the file is non-empty) when it
/// doesn't already exist. Idempotent to call again with the same arguments,
/// modulo the `Edit`'s `previous` field reflecting whatever was there.
#[mvl::total]
pub fn set_toml_key(content: &str, table: &str, key: &str, value: &str) -> (String, Edit) {
    let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
    let (start, created_table) = match table_range(&lines, table) {
        Some((s, _)) => (s, false),
        None => {
            if !lines.is_empty() {
                lines.push(String::new());
            }
            lines.push(format!("[{table}]"));
            (lines.len().saturating_sub(1), true)
        }
    };
    let end = table_range(&lines, table).map_or(lines.len(), |(_, e)| e);
    let new_line = format!("{key} = \"{value}\"");
    let key_start = start.saturating_add(1);
    let previous = find_key(&lines, key_start, end, key).and_then(|i| lines.get(i).cloned());
    match find_key(&lines, key_start, end, key) {
        Some(i) => {
            if let Some(slot) = lines.get_mut(i) {
                *slot = new_line;
            }
        }
        None => lines.insert(end, new_line),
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

/// Reverts one `Edit` made by [`set_toml_key`] against its (possibly further
/// edited) current `content`. A no-op if the table is already gone.
#[mvl::total]
pub fn revert_toml_key(content: &str, edit: &Edit) -> String {
    let Some(table) = edit.table.as_deref() else {
        return content.to_string();
    };
    let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
    let Some((start, end)) = table_range(&lines, table) else {
        return content.to_string();
    };
    if let Some(i) = find_key(&lines, start.saturating_add(1), end, &edit.key) {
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
