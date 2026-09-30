//! Edits to the policy file that `sluis admin` makes (E4-S3): adding and
//! removing an `[[exclude]]` table as text, so everything else in the file
//! (comments, order, other tables) stays as the humans who keep it in git
//! wrote it. Every result is parsed again before it is returned: an edit
//! never produces a file the server would refuse.

use crate::policy::{Exclusion, parse, same_name};
use crate::registry::Registry;
use crate::toml;

/// `text` with `exclusion` appended as an `[[exclude]]` table. Refused if
/// the same package and range is already excluded.
#[mvl::total]
pub fn add_exclusion(text: &str, exclusion: &Exclusion) -> Result<String, String> {
    let policy = parse(text).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    if policy.exclusions.iter().any(|e| {
        same_exclusion(
            e,
            exclusion.registry,
            &exclusion.name,
            exclusion.versions.as_deref(),
        )
    }) {
        return Err(format!(
            "{} {}{} is already excluded",
            exclusion.registry.name(),
            exclusion.name,
            range_words(exclusion.versions.as_deref())
        ));
    }
    let mut out = text.to_string();
    // A blank line between it and what comes before.
    if !out.is_empty() {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }
    out.push_str("[[exclude]]\n");
    out.push_str(&format!(
        "registry = {}\n",
        quote(exclusion.registry.name())
    ));
    out.push_str(&format!("name = {}\n", quote(&exclusion.name)));
    if let Some(range) = &exclusion.versions {
        out.push_str(&format!("versions = {}\n", quote(range)));
    }
    out.push_str(&format!("reason = {}\n", quote(&exclusion.reason)));
    out.push_str(&format!("date = {}\n", exclusion.date));
    let check = parse(&out).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    if !check.exclusions.contains(exclusion) {
        return Err("the exclusion didn't read back as written".to_string());
    }
    Ok(out)
}

/// `text` without the `[[exclude]]` table for `name` (and exactly `versions`,
/// or no range): the table's lines go, and nothing else. Refused if there is
/// no such table.
#[mvl::total]
pub fn remove_exclusion(
    text: &str,
    registry: Registry,
    name: &str,
    versions: Option<&str>,
) -> Result<String, String> {
    let policy = parse(text).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    let tables = toml::read(text).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    // Exclusions are the `[[exclude]]` tables, in order: the n-th of each.
    let index = policy
        .exclusions
        .iter()
        .position(|e| same_exclusion(e, registry, name, versions))
        .ok_or_else(|| {
            format!(
                "{} {name}{} is not on the exclusion list",
                registry.name(),
                range_words(versions)
            )
        })?;
    let table = tables
        .iter()
        .filter(|t| t.name == "exclude")
        .nth(index)
        .ok_or_else(|| "the exclusion list and the file disagree".to_string())?;
    // Its header and its fields: a comment above it, or above the next
    // table, stays where it is.
    let lines: Vec<&str> = text.lines().collect();
    let blank = |line: usize| {
        line.checked_sub(1)
            .and_then(|i| lines.get(i))
            .is_none_or(|l| l.trim().is_empty())
    };
    let first = table.line;
    let mut last = table.fields.iter().map(|f| f.line).max().unwrap_or(first);
    // Of the blank lines around it, one stays.
    if let (true, true, true) = (
        blank(first.saturating_sub(1)),
        blank(last.saturating_add(1)),
        last < lines.len(),
    ) {
        last = last.saturating_add(1);
    }
    let kept: Vec<&str> = lines
        .iter()
        .enumerate()
        .filter(|(i, _)| !(first..=last).contains(&i.saturating_add(1)))
        .map(|(_, l)| *l)
        .collect();
    let mut out = kept.join("\n").trim_end_matches('\n').to_string();
    if !out.trim().is_empty() {
        out.push('\n');
    }
    parse(&out).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    Ok(out)
}

/// Whether `e` is the exclusion of `name` with exactly `versions`.
#[mvl::total]
fn same_exclusion(e: &Exclusion, registry: Registry, name: &str, versions: Option<&str>) -> bool {
    ![
        e.registry == registry,
        same_name(registry, &e.name, name),
        e.versions.as_deref() == versions,
    ]
    .contains(&false)
}

#[mvl::total]
fn range_words(versions: Option<&str>) -> String {
    versions.map(|v| format!(" {v}")).unwrap_or_default()
}

/// A TOML basic string, with the two escapes the policy reader knows.
#[mvl::total]
fn quote(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}
