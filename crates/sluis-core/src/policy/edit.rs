//! Edits to the policy file that `sluis admin` makes (E4-S3, #309): adding and
//! removing an `[[exclude]]`, `[[allow_name]]`, `[[allow_source]]`, `[[allow_git]]`, `[[deny_git]]` or `[[cut]]` table as
//! text, so everything else in the file
//! (comments, order, other tables) stays as the humans who keep it in git
//! wrote it. Every result is parsed again before it is returned: an edit
//! never produces a file the server would refuse.

use crate::policy::git::{AllowedGit, DeniedGit};
use crate::policy::{AllowedName, AllowedSource, Cut, CutOff, Exclusion, Policy, parse};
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
    let mut fields = vec![
        ("registry", quote(exclusion.registry.name())),
        ("name", quote(&exclusion.name)),
    ];
    if let Some(range) = &exclusion.versions {
        fields.push(("versions", quote(range)));
    }
    fields.push(("reason", quote(&exclusion.reason)));
    fields.push(("date", exclusion.date.clone()));
    let out = append_table(text, "exclude", &fields);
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
    remove_table(text, "exclude", index)
}

/// `text` with `allowed` appended as an `[[allow_name]]` table. Refused if
/// the name is already allowed.
#[mvl::total]
pub fn add_allowed_name(text: &str, allowed: &AllowedName) -> Result<String, String> {
    let policy = parse(text).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    if policy.name_allowed(allowed.registry, &allowed.name) {
        return Err(format!(
            "{} {} is already allowed as a look-alike",
            allowed.registry.name(),
            allowed.name
        ));
    }
    let fields = [
        ("registry", quote(allowed.registry.name())),
        ("name", quote(&allowed.name)),
        ("reason", quote(&allowed.reason)),
    ];
    let out = append_table(text, "allow_name", &fields);
    let check = parse(&out).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    if !check.allowed_names.contains(allowed) {
        return Err("the allowed name didn't read back as written".to_string());
    }
    Ok(out)
}

/// `text` without the `[[allow_name]]` table for `name`. Refused if there is
/// no such table.
#[mvl::total]
pub fn remove_allowed_name(text: &str, registry: Registry, name: &str) -> Result<String, String> {
    let policy = parse(text).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    let index = policy
        .allowed_names
        .iter()
        .position(|a| a.registry == registry && registry.same_package(&a.name, name))
        .ok_or_else(|| format!("{} {name} is not allowed as a look-alike", registry.name()))?;
    remove_table(text, "allow_name", index)
}

/// `text` with `allowed` appended as an `[[allow_source]]` table. Refused if
/// that package and source is already allowed.
#[mvl::total]
pub fn add_allowed_source(text: &str, allowed: &AllowedSource) -> Result<String, String> {
    let policy = parse(text).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    if source_position(&policy, &allowed.name, &allowed.source).is_some() {
        return Err(format!(
            "{} from {} is already allowed",
            allowed.name, allowed.source
        ));
    }
    let fields = [
        ("name", quote(&allowed.name)),
        ("source", quote(&allowed.source)),
        ("reason", quote(&allowed.reason)),
    ];
    let out = append_table(text, "allow_source", &fields);
    let check = parse(&out).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    if !check.allowed_sources.contains(allowed) {
        return Err("the allowed source didn't read back as written".to_string());
    }
    Ok(out)
}

/// `text` without the `[[allow_source]]` table for `name` and exactly
/// `source`. Refused if there is no such table.
#[mvl::total]
pub fn remove_allowed_source(text: &str, name: &str, source: &str) -> Result<String, String> {
    let policy = parse(text).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    let index = source_position(&policy, name, source)
        .ok_or_else(|| format!("{name} from {source} is not an allowed source"))?;
    remove_table(text, "allow_source", index)
}

#[mvl::total]
fn source_position(policy: &Policy, name: &str, source: &str) -> Option<usize> {
    policy
        .allowed_sources
        .iter()
        .position(|a| a.name == name && a.source == source)
}

/// `text` with `allowed` appended as an `[[allow_git]]` table. Refused if
/// that owner on that host is already allowed. The owner and host are
/// compared and written lower case, as the policy reads them.
#[mvl::total]
pub fn add_allowed_git(text: &str, allowed: &AllowedGit) -> Result<String, String> {
    let policy = parse(text).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    if git_allow_position(
        &policy,
        &allowed.host,
        &allowed.owner,
        allowed.repo.as_deref(),
    )
    .is_some()
    {
        return Err(format!(
            "{} is already allowed",
            git_words(&allowed.host, &allowed.owner, allowed.repo.as_deref())
        ));
    }
    let mut fields = vec![
        ("host", quote(&allowed.host)),
        ("owner", quote(&allowed.owner)),
    ];
    if let Some(repo) = &allowed.repo {
        fields.push(("repo", quote(repo)));
    }
    fields.push(("reason", quote(&allowed.reason)));
    let out = append_table(text, "allow_git", &fields);
    let check = parse(&out).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    if !check.allowed_git.contains(allowed) {
        return Err("the allowed git owner didn't read back as written".to_string());
    }
    Ok(out)
}

/// `text` without the `[[allow_git]]` table for `owner` (or one `repo`) on `host`. Refused
/// if there is no such table.
#[mvl::total]
pub fn remove_allowed_git(
    text: &str,
    host: &str,
    owner: &str,
    repo: Option<&str>,
) -> Result<String, String> {
    let policy = parse(text).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    let index = git_allow_position(&policy, host, owner, repo)
        .ok_or_else(|| format!("{} is not allowed", git_words(host, owner, repo)))?;
    remove_table(text, "allow_git", index)
}

#[mvl::total]
fn git_allow_position(
    policy: &Policy,
    host: &str,
    owner: &str,
    repo: Option<&str>,
) -> Option<usize> {
    policy
        .allowed_git
        .iter()
        .position(|a| a.host == host && a.owner == owner && a.repo.as_deref() == repo)
}

/// `text` with `denied` appended as a `[[deny_git]]` table. Refused if that
/// owner (or repository) is already denied.
#[mvl::total]
pub fn add_denied_git(text: &str, denied: &DeniedGit) -> Result<String, String> {
    let policy = parse(text).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    if git_deny_position(&policy, &denied.host, &denied.owner, denied.repo.as_deref()).is_some() {
        return Err(format!(
            "{} is already denied",
            git_words(&denied.host, &denied.owner, denied.repo.as_deref())
        ));
    }
    let mut fields = vec![
        ("host", quote(&denied.host)),
        ("owner", quote(&denied.owner)),
    ];
    if let Some(repo) = &denied.repo {
        fields.push(("repo", quote(repo)));
    }
    fields.push(("reason", quote(&denied.reason)));
    let out = append_table(text, "deny_git", &fields);
    let check = parse(&out).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    if !check.denied_git.contains(denied) {
        return Err("the denied git source didn't read back as written".to_string());
    }
    Ok(out)
}

/// `text` without the `[[deny_git]]` table for that owner (or repository).
/// Refused if there is no such table.
#[mvl::total]
pub fn remove_denied_git(
    text: &str,
    host: &str,
    owner: &str,
    repo: Option<&str>,
) -> Result<String, String> {
    let policy = parse(text).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    let index = git_deny_position(&policy, host, owner, repo)
        .ok_or_else(|| format!("{} is not denied", git_words(host, owner, repo)))?;
    remove_table(text, "deny_git", index)
}

#[mvl::total]
fn git_deny_position(
    policy: &Policy,
    host: &str,
    owner: &str,
    repo: Option<&str>,
) -> Option<usize> {
    policy
        .denied_git
        .iter()
        .position(|d| d.host == host && d.owner == owner && d.repo.as_deref() == repo)
}

/// `host/owner` or `host/owner/repo`, for messages.
#[mvl::total]
pub fn git_words(host: &str, owner: &str, repo: Option<&str>) -> String {
    match repo {
        Some(repo) => format!("{host}/{owner}/{repo}"),
        None => format!("{host}/{owner}"),
    }
}

/// `text` with `cut` appended as a `[[cut]]` table. Refused if that
/// registry, host or jurisdiction is already cut.
#[mvl::total]
pub fn add_cut(text: &str, cut: &Cut) -> Result<String, String> {
    let policy = parse(text).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    if policy.cuts.iter().any(|c| same_cut(&c.what, &cut.what)) {
        return Err(format!("{} is already cut", cut_words(&cut.what)));
    }
    let (key, value) = match &cut.what {
        CutOff::Registry(r) => ("registry", r.name().to_string()),
        CutOff::Host(h) => ("host", h.clone()),
        CutOff::Jurisdiction(j) => ("jurisdiction", j.clone()),
    };
    let fields = [(key, quote(&value)), ("reason", quote(&cut.reason))];
    let out = append_table(text, "cut", &fields);
    let check = parse(&out).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    if !check.cuts.contains(cut) {
        return Err("the cut didn't read back as written".to_string());
    }
    Ok(out)
}

/// `text` without the `[[cut]]` table for `what`. Refused if there is no
/// such table.
#[mvl::total]
pub fn remove_cut(text: &str, what: &CutOff) -> Result<String, String> {
    let policy = parse(text).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    let index = policy
        .cuts
        .iter()
        .position(|c| same_cut(&c.what, what))
        .ok_or_else(|| format!("{} is not cut", cut_words(what)))?;
    remove_table(text, "cut", index)
}

/// What a cut cuts, in words: `registry cargo`, `host example.com`.
#[mvl::total]
pub fn cut_words(what: &CutOff) -> String {
    match what {
        CutOff::Registry(r) => format!("registry {}", r.name()),
        CutOff::Host(h) => format!("host {h}"),
        CutOff::Jurisdiction(j) => format!("jurisdiction {j}"),
    }
}

/// Whether two cuts cut the same thing; hosts and jurisdictions compare
/// without regard to case, as the server matches them.
#[mvl::total]
fn same_cut(a: &CutOff, b: &CutOff) -> bool {
    match (a, b) {
        (CutOff::Registry(x), CutOff::Registry(y)) => x == y,
        (CutOff::Host(x), CutOff::Host(y)) => x.eq_ignore_ascii_case(y),
        (CutOff::Jurisdiction(x), CutOff::Jurisdiction(y)) => x.eq_ignore_ascii_case(y),
        _ => false,
    }
}

/// `text` with a `[[table]]` and its fields appended after a blank line.
#[mvl::total]
fn append_table(text: &str, table: &str, fields: &[(&str, String)]) -> String {
    let mut out = text.to_string();
    // A blank line between it and what comes before.
    if !out.is_empty() {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }
    out.push_str(&format!("[[{table}]]\n"));
    for (key, value) in fields {
        out.push_str(&format!("{key} = {value}\n"));
    }
    out
}

/// `text` without the `index`-th `[[table_name]]`: its header and fields go,
/// and nothing else.
#[mvl::total]
fn remove_table(text: &str, table_name: &str, index: usize) -> Result<String, String> {
    let tables = toml::read(text).map_err(|e| format!("line {}: {}", e.line, e.what))?;
    let table = tables
        .iter()
        .filter(|t| t.name == table_name)
        .nth(index)
        .ok_or_else(|| format!("the `{table_name}` list and the file disagree"))?;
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
        registry.same_package(&e.name, name),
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
