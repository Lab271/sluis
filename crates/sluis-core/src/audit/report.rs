//! How an audit reports (E2b-S5): token-light text, and JSON for machines.
//!
//! Text is silent per package on success and ends in one summary line; every
//! failure is one line that says which package, which rule, why and what to
//! do. Warnings (findings that don't fail) are one line each, and `quiet`
//! leaves them and a passing summary out. JSON is documented in
//! `docs/audit-json.md`, and stable: findings arrive sorted.

use std::path::PathBuf;

use super::{Finding, Report};
use crate::osv::json_string;

#[mvl::total]
fn subject(f: &Finding) -> String {
    format!("{}:{}@{}", f.registry.name(), f.name, f.version)
}

/// The lockfiles that lock the finding's package, empty when unknown (#450).
#[mvl::total]
fn locked_in(report: &Report, f: &Finding) -> Vec<PathBuf> {
    report
        .locations
        .get(&(
            f.registry.name().to_string(),
            f.name.clone(),
            f.version.clone(),
        ))
        .cloned()
        .unwrap_or_default()
}

/// `locked_in` as one comma-separated string.
#[mvl::total]
fn paths(list: &[PathBuf]) -> String {
    list.iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// ` (in Cargo.lock)` after a finding's line, nothing when the lockfile is unknown.
#[mvl::total]
fn in_lockfiles(report: &Report, f: &Finding) -> String {
    let list = locked_in(report, f);
    match list.is_empty() {
        true => String::new(),
        false => format!(" (in {})", paths(&list)),
    }
}

/// `1 failure`, `2 failures`.
#[mvl::total]
fn count(n: usize, noun: &str) -> String {
    match n {
        1 => format!("{n} {noun}"),
        _ => format!("{n} {noun}s"),
    }
}

/// What a failing audit's summary says it found.
#[mvl::total]
fn tally(failures: usize, warnings: usize) -> String {
    format!(
        "{} · {}",
        count(failures, "failure"),
        count(warnings, "warning")
    )
}

/// The text report. Failures always; warnings and the passing summary unless
/// `quiet`; the failing summary always.
#[mvl::total]
pub fn text(report: &Report, quiet: bool) -> String {
    let mut out = String::new();
    let mut failures = 0usize;
    let mut warnings = 0usize;
    for f in &report.findings {
        if f.fails {
            failures = failures.saturating_add(1);
            out.push_str(&format!(
                "FAIL {} {}: {}; {}{}\n",
                subject(f),
                f.rule,
                f.detail,
                f.advice,
                in_lockfiles(report, f)
            ));
        } else {
            warnings = warnings.saturating_add(1);
            if !quiet {
                out.push_str(&format!(
                    "warn {} {}: {}; {}{}\n",
                    subject(f),
                    f.rule,
                    f.detail,
                    f.advice,
                    in_lockfiles(report, f)
                ));
            }
        }
    }
    for image in &report.images {
        warnings = warnings.saturating_add(1);
        if !quiet {
            out.push_str(&format!(
                "warn image {}:{} {}: not pinned by digest; a tag can move to other bytes, pin it as {}@sha256:…\n",
                image.file.display(),
                image.line,
                image.image,
                image.image
            ));
        }
    }
    if !quiet {
        out.push_str(&newer_text(&report.newer));
    }
    let head = format!(
        "sluis audit: {} packages · {} lockfiles · policy delay={}d · ",
        report.packages, report.lockfiles, report.delay_days
    );
    if failures > 0 {
        out.push_str(&format!("{head}FAILED ({})\n", tally(failures, warnings)));
    } else if !quiet {
        match warnings {
            0 => out.push_str(&format!("{head}ok\n")),
            n => out.push_str(&format!("{head}ok ({})\n", count(n, "warning"))),
        }
    }
    out
}

const RED: &str = "\x1b[1;31m";
const YELLOW: &str = "\x1b[33m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const GREEN: &str = "\x1b[1;32m";
const OFF: &str = "\x1b[0m";

/// The findings that fail, or those that don't, one block per package.
#[mvl::total]
fn blocks(report: &Report, fails: bool) -> Vec<(String, Vec<&Finding>)> {
    let mut out: Vec<(String, Vec<&Finding>)> = Vec::new();
    for f in report.findings.iter().filter(|f| f.fails == fails) {
        let name = subject(f);
        match out.iter_mut().find(|(s, _)| *s == name) {
            Some((_, list)) => list.push(f),
            None => out.push((name, vec![f])),
        }
    }
    out
}

/// The line saying which lockfiles lock a block's package; none when unknown.
#[mvl::total]
fn where_line(report: &Report, list: &[&Finding]) -> String {
    let found = list
        .first()
        .map(|f| locked_in(report, f))
        .unwrap_or_default();
    match found.is_empty() {
        true => String::new(),
        false => format!("     {DIM}in {}{OFF}\n", paths(&found)),
    }
}

/// The text report for a person at a terminal: failures first, then
/// warnings, a package once with each of its findings under it, colour for
/// the verdict and dim for the rest. The plain [`text`] stays the form for
/// pipes and machines (and `NO_COLOR`). `quiet` leaves warnings and a
/// passing summary out, as in [`text`].
#[mvl::total]
pub fn text_pretty(report: &Report, quiet: bool) -> String {
    let mut out = String::new();
    let failing = blocks(report, true);
    let mut warnings = 0usize;
    let mut failures = 0usize;
    for (name, list) in &failing {
        out.push_str(&format!("{RED}FAIL{OFF} {BOLD}{name}{OFF}\n"));
        out.push_str(&where_line(report, list));
        for f in list {
            failures = failures.saturating_add(1);
            out.push_str(&format!("     {DIM}{}: {}{OFF}\n", f.rule, f.detail));
            out.push_str(&format!("     {DIM}→ {}{OFF}\n", f.advice));
        }
    }
    for (name, list) in &blocks(report, false) {
        warnings = warnings.saturating_add(list.len());
        if !quiet {
            out.push_str(&format!("{YELLOW}warn{OFF} {BOLD}{name}{OFF}\n"));
            out.push_str(&where_line(report, list));
            for f in list {
                out.push_str(&format!("     {DIM}{}: {}{OFF}\n", f.rule, f.detail));
                out.push_str(&format!("     {DIM}→ {}{OFF}\n", f.advice));
            }
        }
    }
    for image in &report.images {
        warnings = warnings.saturating_add(1);
        if !quiet {
            out.push_str(&format!(
                "{YELLOW}warn{OFF} {BOLD}image {}{OFF}\n     {DIM}{}:{} not pinned by digest; pin it as {}@sha256:…{OFF}\n",
                image.image,
                image.file.display(),
                image.line,
                image.image
            ));
        }
    }
    let head = format!(
        "sluis audit: {} packages · {} lockfiles · policy delay={}d · ",
        report.packages, report.lockfiles, report.delay_days
    );
    if !quiet {
        out.push_str(&newer_pretty(&report.newer));
    }
    if failures > 0 {
        out.push_str(&format!(
            "{head}{RED}FAILED ({}){OFF}\n",
            tally(failures, warnings)
        ));
    } else if !quiet {
        match warnings {
            0 => out.push_str(&format!("{head}{GREEN}ok{OFF}\n")),
            n => out.push_str(&format!(
                "{head}{GREEN}ok{OFF} {DIM}({}){OFF}\n",
                count(n, "warning")
            )),
        }
    }
    out
}

/// The JSON report (schema 1).
#[mvl::total]
pub fn json(report: &Report) -> String {
    let findings: Vec<String> = report
        .findings
        .iter()
        .map(|f| {
            format!(
                "{{\"rule\":{},\"registry\":{},\"package\":{},\"version\":{},\"fails\":{},\"detail\":{},\"advice\":{},\"lockfiles\":[{}]{}}}",
                json_string(f.rule),
                json_string(f.registry.name()),
                json_string(&f.name),
                json_string(&f.version),
                f.fails,
                json_string(&f.detail),
                json_string(&f.advice),
                locked_in(report, f)
                    .iter()
                    .map(|p| json_string(&p.display().to_string()))
                    .collect::<Vec<_>>()
                    .join(","),
                f.kind
                    .as_deref()
                    .map(|k| format!(",\"kind\":{}", json_string(k)))
                    .unwrap_or_default()
            )
        })
        .collect();
    let images: Vec<String> = report
        .images
        .iter()
        .map(|i| {
            format!(
                "{{\"file\":{},\"line\":{},\"image\":{}}}",
                json_string(&i.file.display().to_string()),
                i.line,
                json_string(&i.image)
            )
        })
        .collect();
    let newer: Vec<String> = report
        .newer
        .iter()
        .map(|f| {
            format!(
                "{{\"rule\":{},\"registry\":{},\"package\":{},\"version\":{},\"fails\":false,\"detail\":{},\"advice\":{}}}",
                json_string(f.rule),
                json_string(f.registry.name()),
                json_string(&f.name),
                json_string(&f.version),
                json_string(&f.detail),
                json_string(&f.advice)
            )
        })
        .collect();
    format!(
        "{{\"schema\":1,\"result\":\"{}\",\"packages\":{},\"lockfiles\":{},\"policy\":{{\"delay_days\":{}}},\"findings\":[{}],\"images\":[{}],\"newer\":[{}]}}\n",
        if report.failed() { "fail" } else { "ok" },
        report.packages,
        report.lockfiles,
        report.delay_days,
        findings.join(","),
        images.join(","),
        newer.join(",")
    )
}

/// The newer versions for pipes and machines: one line each, in the form of
/// the other findings, with `newer` for its first word.
#[mvl::total]
fn newer_text(newer: &[Finding]) -> String {
    let mut out = String::new();
    for f in newer {
        out.push_str(&format!(
            "newer {} {}: {}; {}\n",
            subject(f),
            f.rule,
            f.detail,
            f.advice
        ));
    }
    out
}

/// The newer versions for a person at a terminal: a heading, then one line
/// each, the locked version and the newer one. Nothing at all when there are
/// none.
#[mvl::total]
fn newer_pretty(newer: &[Finding]) -> String {
    if newer.is_empty() {
        return String::new();
    }
    let mut out = format!("{BOLD}newer versions{OFF}\n");
    for f in newer {
        out.push_str(&format!(
            "  {DIM}{}{OFF} → {GREEN}{}{OFF}\n",
            subject(f),
            f.detail
        ));
    }
    out
}
