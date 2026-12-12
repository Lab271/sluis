//! What `sluis mcp` says about a project (ADR-0009): its components with the
//! facts sluis has, ranked regeneration candidates, and regeneration tickets.
//!
//! Everything returned is a structured field built here. Upstream free text
//! (advisory summaries, package descriptions) is dropped, and names and
//! versions that are not plain identifiers are withheld, so a package cannot
//! put instructions into the agent's context.

use super::graph::{Component, Graph};
use super::review::Found;
use crate::json::Value;
use crate::osv::Advisory;
use crate::policy::Severity;
use crate::record::State;
use crate::review::{Assessment, Now};

/// How much of a project `sluis mcp` shows (ADR-0009's data classification).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    /// Not at all.
    Off,
    /// Everything.
    Public,
    /// Without components that come from outside the public registries
    /// (their names reveal internal packages). The default.
    Internal,
    /// Not at all: only a self-hosted model may see it, and sluis cannot
    /// tell which model asks.
    Sensitive,
}

/// The classification a project's `sluis-mcp.toml` sets with
/// `classification = "off" | "public" | "internal" | "sensitive"`; internal
/// without the file, and sensitive for a value it doesn't know.
#[mvl::total]
pub fn classification(config: Option<&str>) -> Classification {
    let Some(text) = config else {
        return Classification::Internal;
    };
    let Ok(tables) = crate::toml::read(text) else {
        return Classification::Sensitive;
    };
    let value = tables
        .iter()
        .flat_map(|t| t.fields.iter())
        .find(|f| f.key == "classification");
    match value.map(|f| &f.value) {
        None => Classification::Internal,
        Some(crate::toml::Value::Str(s)) => match s.as_str() {
            "off" => Classification::Off,
            "public" => Classification::Public,
            "internal" => Classification::Internal,
            _ => Classification::Sensitive,
        },
        Some(_) => Classification::Sensitive,
    }
}

/// What sluis knows of one component.
struct Facts {
    transitive: usize,
    dependents: usize,
    /// What the server said of it, or why it could not be asked.
    found: Found,
}

/// Malware weighs most, then severity; unlabelled counts as low.
#[mvl::total]
fn points(a: &Advisory) -> usize {
    if a.id.starts_with("MAL-") {
        50
    } else {
        match a.severity {
            Some(Severity::Critical) => 5,
            Some(Severity::High) => 3,
            Some(Severity::Medium) => 2,
            Some(Severity::Low) | None => 1,
        }
    }
}

impl Facts {
    /// None when the facts do not say: a risk of 0 would be a claim. A state
    /// the server holds as blocked or recalled counts even when the current
    /// advisories are unknown; then it is a floor, not a full score.
    #[mvl::total]
    fn risk(&self) -> Option<usize> {
        let Found::Answer(a) = &self.found else {
            return None;
        };
        let state = match a.known.as_ref().map(|k| k.state) {
            Some(State::Blocked | State::Recalled) => 50,
            _ => 0,
        };
        match &a.now {
            Some(Now::Checked(list)) => Some(
                list.iter()
                    .fold(state, |sum, adv| sum.saturating_add(points(adv))),
            ),
            _ => (state > 0).then_some(state),
        }
    }

    /// Candidates rank by risk first, then by the tree they would remove.
    #[mvl::total]
    fn score(&self, risk: usize) -> usize {
        risk.saturating_mul(10)
            .saturating_add(self.transitive)
            .saturating_add(self.dependents)
    }

    /// How many users the server served this version to, if it knows.
    #[mvl::total]
    fn users(&self) -> Option<usize> {
        match &self.found {
            Found::Answer(a) => Some(a.users),
            Found::Unknown(_) => None,
        }
    }
}

#[mvl::partial]
fn facts(graph: &Graph, index: usize, found: &[Found]) -> Facts {
    Facts {
        transitive: graph.transitive(index),
        dependents: graph.dependents(index),
        found: found
            .get(index)
            .cloned()
            .unwrap_or_else(|| Found::Unknown("no review for this component".to_string())),
    }
}

/// A name or version as a plain identifier, or nothing.
#[mvl::total]
pub fn safe(text: &str) -> Option<String> {
    let plain = |c: char| c.is_ascii_alphanumeric() || ".-_@/+:~".contains(c);
    (!text.is_empty() && text.len() <= 214 && text.chars().all(plain)).then(|| text.to_string())
}

#[mvl::total]
fn text(s: &str) -> Value {
    Value::String(s.to_string())
}

#[mvl::total]
fn count(n: usize) -> Value {
    Value::Number(n as f64)
}

#[mvl::total]
fn object(fields: Vec<(&str, Value)>) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

/// An advisory as an id and a severity label: no summary.
#[mvl::total]
fn advisory(a: &Advisory) -> Value {
    let severity = match a.severity {
        Some(Severity::Critical) => "critical",
        Some(Severity::High) => "high",
        Some(Severity::Medium) => "medium",
        Some(Severity::Low) => "low",
        None => "unknown",
    };
    object(vec![
        ("id", safe(&a.id).map_or(Value::Null, |s| text(&s))),
        ("severity", text(severity)),
        ("malware", Value::Bool(a.id.starts_with("MAL-"))),
    ])
}

/// The state the server holds a version in, or why there is none.
#[mvl::total]
fn state_label(found: &Found) -> String {
    match found {
        Found::Unknown(_) => "unknown".to_string(),
        Found::Answer(a) => match &a.known {
            Some(k) => k.state.name().to_string(),
            None => "no record on the server".to_string(),
        },
    }
}

/// The advisories that apply now, or unknown: an empty list would claim
/// there are none.
#[mvl::partial]
fn advisories_value(found: &Found) -> Value {
    match found {
        Found::Unknown(why) => text(&format!("unknown: {why}")),
        Found::Answer(a) => match &a.now {
            Some(Now::Checked(list)) => Value::Array(list.iter().map(advisory).collect()),
            _ => text("unknown: the server has no current advisory data for this package"),
        },
    }
}

/// What the classification lets through: the components shown, and how many
/// are withheld.
#[mvl::total]
fn visible(graph: &Graph, level: Classification) -> (Vec<usize>, usize) {
    let shown: Vec<usize> = (0..graph.components.len())
        .filter(|i| {
            graph
                .components
                .get(*i)
                .is_some_and(|c| level == Classification::Public || !c.non_registry)
        })
        .collect();
    let withheld = graph.components.len().saturating_sub(shown.len());
    (shown, withheld)
}

#[mvl::partial]
fn component(c: &Component, f: &Facts) -> Value {
    object(vec![
        ("registry", text(c.registry.name())),
        ("name", safe(&c.name).map_or(Value::Null, |s| text(&s))),
        (
            "version",
            safe(&c.version).map_or(Value::Null, |s| text(&s)),
        ),
        ("direct", Value::Bool(c.direct)),
        ("from_registry", Value::Bool(!c.non_registry)),
        ("transitive_components", count(f.transitive)),
        ("dependents", count(f.dependents)),
        ("risk_score", f.risk().map_or(Value::Null, count)),
        ("state", text(&state_label(&f.found))),
        ("users", f.users().map_or(Value::Null, count)),
        ("advisories", advisories_value(&f.found)),
        (
            "facts_not_yet_available",
            Value::Array(
                [
                    "scorecard",
                    "install_time_code",
                    "size",
                    "release_frequency",
                    "usage_count",
                ]
                .iter()
                .map(|s| text(s))
                .collect(),
            ),
        ),
    ])
}

/// The `dependency_graph` tool: every shown component with its facts.
#[mvl::partial]
pub fn components(graph: &Graph, level: Classification, found: &[Found]) -> Value {
    let (shown, withheld) = visible(graph, level);
    let list = shown
        .iter()
        .filter_map(|i| {
            graph
                .components
                .get(*i)
                .map(|c| component(c, &facts(graph, *i, found)))
        })
        .collect();
    object(vec![
        ("components", Value::Array(list)),
        ("withheld_by_classification", count(withheld)),
        ("edges_known_for_all_lockfiles", Value::Bool(graph.complete)),
    ])
}

/// How many candidates are named.
const TOP: usize = 20;

/// The `regeneration_candidates` tool: direct components ranked by risk and
/// the tree they pull in, each with its reasons from the facts. Whether a
/// small part of the component is used is for the agent to find in the code.
#[mvl::partial]
pub fn candidates(graph: &Graph, level: Classification, found: &[Found]) -> Value {
    let (shown, withheld) = visible(graph, level);
    let any_direct = shown
        .iter()
        .any(|i| graph.components.get(*i).is_some_and(|c| c.direct));
    let mut unknown = 0usize;
    let mut ranked: Vec<(usize, usize, Facts)> = Vec::new();
    for i in shown
        .iter()
        .filter(|i| !any_direct || graph.components.get(**i).is_some_and(|c| c.direct))
    {
        let f = facts(graph, *i, found);
        match f.risk() {
            // Not ranked: a score from facts that are missing would be a claim.
            None => unknown = unknown.saturating_add(1),
            Some(risk) if risk > 0 || f.transitive >= 5 => ranked.push((f.score(risk), *i, f)),
            Some(_) => {}
        }
    }
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let list = ranked
        .iter()
        .take(TOP)
        .filter_map(|(score, i, f)| {
            let c = graph.components.get(*i)?;
            Some(object(vec![
                ("registry", text(c.registry.name())),
                ("name", safe(&c.name).map_or(Value::Null, |s| text(&s))),
                (
                    "version",
                    safe(&c.version).map_or(Value::Null, |s| text(&s)),
                ),
                ("score", count(*score)),
                (
                    "reasons",
                    Value::Array(reasons(f).iter().map(|r| text(r)).collect()),
                ),
            ]))
        })
        .collect();
    object(vec![
        ("candidates", Value::Array(list)),
        ("withheld_by_classification", count(withheld)),
        ("not_ranked_for_unknown_facts", count(unknown)),
        (
            "for_the_agent",
            text(
                "Check in the code how little of each candidate the project calls. A candidate is worth regenerating when that surface is small; then open a ticket with regeneration_ticket.",
            ),
        ),
    ])
}

#[mvl::total]
fn reasons(f: &Facts) -> Vec<String> {
    let mut out = Vec::new();
    let listed: &[Advisory] = match &f.found {
        Found::Answer(Assessment {
            now: Some(Now::Checked(list)),
            ..
        }) => list.as_slice(),
        _ => &[],
    };
    let malware = listed.iter().filter(|a| a.id.starts_with("MAL-")).count();
    if malware > 0 {
        out.push(format!("{malware} malware report(s) name this version"));
    }
    let known = listed.len().saturating_sub(malware);
    if known > 0 {
        out.push(format!("{known} advisory(ies) affect this version"));
    }
    match &f.found {
        Found::Unknown(why) => out.push(format!("facts unknown: {why}")),
        Found::Answer(a) => {
            if let Some(k) = &a.known
                && matches!(k.state, State::Blocked | State::Recalled)
            {
                out.push(format!(
                    "the server holds this version as {}",
                    k.state.name()
                ));
            }
            if !matches!(a.now, Some(Now::Checked(_))) {
                out.push("the server has no current advisory data for this package".to_string());
            }
        }
    }
    if f.transitive >= 5 {
        out.push(format!("pulls in {} other components", f.transitive));
    }
    if f.dependents > 1 {
        out.push(format!("{} components depend on it", f.dependents));
    }
    out
}

/// The `regeneration_ticket` tool: the title and body of a ticket the agent
/// creates with its own tools. `surface` is the agent's own description of
/// what the project uses.
#[mvl::partial]
pub fn ticket(
    graph: &Graph,
    level: Classification,
    found: &[Found],
    name: &str,
    surface: &str,
) -> Result<Value, String> {
    let (shown, _) = visible(graph, level);
    let index = shown
        .iter()
        .copied()
        .find(|i| graph.components.get(*i).is_some_and(|c| c.name == name))
        .ok_or_else(|| "no such component in this project".to_string())?;
    let c = graph.components.get(index).ok_or("no such component")?;
    let f = facts(graph, index, found);
    let (n, v) = (
        safe(&c.name).ok_or("component name is not a plain identifier")?,
        safe(&c.version).unwrap_or_else(|| "(withheld)".to_string()),
    );
    let reason_lines: String = reasons(&f).iter().map(|r| format!("- {r}\n")).collect();
    let body = format!(
        "## Why\n`{n}` {v} ({}) is a regeneration candidate.\n{reason_lines}\n## Used surface\n{surface}\n\n## Scope\nReplace `{n}` with generated code the project owns, covering only the surface above, and remove the dependency.\n\n## Evidence requirement\nThe change is accepted only with tests that show the generated code behaves like the replaced part of `{n}`: the same inputs give the same outputs and errors, including the edge cases the dependency's own tests cover for this surface. The tests must fail against a deliberately broken replacement.\n",
        c.registry.name()
    );
    Ok(object(vec![
        (
            "title",
            text(&format!(
                "Regenerate {n}: replace the dependency with owned code"
            )),
        ),
        ("body", text(&body)),
    ]))
}
