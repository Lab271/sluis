//! `sluis mcp`: a local, read-only MCP server over stdio (ADR-0009, ADR-0030).
//! The coding agent spawns it as a child process; it speaks JSON-RPC, one
//! message per line. It answers from the project's lockfiles, and takes the
//! facts about each package (its state, advisories now, users) from the
//! server, asked through the local proxy. It writes no file and opens no
//! socket of its own: its effects are `Fs` (reading) and `Net` (the proxy).

pub mod advise;
pub mod graph;
pub mod review;

use crate::audit::lockfiles::{discover, read};
use crate::json::{self, Value};
use std::path::PathBuf;

/// What the server runs with.
#[derive(Debug)]
pub struct Context {
    /// Whether this machine is enrolled: without a certificate sluis has
    /// nothing to say, and the tools tell the agent to log in.
    pub enrolled: bool,
    /// The project asked about when a call names none.
    pub project: PathBuf,
    /// Asks the local proxy for the server's answers.
    pub fetch: review::Fetch,
}

const PROTOCOL: &str = "2024-11-05";

/// The tools, as `tools/list` returns them. All are read-only.
#[mvl::total]
pub fn tools() -> Value {
    let tool = |name: &str, about: &str, extra: &[(&str, &str)]| {
        let mut props = vec![(
            "path".to_string(),
            schema(
                "string",
                "Project directory; defaults to the server's working directory",
            ),
        )];
        props.extend(
            extra
                .iter()
                .map(|(n, d)| (n.to_string(), schema("string", d))),
        );
        Value::Object(vec![
            ("name".to_string(), Value::String(name.to_string())),
            ("description".to_string(), Value::String(about.to_string())),
            (
                "inputSchema".to_string(),
                Value::Object(vec![
                    ("type".to_string(), Value::String("object".to_string())),
                    ("properties".to_string(), Value::Object(props)),
                ]),
            ),
            (
                "annotations".to_string(),
                Value::Object(vec![
                    ("readOnlyHint".to_string(), Value::Bool(true)),
                    ("openWorldHint".to_string(), Value::Bool(false)),
                ]),
            ),
        ])
    };
    Value::Array(vec![
        tool(
            "dependency_graph",
            "Every locked component of the project with its transitive weight, dependents, advisory history and risk score.",
            &[],
        ),
        tool(
            "regeneration_candidates",
            "Direct dependencies ranked by risk and the tree they pull in, with reasons. Check the code for how little of each is used.",
            &[],
        ),
        tool(
            "regeneration_ticket",
            "The title and body of a ticket that replaces one dependency with owned generated code, with an evidence requirement. Create it with your own tools.",
            &[
                ("name", "The dependency to replace"),
                (
                    "surface",
                    "What the project uses of it, from your reading of the code",
                ),
            ],
        ),
    ])
}

#[mvl::total]
fn schema(kind: &str, about: &str) -> Value {
    Value::Object(vec![
        ("type".to_string(), Value::String(kind.to_string())),
        ("description".to_string(), Value::String(about.to_string())),
    ])
}

/// Answer one line of input: the reply line, or none for a notification.
#[mvl::partial]
#[mvl::effect(Fs, Net)]
pub fn handle(ctx: &Context, line: &str) -> Option<String> {
    let request = match json::parse(line.as_bytes()) {
        Ok(v) => v,
        Err(_) => return Some(error(&Value::Null, -32700, "parse error")),
    };
    let id = request.get("id");
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let Some(id) = id else {
        // A notification (`notifications/initialized`, ...): no reply.
        return None;
    };
    let params = request.get("params");
    let result = match method {
        "initialize" => Ok(Value::Object(vec![
            (
                "protocolVersion".to_string(),
                Value::String(PROTOCOL.to_string()),
            ),
            (
                "capabilities".to_string(),
                Value::Object(vec![("tools".to_string(), Value::Object(Vec::new()))]),
            ),
            (
                "serverInfo".to_string(),
                Value::Object(vec![
                    ("name".to_string(), Value::String("sluis".to_string())),
                    (
                        "version".to_string(),
                        Value::String(crate::VERSION.to_string()),
                    ),
                ]),
            ),
        ])),
        "ping" => Ok(Value::Object(Vec::new())),
        "tools/list" => Ok(Value::Object(vec![("tools".to_string(), tools())])),
        "tools/call" => Ok(call(ctx, params)),
        _ => Err("method not found"),
    };
    Some(match result {
        Ok(result) => format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}",
            id.to_json(),
            result.to_json()
        ),
        Err(message) => error(id, -32601, message),
    })
}

#[mvl::total]
fn error(id: &Value, code: i32, message: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":{code},\"message\":{}}}}}",
        id.to_json(),
        json::quote(message)
    )
}

/// A tool result: the answer as text, or an error the agent can read.
#[mvl::total]
fn outcome(answer: Result<Value, String>) -> Value {
    let (text, is_error) = match answer {
        Ok(v) => (v.to_json(), false),
        Err(e) => (e, true),
    };
    Value::Object(vec![
        (
            "content".to_string(),
            Value::Array(vec![Value::Object(vec![
                ("type".to_string(), Value::String("text".to_string())),
                ("text".to_string(), Value::String(text)),
            ])]),
        ),
        ("isError".to_string(), Value::Bool(is_error)),
    ])
}

#[mvl::partial]
#[mvl::effect(Fs, Net)]
fn call(ctx: &Context, params: Option<&Value>) -> Value {
    outcome(run(ctx, params))
}

#[mvl::partial]
#[mvl::effect(Fs, Net)]
fn run(ctx: &Context, params: Option<&Value>) -> Result<Value, String> {
    if !ctx.enrolled {
        return Err("this machine is not enrolled in sluis: run `sluis login`".to_string());
    }
    let params = params.ok_or("missing params")?;
    let tool = params.get("name").and_then(Value::as_str).unwrap_or("");
    let arg = |key: &str| {
        params
            .get("arguments")
            .and_then(|a| a.get(key))
            .and_then(Value::as_str)
    };
    let project = arg("path").map_or_else(|| ctx.project.clone(), PathBuf::from);
    let level = advise::classification(
        std::fs::read_to_string(project.join("sluis-mcp.toml"))
            .ok()
            .as_deref(),
    );
    if matches!(
        level,
        advise::Classification::Off | advise::Classification::Sensitive
    ) {
        return Err(
            "sluis mcp is switched off for this project (sluis-mcp.toml: classification)"
                .to_string(),
        );
    }
    let found = discover(std::slice::from_ref(&project))?;
    if found.is_empty() {
        return Err("no lockfile found in this project".to_string());
    }
    let flat = read(&found)?;
    let graph = graph::build(&found, &flat)?;
    let facts = review::found_for(&graph, ctx.fetch);
    match tool {
        "dependency_graph" => Ok(advise::components(&graph, level, &facts)),
        "regeneration_candidates" => Ok(advise::candidates(&graph, level, &facts)),
        "regeneration_ticket" => {
            let surface: String = arg("surface")
                .unwrap_or("(the agent did not say)")
                .chars()
                .take(2000)
                .collect();
            advise::ticket(&graph, level, &facts, arg("name").unwrap_or(""), &surface)
        }
        _ => Err("unknown tool".to_string()),
    }
}
