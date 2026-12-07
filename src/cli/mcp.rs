//! `sluis mcp`: the regeneration advisor for coding agents, a local read-only
//! MCP server over stdio (ADR-0009, ADR-0030). It listens on no port.

use super::layers::{client_files, fail, token_path};
use super::login::enrolled;
use sluis_core::audit::server::{Server, ServerError};
use sluis_core::guard;
use sluis_core::json::{self, Value};
use sluis_core::mcp::{Asker, Context, handle};
use sluis_core::review::{self, REVIEW_PATH};
use std::io::{BufRead, Write};

/// The local proxy (`sluis dev` or `sluis proxy`) the facts come through.
const PROXY_PORT: u16 = 7271;

/// Ask the sluis server through the local proxy: it holds this machine's
/// enrollment and the link to the server, and takes this user's token.
#[mvl::partial]
#[mvl::effect(Fs, Net)]
fn ask_through_proxy(purls: &[String]) -> Result<Vec<(String, Value)>, String> {
    let token = token_path()
        .ok()
        .and_then(|p| guard::read_token(&p).ok().flatten())
        .ok_or("no sluis token on this machine: run `sluis dev` or `sluis proxy` first")?;
    let proxy = Server {
        host: "127.0.0.1".to_string(),
        port: PROXY_PORT,
        token,
        tls: None,
    };
    let list: Vec<String> = purls.iter().map(|p| review::encode(p)).collect();
    let response = proxy
        .get(&format!("{REVIEW_PATH}?purls={}", list.join(",")))
        .map_err(|e| match e {
            ServerError::Status { status: 404, .. } => {
                "the server has no review route: upgrade the sluis server".to_string()
            }
            ServerError::Status { status: 503, .. } => {
                "the server is busy or has no advisory data; retry shortly".to_string()
            }
            e => format!(
                "cannot ask the sluis server through the proxy on 127.0.0.1:{PROXY_PORT} (is `sluis dev` or `sluis proxy` running?): {e:?}"
            ),
        })?;
    let doc = json::parse(&response).map_err(|_| "the server's answer is not JSON")?;
    match doc.get("purls") {
        Some(Value::Object(found)) => Ok(found.clone()),
        _ => Err("the server's answer names no components".to_string()),
    }
}

/// Run `sluis mcp`; `args` follow `mcp`.
#[mvl::partial]
#[mvl::effect(Console, Env, Fs, Clock, Net)]
pub fn command(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    if !args.is_empty() {
        return fail(&mut stderr, "sluis mcp", "takes no arguments", 2);
    }
    let is_enrolled = client_files(None, None, None)
        .ok()
        .and_then(|files| enrolled(&files))
        .is_some();
    let ctx = Context {
        enrolled: is_enrolled,
        project: std::env::current_dir().unwrap_or_else(|_| ".".into()),
        ask: Some(Box::new(ask_through_proxy) as Asker),
    };
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { return 1 };
        if line.trim().is_empty() {
            continue;
        }
        if let Some(reply) = handle(&ctx, &line) {
            if writeln!(out, "{reply}").and_then(|()| out.flush()).is_err() {
                return 1;
            }
        }
    }
    0
}
