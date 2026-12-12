//! `sluis mcp`: the regeneration advisor for coding agents, a local read-only
//! MCP server over stdio (ADR-0009, ADR-0030). It listens on no port; the
//! facts about packages come from the local proxy (`sluis dev`).

use super::layers::{client_files, fail, token_path};
use super::login::enrolled;
use sluis_core::audit::server::Server;
use sluis_core::guard::read_token;
use sluis_core::mcp::{Context, handle};
use std::io::{BufRead, Write};

/// The port `sluis dev` listens on by default.
const PROXY_PORT: u16 = 7271;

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
        fetch: proxy_get,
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

/// A GET of `path` on the local proxy, with this user's token: the answer's
/// body, or why there is none (the proxy is not running, or refused).
#[mvl::partial]
#[mvl::effect(Fs, Net)]
fn proxy_get(path: &str) -> Result<Vec<u8>, String> {
    let token = read_token(&token_path()?)
        .map_err(|e| format!("cannot read sluis's token: {e}"))?
        .ok_or("no sluis token on this machine: run `sluis dev` first")?;
    let server = Server {
        host: "127.0.0.1".to_string(),
        port: PROXY_PORT,
        token,
        tls: None,
    };
    server.get(path).map_err(|e| {
        format!("cannot reach the local proxy on port {PROXY_PORT} (run `sluis dev`): {e:?}")
    })
}
