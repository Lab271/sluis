//! `sluis mcp`: the regeneration advisor for coding agents, a local read-only
//! MCP server over stdio (ADR-0009, ADR-0030). It listens on no port.

use super::layers::{client_files, fail};
use super::login::enrolled;
use sluis_core::mcp::{Context, handle};
use std::io::{BufRead, Write};

/// Run `sluis mcp`; `args` follow `mcp`.
#[mvl::partial]
#[mvl::effect(Console, Env, Fs, Clock)]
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
        advisories: sluis_core::osv::db::default_root().map(sluis_core::osv::db::Advisories::at),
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
