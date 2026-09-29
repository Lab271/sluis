//! Command-line parsing and dispatch. Commands arrive with later stories:
//! `dev` (E1-S3), `setup` (E1-S6), and later `server`, `proxy`, `ci`, `audit`.

use std::io::Write;

mod audit;
mod dev;
mod prefetch;
mod setup;

const USAGE: &str = "usage: sluis <command>

commands:
  dev        run all three layers in one process (--port 7271, --upstream REGISTRY=URL,
             --offline to serve only the cache)
  prefetch   cache a project's locked artifacts through sluis dev, for offline builds
             (--port 7271, DIR)
  audit      check locked dependencies against a policy, OSV and the registries
             (--standalone, --policy FILE, --offline, --format json, -q; update-db)
  setup      point cargo and npm at sluis dev (--undo, --port 7271)
  help       show this help
  version    show the version
";

/// Run the CLI with the given arguments (without the program name) and return
/// the process exit code.
#[mvl::total]
#[mvl::effect(Console)]
pub fn run(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        None | Some("help" | "--help" | "-h") => {
            print!("{USAGE}");
            0
        }
        Some("audit") => audit::command(args.get(1..).unwrap_or(&[])),
        Some("dev") => dev::command(args.get(1..).unwrap_or(&[])),
        Some("prefetch") => prefetch::command(args.get(1..).unwrap_or(&[])),
        Some("setup") => setup::command(args.get(1..).unwrap_or(&[])),
        Some("version" | "--version" | "-V") => {
            println!("sluis {}", sluis_core::VERSION);
            0
        }
        Some(other) => {
            // `eprintln!` is outside rust-limit's allowlist; `writeln!` isn't.
            // Exit code 2 either way, whether or not stderr accepted the text.
            let mut stderr = std::io::stderr();
            if writeln!(stderr, "sluis: unknown command `{other}`\n\n{USAGE}").is_err() {
                return 2;
            }
            2
        }
    }
}
