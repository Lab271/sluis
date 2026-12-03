//! Command-line parsing and dispatch. Commands arrive with later stories:
//! `dev` (E1-S3), `setup` (E1-S6), and later `server`, `proxy`, `ci`, `audit`.

use std::io::Write;

mod admin;
mod audit;
mod dev;
mod enrolling;
mod layers;
mod login;
mod prefetch;
mod proxy;
mod records;
mod sbom;
mod server;
mod setup;
mod status;

const USAGE: &str = "usage: sluis <command>

commands:
  dev        run all three layers in one process (--port 7271, --upstream REGISTRY=URL,
             --policy FILE, --offline to serve only the cache)
  server     run layers 1 and 2 (--listen 127.0.0.1:7272, --control 127.0.0.1:7273,
             --upstream REGISTRY=URL, --policy FILE; mTLS on any address when
             server.toml has tls-cert, tls-key, client-ca, client-crl); or change
             the records: recall|block|release PACKAGE_URL [--reason TEXT],
             verify|rescan [--config FILE]; or reload the policy file now (reload [--control HOST:PORT
             | https://HOST:PORT]); or check the configuration (check)
  login      enroll this machine with an invitation from `sluis admin enroll`
             (--code INVITATION, or $SLUIS_INVITE; - reads stdin)
  proxy      run layer 3 in front of a server (--server https://HOST:7272 over
             mTLS with --server-ca, --client-cert, --client-key FILE, or
             http://127.0.0.1:7272; --port 7271, --server-key HEX
             to pin the server's key, --offline to serve only the cache, --no-cache
             to keep nothing on disk)
  prefetch   cache a project's locked artifacts through sluis dev, for offline builds
             (--port 7271, DIR)
  admin      change the server's policy: exclude|unexclude REGISTRY NAME
             [--versions RANGE] [--reason TEXT], exclusions (--policy FILE)
  audit      check locked dependencies against a policy, OSV and the registries
             (--standalone, --policy FILE, --offline, --format json, -q; update-db)
  sbom       review an SBOM against the sluis server: check FILE (CycloneDX or SPDX JSON;
             --control URL, --format json, -q)
  setup      point cargo and npm at sluis dev or sluis proxy (--undo, --port 7271)
  status     show this machine's certificate expiry and last renewal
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
        Some("admin") => admin::command(args.get(1..).unwrap_or(&[])),
        Some("audit") => audit::command(args.get(1..).unwrap_or(&[])),
        Some("dev") => dev::command(args.get(1..).unwrap_or(&[])),
        Some("login") => login::command(args.get(1..).unwrap_or(&[])),
        Some("proxy") => proxy::command(args.get(1..).unwrap_or(&[])),
        Some("server") => server::command(args.get(1..).unwrap_or(&[])),
        Some("prefetch") => prefetch::command(args.get(1..).unwrap_or(&[])),
        Some("sbom") => sbom::command(args.get(1..).unwrap_or(&[])),
        Some("setup") => setup::command(args.get(1..).unwrap_or(&[])),
        Some("status") => status::command(args.get(1..).unwrap_or(&[])),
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
