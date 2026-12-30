//! Command-line parsing and dispatch: the commands `USAGE` lists, one module
//! each (ADR-0006). `sluis dev`, `server` and `proxy` are the three layers in
//! one process or apart; the rest work on a project, a policy or the records.

mod admin;
mod audit;
mod dev;
mod enrolling;
mod explain;
mod layers;
mod login;
mod logout;
mod mcp;
mod prefetch;
mod preflight;
mod proxy;
mod records;
mod sbom;
mod server;
mod setup;
mod status;

const USAGE: &str = "usage: sluis <command>

commands:
  dev        run all three layers in one process (--port 7271, --upstream REGISTRY=URL,
             --policy FILE, --config FILE, --web 127.0.0.1:7275, --offline to serve
             only the cache, --snapshot-interval-ms N, --snapshot-max-age-secs N)
  server     run layers 1 and 2 (--listen 127.0.0.1:7272, --control 127.0.0.1:7273,
             --web 127.0.0.1:7274, --upstream REGISTRY=URL, --policy FILE,
             --config FILE; mTLS on any address when server.toml has tls-cert,
             tls-key, client-ca, client-crl); or change the records:
             recall|block|release PACKAGE_URL [--reason TEXT] (on the server
             host or in dev; elsewhere use /admin, see docs/admin-actions.md),
             verify|rescan [--config FILE]; or reload the policy file now
             (reload [--control HOST:PORT | https://HOST:PORT]); or check the
             configuration (check)
  login      enroll this machine with an invitation from `sluis admin enroll`
             (--code INVITATION, or $SLUIS_INVITE; - reads stdin)
  proxy      run layer 3 in front of a server (--server https://HOST:7272 over
             mTLS with --server-ca, --client-cert, --client-key FILE, or
             http://127.0.0.1:7272; --port 7271, --config FILE, --server-key HEX
             to pin the server's key, --enroll-token to enroll at start,
             --offline to serve only the cache, --no-cache to keep nothing on disk,
             --snapshot-interval-ms N, --snapshot-max-age-secs N)
  prefetch   cache a project's locked artifacts through sluis dev, for offline builds
             (--port 7271, DIR)
   explain    what the server knows of a package: each version's state and
              why it is or isn't served (PACKAGE, --full, --port N, --server URL, --registry NAME)
  admin      change the server's policy: exclude|unexclude REGISTRY NAME
             [--versions RANGE] [--reason TEXT], exclusions (--policy FILE)
  audit      check locked dependencies against a policy, OSV and the registries
             (--standalone, --policy FILE, --offline, --format json, -q; update-db)
  preflight  ask the server what would block an install: reads lockfiles, changes nothing
             (DIR, --server https://HOST:PORT, --purl PURL, --server-ca/--client-cert/--client-key)
  sbom       review an SBOM against the sluis server: check FILE (CycloneDX or SPDX JSON;
             --control URL, --format json, -q)
  logout     forget this machine's enrollment: delete its credentials (--port 7271)
  setup      point cargo, npm, uv, pip and go at sluis dev or sluis proxy (--undo, --port 7271, --lockfile Cargo.lock)
  mcp        serve the regeneration advisor to a coding agent over stdio (read-only,
             local; reads lockfiles and advisory data, opens no port)
  status     show this machine's certificate expiry and last renewal
  renew      renew this machine's certificate now
  help       show this help
  version    show the version
";

/// Run the CLI with the given arguments (without the program name) and return
/// the process exit code.
#[mvl::total]
#[mvl::effect(Console, Env, Fs, Net, Clock)]
pub fn run(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        None | Some("help" | "--help" | "-h") => {
            print!("{USAGE}");
            0
        }
        Some("version" | "--version" | "-V") => {
            println!("sluis {}", sluis_core::VERSION);
            0
        }
        Some(other) => dispatch(other, args.get(1..).unwrap_or(&[])).unwrap_or_else(|| {
            layers::fail(
                &mut std::io::stderr(),
                "sluis",
                &format!("unknown command `{other}`\n\n{USAGE}"),
                2,
            )
        }),
    }
}

/// The command `name` run with `rest`, or `None` when sluis has no such command.
#[mvl::partial]
#[mvl::effect(Console, Env, Fs, Net, Clock)]
fn dispatch(name: &str, rest: &[String]) -> Option<i32> {
    Some(match name {
        "admin" => admin::command(rest),
        "audit" => audit::command(rest),
        "dev" => dev::command(rest),
        "explain" => explain::command(rest),
        "login" => login::command(rest),
        "logout" => logout::command(rest),
        "renew" => login::renew_command(rest),
        "proxy" => proxy::command(rest),
        "server" => server::command(rest),
        "mcp" => mcp::command(rest),
        "prefetch" => prefetch::command(rest),
        "preflight" => preflight::command(rest),
        "sbom" => sbom::command(rest),
        "setup" => setup::command(rest),
        "status" => status::command(rest),
        _ => return None,
    })
}
