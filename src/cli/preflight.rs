//! `sluis preflight` (#387): before an install, ask the sluis server about the
//! whole locked closure and say what would stop it. Read-only: the lockfiles
//! are read here, the server is asked with `GET`s on the data plane
//! (`/-/sluis/review?purls=…`, as `sluis sbom check` does), and nothing is
//! fetched, recorded or changed there. A version the server has no record of
//! is reported as new (it is held when first fetched); one it holds,
//! recalled or blocked fails the run.
//!
//! Exit 0 when nothing known is withheld, 1 when something is, 2 when it
//! couldn't run.

use super::layers::{client_files, fail};
use super::prefetch::LOCKFILES;
use sluis_core::audit::lockfiles::{discover, not_hash_pinned, read};
use sluis_core::audit::server::{Server, ServerError};
use sluis_core::http::tls::TlsClient;
use sluis_core::json::{self, Value};
use sluis_core::model::{LockSource, LockfileEntry};
use sluis_core::record::State;
use sluis_core::registry::Registry;
use sluis_core::review::{self, Assessment, REVIEW_PATH, Target};
use sluis_core::upstream::Origin;
use std::path::{Path, PathBuf};

const USAGE: &str = "usage: sluis preflight [DIR] --server https://HOST:PORT [--purl PURL]... [--server-ca FILE] [--client-cert FILE] [--client-key FILE]";

/// What `sluis preflight` was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Options {
    dir: PathBuf,
    purls: Vec<String>,
    server: Origin,
    server_ca: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
}

/// Parse `sluis preflight` arguments.
#[mvl::total]
fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut dir = None;
    let mut purls = Vec::new();
    let mut server: Option<Origin> = None;
    let (mut server_ca, mut client_cert, mut client_key) = (None, None, None);
    let mut awaiting: Option<&str> = None;
    for arg in args {
        match (awaiting.take(), arg.as_str()) {
            (Some("--server"), value) => {
                let origin = Origin::parse(value).map_err(|e| format!("--server: {e}"))?;
                // The certificate is the credential; the token never travels in the clear.
                if !origin.tls {
                    return Err(format!("--server must be https:// (mTLS): {value}"));
                }
                server = Some(origin);
            }
            (Some("--purl"), value) => purls.push(value.to_string()),
            (Some("--server-ca"), value) => server_ca = Some(PathBuf::from(value)),
            (Some("--client-cert"), value) => client_cert = Some(PathBuf::from(value)),
            (Some(_), value) => client_key = Some(PathBuf::from(value)),
            (
                None,
                flag @ ("--server" | "--purl" | "--server-ca" | "--client-cert" | "--client-key"),
            ) => awaiting = Some(flag),
            (None, flag) if flag.starts_with('-') => {
                return Err(format!("unknown argument: {flag}"));
            }
            (None, path) => match dir {
                None => dir = Some(PathBuf::from(path)),
                Some(_) => return Err(USAGE.to_string()),
            },
        }
    }
    if let Some(flag) = awaiting {
        return Err(format!("{flag} needs a value"));
    }
    Ok(Options {
        dir: dir.unwrap_or_else(|| PathBuf::from(".")),
        purls,
        server: server.ok_or_else(|| USAGE.to_string())?,
        server_ca,
        client_cert,
        client_key,
    })
}

/// The package URL of a locked registry package, by the name the lockfile
/// gives (percent-encoded, so an npm scope or a Go path survives).
#[mvl::total]
fn purl_of(registry: Registry, entry: &LockfileEntry) -> String {
    format!(
        "pkg:{}/{}@{}",
        registry.purl_type(),
        review::encode(&entry.name),
        review::encode(&entry.version)
    )
}

/// Every registry package locked in `dir`, once each: what an install there
/// would ask sluis for. Packages from git or a path are not sluis's to serve.
#[mvl::partial]
#[mvl::effect(Fs)]
fn locked_purls(dir: &Path) -> Result<Vec<String>, String> {
    let roots: Vec<PathBuf> = LOCKFILES
        .iter()
        .map(|name| (*name, dir.join(name)))
        .filter(|(name, path)| path.is_file() && !not_hash_pinned(name, path))
        .map(|(_, path)| path)
        .collect();
    let mut purls: Vec<String> = read(&discover(&roots)?)?
        .iter()
        .filter(|(_, entry)| matches!(entry.source, LockSource::Registry { .. }))
        .map(|(registry, entry)| purl_of(*registry, entry))
        .collect();
    purls.sort();
    purls.dedup();
    Ok(purls)
}

/// How one package stands: held back (recorded, not released), new (no
/// record), or fine.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Standing {
    Withheld(State, String),
    New,
    Released,
}

#[mvl::total]
fn standing(a: &Assessment) -> Standing {
    match &a.known {
        None => Standing::New,
        Some(k) if k.state == State::Released => Standing::Released,
        Some(k) => Standing::Withheld(k.state, k.reason.clone()),
    }
}

/// The report, and whether something is withheld.
#[mvl::partial]
fn report(assessments: &[Assessment]) -> (String, bool) {
    let mut out = String::new();
    let mut seen: Vec<Standing> = Vec::new();
    for a in assessments {
        let Target::Package {
            registry,
            name,
            version,
        } = &a.target
        else {
            continue;
        };
        let subject = format!("{}:{name}@{version}", registry.name());
        let found = standing(a);
        match &found {
            Standing::Released => {}
            Standing::New => {
                out.push_str(&format!(
                    "new  {subject}: not fetched yet, held when it is\n"
                ));
            }
            Standing::Withheld(state, reason) => {
                out.push_str(&format!("FAIL {subject} {}: {reason}\n", state.name()));
            }
        }
        seen.push(found);
    }
    let count = |want: fn(&Standing) -> bool| seen.iter().filter(|s| want(s)).count();
    let released = count(|s| matches!(s, Standing::Released));
    let new = count(|s| matches!(s, Standing::New));
    let withheld = count(|s| matches!(s, Standing::Withheld(..)));
    let verdict = if withheld > 0 { "BLOCKED" } else { "ok" };
    out.push_str(&format!(
        "{} packages · {released} released · {new} new · {withheld} withheld · {verdict}\n",
        seen.len()
    ));
    (out, withheld > 0)
}

/// Run `sluis preflight`. Returns the process exit code.
#[mvl::partial]
#[mvl::effect(Console, Fs, Net, Env)]
pub fn command(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let options = match parse_args(args) {
        Ok(options) => options,
        Err(e) => return fail(&mut stderr, "sluis preflight", &e, 2),
    };
    match run(&options) {
        Ok(code) => code,
        Err(e) => fail(&mut stderr, "sluis preflight", &e, 2),
    }
}

#[mvl::partial]
#[mvl::effect(Fs, Net, Env)]
fn run(options: &Options) -> Result<i32, String> {
    let mut purls = options.purls.clone();
    if options.purls.is_empty() {
        purls = locked_purls(&options.dir)?;
    }
    let files = client_files(
        options.server_ca.as_deref(),
        options.client_cert.as_deref(),
        options.client_key.as_deref(),
    )?;
    let server = Server {
        host: options.server.host.clone(),
        port: options.server.port,
        token: String::new(),
        tls: Some(TlsClient::with_pinned_ca(&files)?),
    };
    let mut facts: Vec<(String, Value)> = Vec::new();
    for batch in purls.chunks(review::MAX_PURLS) {
        let list: Vec<String> = batch.iter().map(|p| review::encode(p)).collect();
        let response = server
            .get(&format!("{REVIEW_PATH}?purls={}", list.join(",")))
            .map_err(|e| asking(&options.server, e))?;
        let doc = json::parse(&response).map_err(|_| "the server's answer is not JSON")?;
        if let Some(Value::Object(found)) = doc.get("purls") {
            facts.extend(found.iter().cloned());
        }
    }
    let empty = Value::Object(Vec::new());
    let assessments: Vec<Assessment> = purls
        .iter()
        .map(|purl| {
            let found = facts.iter().find(|(p, _)| p == purl).map(|(_, v)| v);
            review::assessment(purl, found.unwrap_or(&empty))
        })
        .collect();
    let (text, withheld) = report(&assessments);
    print!("{text}");
    Ok(i32::from(withheld))
}

/// Why asking the server failed, in words.
#[mvl::total]
fn asking(server: &Origin, e: ServerError) -> String {
    match e {
        ServerError::Status { status: 404, .. } => {
            "the server has no review route: upgrade the sluis server".to_string()
        }
        ServerError::Status { status: 503, .. } => {
            "the server is busy with other reviews or has no advisory data; retry shortly"
                .to_string()
        }
        e => format!(
            "cannot ask the sluis server on {}:{} (is sluis server running?): {e:?}",
            server.host, server.port
        ),
    }
}
