//! `sluis sbom check FILE` (E10 story 3, #215, #268): read a CycloneDX or SPDX
//! SBOM here, ask the sluis server's gate about its components with `GET`s on
//! the data plane (`/-/sluis/review?purls=…`, in batches), and report, per
//! component, whether it came through sluis, its state, and the advisories
//! that applied when it was first fetched and now. Exit 0 when nothing fails,
//! 1 when something does (recalled, blocked, unknown to sluis, malware now),
//! 2 when it couldn't run.

use super::layers::{client_files, fail};
use sluis_core::audit::server::{Server, ServerError};
use sluis_core::http::tls::TlsClient;
use sluis_core::json::{self, Value};
use sluis_core::review::{self, REVIEW_PATH, Target};
use sluis_core::upstream::Origin;
use std::path::PathBuf;

const USAGE: &str = "usage: sluis sbom check FILE --server https://HOST:PORT [--server-ca FILE] [--client-cert FILE] [--client-key FILE] [--format text|json] [-q]";

/// How many components one request asks about.
const BATCH: usize = review::MAX_PURLS;

/// What `sluis sbom check` was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Options {
    file: PathBuf,
    server: Origin,
    server_ca: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    json: bool,
    quiet: bool,
}

/// Parse `sluis sbom` arguments.
#[mvl::total]
fn parse_args(args: &[String]) -> Result<Options, String> {
    let Some((command, rest)) = args.split_first() else {
        return Err(USAGE.to_string());
    };
    if command != "check" {
        return Err(USAGE.to_string());
    }
    let mut file = None;
    let mut server: Option<Origin> = None;
    let mut server_ca = None;
    let mut client_cert = None;
    let mut client_key = None;
    let mut json = false;
    let mut quiet = false;
    let mut awaiting: Option<&str> = None;
    for arg in rest {
        match (awaiting.take(), arg.as_str()) {
            (Some("--server"), value) => {
                let origin = Origin::parse(value).map_err(|e| format!("--server: {e}"))?;
                // The certificate is the credential; the token never travels in the clear.
                if !origin.tls {
                    return Err(format!("--server must be https:// (mTLS): {value}"));
                }
                server = Some(origin);
            }
            (Some("--server-ca"), value) => server_ca = Some(PathBuf::from(value)),
            (Some("--client-cert"), value) => client_cert = Some(PathBuf::from(value)),
            (Some("--client-key"), value) => client_key = Some(PathBuf::from(value)),
            (Some(_), value) => {
                json = match value {
                    "json" => true,
                    "text" => false,
                    other => {
                        return Err(format!("unknown format `{other}`; expected text or json"));
                    }
                };
            }
            (
                None,
                flag @ ("--server" | "--server-ca" | "--client-cert" | "--client-key" | "--format"),
            ) => awaiting = Some(flag),
            (None, "-q" | "--quiet") => quiet = true,
            (None, flag) if flag.starts_with('-') => {
                return Err(format!("unknown argument: {flag}"));
            }
            (None, path) => match file {
                None => file = Some(PathBuf::from(path)),
                Some(_) => return Err(USAGE.to_string()),
            },
        }
    }
    if let Some(flag) = awaiting {
        return Err(format!("{flag} needs a value"));
    }
    Ok(Options {
        file: file.ok_or_else(|| USAGE.to_string())?,
        server: server.ok_or_else(|| USAGE.to_string())?,
        server_ca,
        client_cert,
        client_key,
        json,
        quiet,
    })
}

/// Run `sluis sbom`. Returns the process exit code.
#[mvl::partial]
#[mvl::effect(Console, Fs, Net, Env)]
pub fn command(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let options = match parse_args(args) {
        Ok(options) => options,
        Err(e) => return fail(&mut stderr, "sluis sbom", &e, 2),
    };
    match run(&options) {
        Ok(code) => code,
        Err(e) => fail(&mut stderr, "sluis sbom", &e, 2),
    }
}

#[mvl::partial]
#[mvl::effect(Console, Fs, Net, Env)]
fn run(options: &Options) -> Result<i32, String> {
    let body = std::fs::read(&options.file)
        .map_err(|e| format!("cannot read {}: {e}", options.file.display()))?;
    let purls = review::purls(&body).map_err(|why| format!("not an SBOM: {why}"))?;
    // The certificate is the credential.
    let files = client_files(
        options.server_ca.as_deref(),
        options.client_cert.as_deref(),
        options.client_key.as_deref(),
    )?;
    let (token, tls) = (String::new(), Some(TlsClient::with_pinned_ca(&files)?));
    let server = Server {
        host: options.server.host.clone(),
        port: options.server.port,
        token,
        tls,
    };
    // Only packages of registries sluis serves are asked about.
    let asked: Vec<&String> = purls
        .iter()
        .filter(|p| matches!(review::target(p), Target::Package { .. }))
        .collect();
    let mut facts: Vec<(String, Value)> = Vec::new();
    for batch in asked.chunks(BATCH) {
        let list: Vec<String> = batch.iter().map(|p| review::encode(p)).collect();
        let path = format!("{REVIEW_PATH}?purls={}", list.join(","));
        let response = server.get(&path).map_err(|e| match e {
            ServerError::Status { status: 404, .. } => {
                "the server has no review route: upgrade the sluis server".to_string()
            }
            ServerError::Status { status: 503, .. } => {
                "the server is busy with other reviews or has no advisory data; retry shortly"
                    .to_string()
            }
            e => format!(
                "cannot ask the sluis server on {}:{} (is sluis server running?): {e:?}",
                options.server.host, options.server.port
            ),
        })?;
        let doc = json::parse(&response).map_err(|_| "the server's answer is not JSON")?;
        if let Some(Value::Object(found)) = doc.get("purls") {
            facts.extend(found.iter().cloned());
        }
    }
    let assessments: Vec<review::Assessment> = purls
        .iter()
        .map(|purl| {
            let empty = Value::Object(Vec::new());
            let found = facts.iter().find(|(p, _)| p == purl).map(|(_, v)| v);
            let mut a = review::assessment(purl, found.unwrap_or(&empty));
            if !matches!(a.target, Target::Package { .. }) {
                a.now = None;
            }
            a
        })
        .collect();
    let answer = review::answer(&assessments);
    if options.json {
        println!("{}", answer.to_json());
    } else {
        print!("{}", review::text(&answer, options.quiet));
    }
    Ok(i32::from(review::failed(&answer)))
}
