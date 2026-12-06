//! `sluis sbom check FILE` (E10 story 3, #215, #268): read a CycloneDX or SPDX
//! SBOM here, ask the sluis server's gate about its components with `GET`s on
//! the data plane (`/-/sluis/review?purls=…`, in batches), and report, per
//! component, whether it came through sluis, its state, and the advisories
//! that applied when it was first fetched and now. Exit 0 when nothing fails,
//! 1 when something does (recalled, blocked, unknown to sluis, malware now),
//! 2 when it couldn't run.

use super::layers::{client_files, fail};
use sluis_core::audit::lockfiles::{Found, read_own};
use sluis_core::audit::server::{Server, ServerError};
use sluis_core::http::tls::TlsClient;
use sluis_core::json::{self, Value};
use sluis_core::policy::{self, Policy};
use sluis_core::registry::Registry;
use sluis_core::review::{self, REVIEW_PATH, Target};
use sluis_core::upstream::Origin;
use std::path::PathBuf;

const USAGE: &str = "usage: sluis sbom check FILE --server https://HOST:PORT [--server-ca FILE] [--client-cert FILE] [--client-key FILE] [--lockfile FILE] [--policy FILE] [--format text|json] [-q]";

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
    /// Lockfiles that say which packages are the repository's own.
    lockfiles: Vec<PathBuf>,
    /// `--policy`: judge git owners and allowed sources by this file instead
    /// of by the server's policy (offline use).
    policy: Option<PathBuf>,
    json: bool,
    quiet: bool,
}

/// `--server`: the certificate is the credential, so the token never
/// travels in the clear.
#[mvl::total]
fn parse_server(value: &str) -> Result<Origin, String> {
    let origin = Origin::parse(value).map_err(|e| format!("--server: {e}"))?;
    if !origin.tls {
        return Err(format!("--server must be https:// (mTLS): {value}"));
    }
    Ok(origin)
}

/// `--format`: true for json.
#[mvl::total]
fn parse_format(value: &str) -> Result<bool, String> {
    match value {
        "json" => Ok(true),
        "text" => Ok(false),
        other => Err(format!("unknown format `{other}`; expected text or json")),
    }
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
    let mut lockfiles = Vec::new();
    let mut policy = None;
    let mut json = false;
    let mut quiet = false;
    let mut awaiting: Option<&str> = None;
    for arg in rest {
        match (awaiting.take(), arg.as_str()) {
            (Some("--server"), value) => server = Some(parse_server(value)?),
            (Some("--server-ca"), value) => server_ca = Some(PathBuf::from(value)),
            (Some("--client-cert"), value) => client_cert = Some(PathBuf::from(value)),
            (Some("--client-key"), value) => client_key = Some(PathBuf::from(value)),
            (Some("--lockfile"), value) => lockfiles.push(PathBuf::from(value)),
            (Some("--policy"), value) => policy = Some(PathBuf::from(value)),
            (Some(_), value) => json = parse_format(value)?,
            (
                None,
                flag @ ("--server" | "--server-ca" | "--client-cert" | "--client-key" | "--format"
                | "--lockfile" | "--policy"),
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
        lockfiles,
        policy,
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

/// The server's facts for the packages asked about, a batch at a time.
#[mvl::partial]
#[mvl::effect(Net)]
fn ask(server: &Server, asked: &[String], origin: &Origin) -> Result<Vec<(String, Value)>, String> {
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
                origin.host, origin.port
            ),
        })?;
        let doc = json::parse(&response).map_err(|_| "the server's answer is not JSON")?;
        if let Some(Value::Object(found)) = doc.get("purls") {
            facts.extend(found.iter().cloned());
        }
    }
    Ok(facts)
}

#[mvl::partial]
#[mvl::effect(Console, Fs, Net, Env)]
fn run(options: &Options) -> Result<i32, String> {
    let body = std::fs::read(&options.file)
        .map_err(|e| format!("cannot read {}: {e}", options.file.display()))?;
    let purls = review::purls(&body).map_err(|why| format!("not an SBOM: {why}"))?;
    let policy = match &options.policy {
        Some(path) => Some(load_policy(path)?),
        None => None,
    };
    let own = own_packages(&lockfiles_or_default(&options.lockfiles))?;
    let purls: Vec<String> = purls.into_iter().filter(|p| !is_own(p, &own)).collect();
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
    let asked = to_ask(&purls, policy.as_ref());
    let facts = ask(&server, &asked, &options.server)?;
    if policy.is_none() {
        refuse_old_server(&asked, &facts)?;
    }
    let assessments: Vec<review::Assessment> = purls
        .iter()
        .map(|purl| {
            let empty = Value::Object(Vec::new());
            let found = facts.iter().find(|(p, _)| p == purl).map(|(_, v)| v);
            let mut a = review::assessment(purl, found.unwrap_or(&empty));
            if let Some(policy) = &policy {
                judge_locally(&mut a, policy);
            }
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

/// Packages of registries sluis serves and git components are asked about;
/// the server's policy judges the git ones (#413), unless `--policy` says to
/// judge by a local file.
#[mvl::partial]
fn to_ask(purls: &[String], policy: Option<&Policy>) -> Vec<String> {
    purls
        .iter()
        .filter(|p| match review::target(p) {
            Target::Package { .. } => {
                policy.is_none_or(|pol| review::allowed_reason(&review::target(p), pol).is_none())
            }
            Target::Git { .. } => policy.is_none(),
            _ => false,
        })
        .cloned()
        .collect()
}

/// A server from before #413 leaves git components out of its answer.
#[mvl::partial]
fn refuse_old_server(asked: &[String], facts: &[(String, Value)]) -> Result<(), String> {
    let unjudged = asked.iter().find(|p| {
        matches!(review::target(p), Target::Git { .. })
            && !facts
                .iter()
                .any(|(f, v)| f.as_str() == p.as_str() && v.get("git").is_some())
    });
    match unjudged {
        Some(git) => Err(format!(
            "the server did not judge {git}: upgrade the sluis server, or pass --policy FILE"
        )),
        None => Ok(()),
    }
}

/// Judge a component by the local `--policy` file, as the server would.
#[mvl::partial]
fn judge_locally(a: &mut review::Assessment, policy: &Policy) {
    if let Some(reason) = review::allowed_reason(&a.target, policy) {
        a.target = Target::Allowed { reason };
        a.known = None;
    }
    if let Target::Git {
        repo,
        commit,
        judged,
    } = &mut a.target
    {
        *judged = Some(review::judge_git(repo, commit, policy));
    }
}

/// The policy in `--policy`.
#[mvl::partial]
#[mvl::effect(Fs)]
fn load_policy(path: &std::path::Path) -> Result<Policy, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read the policy {}: {e}", path.display()))?;
    policy::parse(&text).map_err(|e| format!("{}: line {}: {}", path.display(), e.line, e.what))
}

/// `--lockfile`s as given, else the `./Cargo.lock` and `./package-lock.json`
/// there are, as `sluis audit` finds its lockfiles (#416).
#[mvl::partial]
#[mvl::effect(Fs)]
fn lockfiles_or_default(given: &[PathBuf]) -> Vec<PathBuf> {
    if !given.is_empty() {
        return given.to_vec();
    }
    ["Cargo.lock", "package-lock.json"]
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .collect()
}

/// The repository's own packages (workspace members) the lockfiles list.
#[mvl::partial]
#[mvl::effect(Fs)]
fn own_packages(lockfiles: &[PathBuf]) -> Result<Vec<(Registry, String, String)>, String> {
    let mut found = Vec::new();
    for path in lockfiles {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let registry = match name {
            "Cargo.lock" => Registry::Cargo,
            "package-lock.json" => Registry::Npm,
            _ => {
                return Err(format!(
                    "--lockfile: {} is not a Cargo.lock or package-lock.json",
                    path.display()
                ));
            }
        };
        found.push(Found {
            path: path.clone(),
            registry,
        });
    }
    Ok(read_own(&found)?
        .into_iter()
        .map(|(r, e)| (r, e.name, e.version))
        .collect())
}

/// Whether `purl` is one of the repository's own packages.
#[mvl::partial]
fn is_own(purl: &str, own: &[(Registry, String, String)]) -> bool {
    let Target::Package {
        registry,
        name,
        version,
    } = review::target(purl)
    else {
        return false;
    };
    own.iter()
        .any(|(r, n, v)| *r == registry && registry.same_package(n, &name) && *v == version)
}
