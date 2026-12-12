//! `sluis admin`: what the security team changes in the server's policy on
//! the server's machine (E4-S3; the admin API follows in E7, the web
//! interface in E9). It edits `sluis-policy.toml` as text, keeping
//! everything else in the file, and the running server picks the change up
//! at its next request.

use super::layers::{fail, policy_path};
use sluis_core::clock::now_unix;
use sluis_core::fsutil::write_atomic;
use sluis_core::policy::edit::{
    add_allowed_git, add_allowed_name, add_allowed_source, add_denied_git, add_exclusion,
    git_words, remove_allowed_git, remove_allowed_name, remove_allowed_source, remove_denied_git,
    remove_exclusion,
};
use sluis_core::policy::git::{AllowedGit, DeniedGit};
use sluis_core::policy::{self, AllowedName, AllowedSource, Exclusion};
use sluis_core::registry::Registry;
use sluis_core::time::format_rfc3339;
use std::io;
use std::path::PathBuf;

const USAGE: &str = "usage: sluis admin <command> [--policy FILE]

commands:
  exclude REGISTRY NAME [--versions RANGE] --reason TEXT
             add a package (or a range of its versions) to the exclusion list
  unexclude REGISTRY NAME [--versions RANGE]
             take it off again (the range exactly as it was excluded)
  exclusions list the exclusion list
  allow-name REGISTRY NAME --reason TEXT
             allow a name the look-alike check would hold
  unallow-name REGISTRY NAME
  allowed-names list the allowed look-alike names
  allow-source NAME SOURCE --reason TEXT
             allow a package from outside the registry, SOURCE as the lockfile records it
  unallow-source NAME SOURCE
  allowed-sources list the allowed sources
  allow-git OWNER [--repo NAME] [--host HOST] --reason TEXT
             serve a cargo git owner's repositories without a prompt, or release one
             quarantined repository (host default github.com)
  unallow-git OWNER [--repo NAME] [--host HOST]
             take an owner, or a released repository, off again
  allowed-git list the allowed git owners and released repositories
  pending-git list the git repositories held in quarantine, waiting for a release
  deny-git OWNER [--repo NAME] [--host HOST] --reason TEXT
             refuse a git owner, or one repository of it, whatever the allow-list says
  undeny-git OWNER [--repo NAME] [--host HOST]
  denied-git list the denied git owners and repositories
  enroll --for NAME --url URL [--ttl 6h] [--reenroll] [--config FILE]
             hand out a one-time invitation for a client proxy (sluis login --code)
  enroll --list
             the invitations on record: pending, used, expired
  enroll --withdraw ID
             take back an unused invitation, by the id --list shows
  clients    the enrolled clients: expiry, last renewal, who enrolled them
  revoke NAME [--config FILE]
             take a client's certificates out of use

The policy is --policy FILE, else $XDG_CONFIG_HOME/sluis/sluis-policy.toml.
";

/// What the arguments after the command's name say.
#[derive(Debug, Default)]
struct Args {
    positional: Vec<String>,
    versions: Option<String>,
    reason: Option<String>,
    policy: Option<PathBuf>,
    host: Option<String>,
    repo: Option<String>,
}

#[mvl::total]
fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut out = Args::default();
    let mut awaiting: Option<&str> = None;
    for arg in args {
        match awaiting.take() {
            Some("--versions") => out.versions = Some(arg.clone()),
            Some("--reason") => out.reason = Some(arg.clone()),
            Some("--host") => out.host = Some(arg.to_ascii_lowercase()),
            Some("--repo") => out.repo = Some(arg.to_ascii_lowercase()),
            Some(_) => out.policy = Some(PathBuf::from(arg)),
            None => match arg.as_str() {
                flag @ ("--versions" | "--reason" | "--policy" | "--host" | "--repo") => {
                    awaiting = Some(flag)
                }
                other if other.starts_with('-') => return Err(format!("unknown flag {other}")),
                other => out.positional.push(other.to_string()),
            },
        }
    }
    match awaiting {
        Some(flag) => Err(format!("{flag} needs a value")),
        None => Ok(out),
    }
}

/// Run `sluis admin`; `args` follow `admin`.
#[mvl::partial]
#[mvl::effect(Console, Fs, Clock)]
pub fn command(args: &[String]) -> i32 {
    let mut stderr = io::stderr();
    let Some(action) = args.first().map(String::as_str) else {
        print!("{USAGE}");
        return 2;
    };
    let name = format!("sluis admin {action}");
    if let "enroll" | "revoke" | "clients" = action {
        return super::enrolling::run(action, args.get(1..).unwrap_or(&[]));
    }
    let parsed = match parse_args(args.get(1..).unwrap_or(&[])) {
        Ok(parsed) => parsed,
        Err(e) => return fail(&mut stderr, &name, &e, 2),
    };
    match run_action(action, &parsed) {
        Ok(()) => 0,
        Err((message, code)) => fail(&mut stderr, &name, &message, code),
    }
}

/// The command `action` names, on the parsed arguments.
#[mvl::partial]
#[mvl::effect(Console, Fs, Clock)]
fn run_action(action: &str, parsed: &Args) -> Result<(), (String, i32)> {
    match action {
        "exclude" => exclude(parsed),
        "unexclude" => unexclude(parsed),
        "exclusions" => exclusions(parsed),
        "allow-name" => allow_name(parsed),
        "unallow-name" => unallow_name(parsed),
        "allowed-names" => allowed_names(parsed),
        "allow-source" => allow_source(parsed),
        "unallow-source" => unallow_source(parsed),
        "allowed-sources" => allowed_sources(parsed),
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            Ok(())
        }
        other => run_git_action(other, parsed),
    }
}

/// The git owner commands, and the unknown ones.
#[mvl::partial]
#[mvl::effect(Console, Fs, Clock)]
fn run_git_action(action: &str, parsed: &Args) -> Result<(), (String, i32)> {
    match action {
        "allow-git" => allow_git(parsed),
        "unallow-git" => unallow_git(parsed),
        "allowed-git" => allowed_git(parsed),
        "pending-git" => pending_git(parsed),
        "deny-git" => deny_git(parsed),
        "undeny-git" => undeny_git(parsed),
        "denied-git" => denied_git(parsed),
        other => Err((format!("unknown command `{other}`\n\n{USAGE}"), 2)),
    }
}

/// The registry and package name, the two positional arguments.
#[mvl::total]
fn package(args: &Args, usage: &str) -> Result<(Registry, String), (String, i32)> {
    let [registry, name] = args.positional.as_slice() else {
        return Err((format!("usage: sluis admin {usage}"), 2));
    };
    let registry = Registry::from_name(registry).ok_or_else(|| {
        (
            format!("unknown registry `{registry}`: {}", Registry::names()),
            2,
        )
    })?;
    Ok((registry, name.clone()))
}

/// The policy file and its text; a missing file is an empty policy.
#[mvl::partial]
#[mvl::effect(Fs)]
fn read_policy(args: &Args) -> Result<(PathBuf, String), (String, i32)> {
    let path = match &args.policy {
        Some(path) => path.clone(),
        None => policy_path().map_err(|e| (e, 1))?,
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => Ok((path, text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((path, String::new())),
        Err(e) => Err((format!("cannot read {}: {e}", path.display()), 1)),
    }
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn write_policy(path: &std::path::Path, text: &str) -> Result<(), (String, i32)> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)
            .map_err(|e| (format!("cannot create {}: {e}", dir.display()), 1))?;
    }
    write_atomic(path, text.as_bytes())
        .map_err(|e| (format!("cannot write {}: {e}", path.display()), 1))
}

#[mvl::partial]
#[mvl::effect(Console, Fs, Clock)]
fn exclude(args: &Args) -> Result<(), (String, i32)> {
    let (registry, name) = package(
        args,
        "exclude REGISTRY NAME [--versions RANGE] --reason TEXT",
    )?;
    let reason = reason(args)?;
    let (path, text) = read_policy(args)?;
    let date = format_rfc3339(now_unix())
        .get(..10)
        .unwrap_or("")
        .to_string();
    let exclusion = Exclusion {
        registry,
        name,
        versions: args.versions.clone(),
        reason,
        date,
    };
    let edited = add_exclusion(&text, &exclusion).map_err(|e| (e, 1))?;
    write_policy(&path, &edited)?;
    println!(
        "excluded {} {}{} in {}",
        registry.name(),
        exclusion.name,
        exclusion
            .versions
            .as_deref()
            .map(|v| format!(" {v}"))
            .unwrap_or_default(),
        path.display()
    );
    Ok(())
}

#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn unexclude(args: &Args) -> Result<(), (String, i32)> {
    let (registry, name) = package(args, "unexclude REGISTRY NAME [--versions RANGE]")?;
    let (path, text) = read_policy(args)?;
    let edited =
        remove_exclusion(&text, registry, &name, args.versions.as_deref()).map_err(|e| (e, 1))?;
    write_policy(&path, &edited)?;
    println!(
        "took {} {name} off the exclusion list in {}",
        registry.name(),
        path.display()
    );
    Ok(())
}

#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn exclusions(args: &Args) -> Result<(), (String, i32)> {
    if let Some(extra) = args.positional.first() {
        return Err((format!("unexpected argument: {extra}"), 2));
    }
    let (path, text) = read_policy(args)?;
    let policy = policy::parse(&text)
        .map_err(|e| (format!("{}:{}: {}", path.display(), e.line, e.what), 1))?;
    if policy.exclusions.is_empty() {
        println!("no exclusions in {}", path.display());
    }
    for e in &policy.exclusions {
        println!(
            "{} {} {} (since {}): {}",
            e.registry.name(),
            e.name,
            e.versions.as_deref().unwrap_or("every version"),
            e.date,
            e.reason
        );
    }
    Ok(())
}

/// `--reason`, which every allowance needs: it is what the policy's readers see.
#[mvl::total]
fn reason(args: &Args) -> Result<String, (String, i32)> {
    args.reason
        .clone()
        .filter(|r| !r.trim().is_empty())
        .ok_or_else(|| {
            (
                "--reason is required: it is shown with every refusal".to_string(),
                2,
            )
        })
}

/// The package name and source, the two positional arguments.
#[mvl::total]
fn source(args: &Args, usage: &str) -> Result<(String, String), (String, i32)> {
    let [name, source] = args.positional.as_slice() else {
        return Err((format!("usage: sluis admin {usage}"), 2));
    };
    Ok((name.clone(), source.clone()))
}

#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn allow_name(args: &Args) -> Result<(), (String, i32)> {
    let (registry, name) = package(args, "allow-name REGISTRY NAME --reason TEXT")?;
    let reason = reason(args)?;
    let (path, text) = read_policy(args)?;
    let allowed = AllowedName {
        registry,
        name,
        reason,
    };
    let edited = add_allowed_name(&text, &allowed).map_err(|e| (e, 1))?;
    write_policy(&path, &edited)?;
    println!(
        "allowed {} {} as a look-alike in {}",
        registry.name(),
        allowed.name,
        path.display()
    );
    Ok(())
}

#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn unallow_name(args: &Args) -> Result<(), (String, i32)> {
    let (registry, name) = package(args, "unallow-name REGISTRY NAME")?;
    let (path, text) = read_policy(args)?;
    let edited = remove_allowed_name(&text, registry, &name).map_err(|e| (e, 1))?;
    write_policy(&path, &edited)?;
    println!(
        "{} {name} is no longer allowed as a look-alike in {}",
        registry.name(),
        path.display()
    );
    Ok(())
}

#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn allowed_names(args: &Args) -> Result<(), (String, i32)> {
    let policy = read_parsed(args)?;
    if policy.allowed_names.is_empty() {
        println!("no allowed look-alike names");
    }
    for a in &policy.allowed_names {
        println!("{} {}: {}", a.registry.name(), a.name, a.reason);
    }
    Ok(())
}

#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn allow_source(args: &Args) -> Result<(), (String, i32)> {
    let (name, source) = source(args, "allow-source NAME SOURCE --reason TEXT")?;
    let reason = reason(args)?;
    let (path, text) = read_policy(args)?;
    let allowed = AllowedSource {
        name,
        source,
        reason,
    };
    let edited = add_allowed_source(&text, &allowed).map_err(|e| (e, 1))?;
    write_policy(&path, &edited)?;
    println!(
        "allowed {} from {} in {}",
        allowed.name,
        allowed.source,
        path.display()
    );
    Ok(())
}

#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn unallow_source(args: &Args) -> Result<(), (String, i32)> {
    let (name, source) = source(args, "unallow-source NAME SOURCE")?;
    let (path, text) = read_policy(args)?;
    let edited = remove_allowed_source(&text, &name, &source).map_err(|e| (e, 1))?;
    write_policy(&path, &edited)?;
    println!(
        "{name} from {source} is no longer allowed in {}",
        path.display()
    );
    Ok(())
}

#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn allowed_sources(args: &Args) -> Result<(), (String, i32)> {
    let policy = read_parsed(args)?;
    if policy.allowed_sources.is_empty() {
        println!("no allowed sources");
    }
    for a in &policy.allowed_sources {
        println!("{} from {}: {}", a.name, a.source, a.reason);
    }
    Ok(())
}

/// The one OWNER argument, lower case, and the host (default github.com).
#[mvl::total]
fn git_owner(args: &Args, usage: &str) -> Result<(String, String), (String, i32)> {
    let [owner] = args.positional.as_slice() else {
        return Err((format!("usage: sluis admin {usage}"), 2));
    };
    let host = args
        .host
        .clone()
        .unwrap_or_else(|| "github.com".to_string());
    Ok((host, owner.to_ascii_lowercase()))
}

#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn allow_git(args: &Args) -> Result<(), (String, i32)> {
    let (host, owner) = git_owner(
        args,
        "allow-git OWNER [--repo NAME] [--host HOST] --reason TEXT",
    )?;
    let reason = reason(args)?;
    let (path, text) = read_policy(args)?;
    let allowed = AllowedGit {
        host,
        owner,
        repo: args.repo.clone(),
        reason,
    };
    let edited = add_allowed_git(&text, &allowed).map_err(|e| (e, 1))?;
    write_policy(&path, &edited)?;
    println!(
        "allowed {} in {}",
        git_words(&allowed.host, &allowed.owner, allowed.repo.as_deref()),
        path.display()
    );
    Ok(())
}

#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn unallow_git(args: &Args) -> Result<(), (String, i32)> {
    let (host, owner) = git_owner(args, "unallow-git OWNER [--repo NAME] [--host HOST]")?;
    let (path, text) = read_policy(args)?;
    let edited =
        remove_allowed_git(&text, &host, &owner, args.repo.as_deref()).map_err(|e| (e, 1))?;
    write_policy(&path, &edited)?;
    println!(
        "{} is no longer allowed in {}",
        git_words(&host, &owner, args.repo.as_deref()),
        path.display()
    );
    Ok(())
}

#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn allowed_git(args: &Args) -> Result<(), (String, i32)> {
    let policy = read_parsed(args)?;
    if policy.allowed_git.is_empty() {
        println!("no allowed git owners");
    }
    for a in &policy.allowed_git {
        println!(
            "{}: {}",
            git_words(&a.host, &a.owner, a.repo.as_deref()),
            a.reason
        );
    }
    Ok(())
}

/// The repositories held in quarantine that are still waiting: asked for,
/// neither released nor denied since.
#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn pending_git(args: &Args) -> Result<(), (String, i32)> {
    let policy = read_parsed(args)?;
    let root = sluis_core::dirs::data_dir()
        .ok_or_else(|| ("$HOME is not set; no place for the mirror".to_string(), 1))?
        .join("git");
    let held = sluis_core::gitmirror::GitMirror::new(root).pending_held(&policy);
    if held.is_empty() {
        println!("no git repositories held in quarantine");
    }
    for r in &held {
        println!("{}", git_words(&r.host, &r.owner, Some(&r.repo)));
    }
    Ok(())
}

#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn deny_git(args: &Args) -> Result<(), (String, i32)> {
    let (host, owner) = git_owner(
        args,
        "deny-git OWNER [--repo NAME] [--host HOST] --reason TEXT",
    )?;
    let reason = reason(args)?;
    let (path, text) = read_policy(args)?;
    let denied = DeniedGit {
        host,
        owner,
        repo: args.repo.clone(),
        reason,
    };
    let edited = add_denied_git(&text, &denied).map_err(|e| (e, 1))?;
    write_policy(&path, &edited)?;
    println!(
        "denied {} in {}",
        git_words(&denied.host, &denied.owner, denied.repo.as_deref()),
        path.display()
    );
    Ok(())
}

#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn undeny_git(args: &Args) -> Result<(), (String, i32)> {
    let (host, owner) = git_owner(args, "undeny-git OWNER [--repo NAME] [--host HOST]")?;
    let (path, text) = read_policy(args)?;
    let edited =
        remove_denied_git(&text, &host, &owner, args.repo.as_deref()).map_err(|e| (e, 1))?;
    write_policy(&path, &edited)?;
    println!(
        "{} is no longer denied in {}",
        git_words(&host, &owner, args.repo.as_deref()),
        path.display()
    );
    Ok(())
}

#[mvl::partial]
#[mvl::effect(Console, Fs)]
fn denied_git(args: &Args) -> Result<(), (String, i32)> {
    let policy = read_parsed(args)?;
    if policy.denied_git.is_empty() {
        println!("no denied git owners");
    }
    for d in &policy.denied_git {
        println!(
            "{}: {}",
            git_words(&d.host, &d.owner, d.repo.as_deref()),
            d.reason
        );
    }
    Ok(())
}

/// The policy file, parsed; no positional arguments.
#[mvl::partial]
#[mvl::effect(Fs)]
fn read_parsed(args: &Args) -> Result<policy::Policy, (String, i32)> {
    if let Some(extra) = args.positional.first() {
        return Err((format!("unexpected argument: {extra}"), 2));
    }
    let (path, text) = read_policy(args)?;
    policy::parse(&text).map_err(|e| (format!("{}:{}: {}", path.display(), e.line, e.what), 1))
}
