//! `sluis admin`: what the security team changes in the server's policy on
//! the server's machine (E4-S3; the admin API follows in E7, the web
//! interface in E9). It edits `sluis-policy.toml` as text, keeping
//! everything else in the file, and the running server picks the change up
//! at its next request.

use super::layers::{fail, policy_path};
use sluis_core::clock::now_unix;
use sluis_core::fsutil::write_atomic;
use sluis_core::policy::edit::{add_exclusion, remove_exclusion};
use sluis_core::policy::{self, Exclusion};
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

The policy is --policy FILE, else $XDG_CONFIG_HOME/sluis/sluis-policy.toml.
";

/// What the arguments after the command's name say.
#[derive(Debug, Default)]
struct Args {
    positional: Vec<String>,
    versions: Option<String>,
    reason: Option<String>,
    policy: Option<PathBuf>,
}

#[mvl::total]
fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut out = Args::default();
    let mut awaiting: Option<&str> = None;
    for arg in args {
        match awaiting.take() {
            Some("--versions") => out.versions = Some(arg.clone()),
            Some("--reason") => out.reason = Some(arg.clone()),
            Some(_) => out.policy = Some(PathBuf::from(arg)),
            None => match arg.as_str() {
                flag @ ("--versions" | "--reason" | "--policy") => awaiting = Some(flag),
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
    let parsed = match parse_args(args.get(1..).unwrap_or(&[])) {
        Ok(parsed) => parsed,
        Err(e) => return fail(&mut stderr, &name, &e, 2),
    };
    let result = match action {
        "exclude" => exclude(&parsed),
        "unexclude" => unexclude(&parsed),
        "exclusions" => exclusions(&parsed),
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            return 0;
        }
        other => Err((format!("unknown command `{other}`\n\n{USAGE}"), 2)),
    };
    match result {
        Ok(()) => 0,
        Err((message, code)) => fail(&mut stderr, &name, &message, code),
    }
}

/// The registry and package name, the two positional arguments.
#[mvl::total]
fn package(args: &Args, usage: &str) -> Result<(Registry, String), (String, i32)> {
    let [registry, name] = args.positional.as_slice() else {
        return Err((format!("usage: sluis admin {usage}"), 2));
    };
    let registry = Registry::from_name(registry)
        .ok_or_else(|| (format!("unknown registry `{registry}`: cargo or npm"), 2))?;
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
    let reason = args
        .reason
        .clone()
        .filter(|r| !r.trim().is_empty())
        .ok_or_else(|| {
            (
                "--reason is required: it is shown with every refusal".to_string(),
                2,
            )
        })?;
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
