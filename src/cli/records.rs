//! `sluis server recall|block|release|verify`: what an administrator does to
//! the artifact records on the server's machine (E3; the admin API and
//! `sluis admin` arrive in E7). Each edits sidecars in the server's store and
//! signs them again; a running server picks the change up on the next request
//! for that artifact, since the files are the truth (ADR-0012).

use super::layers::{fail, load_config, open_book, open_log};
use sluis_core::book::ChangeError;
use sluis_core::dirs;
use sluis_core::record::{State, parse_package_url};
use sluis_core::reverify;

/// Run one of the record commands; `args` follow the command's name.
#[mvl::partial]
#[mvl::effect(Console, Fs, Clock, Net, Env)]
pub fn command(action: &str, args: &[String]) -> i32 {
    let name = format!("sluis server {action}");
    let mut stderr = std::io::stderr();
    match action {
        "verify" => match verify(args) {
            Ok(code) => code,
            Err((message, code)) => fail(&mut stderr, &name, &message, code),
        },
        "rescan" => match rescan(args) {
            Ok(code) => code,
            Err((message, code)) => fail(&mut stderr, &name, &message, code),
        },
        _ => match change(action, args) {
            Ok(()) => 0,
            Err((message, code)) => fail(&mut stderr, &name, &message, code),
        },
    }
}

/// The state an action puts an artifact in, and the reason if none is given.
#[mvl::total]
fn target(action: &str) -> Option<(State, &'static str)> {
    match action {
        "recall" => Some((State::Recalled, "recalled by an administrator")),
        "block" => Some((State::Blocked, "blocked by an administrator")),
        "release" => Some((State::Released, "released by an administrator")),
        _ => None,
    }
}

#[mvl::partial]
#[mvl::effect(Console, Fs, Clock, Net, Env)]
fn change(action: &str, args: &[String]) -> Result<(), (String, i32)> {
    let (state, default_reason) =
        target(action).ok_or_else(|| (format!("unknown action {action}"), 2))?;
    let mut purl: Option<&str> = None;
    let mut reason: Option<&str> = None;
    let mut approver: Option<&str> = None;
    let mut awaiting_reason = false;
    let mut awaiting_approver = false;
    for arg in args {
        if awaiting_reason {
            reason = Some(arg);
            awaiting_reason = false;
        } else if awaiting_approver {
            approver = Some(arg);
            awaiting_approver = false;
        } else if arg == "--reason" {
            awaiting_reason = true;
        } else if arg == "--exception-approved-by" {
            awaiting_approver = true;
        } else {
            // The one positional argument is the package URL.
            match (arg.starts_with('-'), purl.is_some()) {
                (false, false) => purl = Some(arg),
                _ => return Err((format!("unexpected argument: {arg}"), 2)),
            }
        }
    }
    if awaiting_reason {
        return Err(("--reason needs a value".to_string(), 2));
    }
    if awaiting_approver {
        return Err(("--exception-approved-by needs a name".to_string(), 2));
    }
    if approver.is_some() {
        if action != "release" {
            return Err((
                "--exception-approved-by is for `release`, to lift a block".to_string(),
                2,
            ));
        }
        if reason.is_none() {
            return Err(("an exception needs a --reason".to_string(), 2));
        }
    }
    let purl = purl.ok_or_else(|| {
        (
            format!("usage: sluis server {action} PACKAGE_URL [--reason TEXT], e.g. pkg:cargo/cfg-if@1.0.0 (release also takes --exception-approved-by NAME --reason TEXT, for a blocked version)"),
            2,
        )
    })?;
    let id = parse_package_url(purl).ok_or_else(|| {
        (
            format!("not a package URL sluis knows (pkg:cargo/…, pkg:npm/…, pkg:pypi/… or pkg:golang/…): {purl}"),
            2,
        )
    })?;
    let (book, place) = change_book(action)?;
    // A purl without a file name names its version: every artifact of it.
    let ids = book.artifacts_of(&id);
    if ids.is_empty() {
        return Err((
            format!(
                "the server has no record of {purl} in {place}; an artifact is recorded when it is first fetched"
            ),
            1,
        ));
    }
    for id in &ids {
        let changed = match approver {
            Some(approver) => {
                let advisories = super::layers::open_advisories().map_err(|e| (e, 1))?;
                let policy = super::layers::load_policy(None).map_err(|e| (e, 1))?;
                book.release_exception(
                    id,
                    approver,
                    reason.unwrap_or(default_reason),
                    &advisories,
                    &policy.in_force(),
                )
            }
            None => book.set_state(id, state, reason.unwrap_or(default_reason)),
        };
        match changed {
            Ok(record) => println!(
                "{} is now {} (revision {}): {} [book: {place}]",
                record.purl(),
                record.state.name(),
                record.revision,
                record.reason
            ),
            Err(e) => return Err(refusal(e, purl, &id.1, &place)),
        }
    }
    Ok(())
}

/// The message and exit status for a change the book refused.
#[mvl::total]
fn refusal(e: ChangeError, purl: &str, package: &str, place: &str) -> (String, i32) {
    let message = match e {
        ChangeError::Unknown => format!(
            "the server has no record of {purl} in {place}; an artifact is recorded when it is first fetched"
        ),
        ChangeError::NoBytes => format!(
            "{purl} was refused and no bytes were kept; it is released when it is fetched again and verifies"
        ),
        ChangeError::Permanent => format!(
            "{package} is blocked, and a block is permanent; the exception path is `sluis server release PACKAGE_URL --exception-approved-by NAME --reason TEXT`"
        ),
        ChangeError::Integrity(e) | ChangeError::Advisories(e) | ChangeError::Excluded(e) => {
            format!("{purl} is not released: {e}")
        }
        ChangeError::Io(e) => format!("cannot write the record: {e}"),
    };
    (message, 1)
}

/// Check every stored artifact against the advisory data now, and recall
/// what a new advisory affects (E4-S7). A running server picks the changed
/// records up at the next request for them.
#[mvl::partial]
#[mvl::effect(Console, Fs, Clock, Net)]
fn rescan(args: &[String]) -> Result<i32, (String, i32)> {
    let (config_path, args) = take_config(args)?;
    let mut policy_path: Option<std::path::PathBuf> = None;
    let mut awaiting = false;
    for arg in &args {
        match (awaiting, arg.as_str()) {
            (true, value) => {
                policy_path = Some(std::path::PathBuf::from(value));
                awaiting = false;
            }
            (false, "--policy") => awaiting = true,
            (false, other) => return Err((format!("unexpected argument: {other}"), 2)),
        }
    }
    if awaiting {
        return Err(("--policy needs a value".to_string(), 2));
    }
    let policy = super::layers::load_policy(policy_path.as_deref()).map_err(|e| (e, 1))?;
    let advisories = super::layers::open_advisories().map_err(|e| (e, 1))?;
    let (book, _) = admin_book(config_path.as_deref()).map_err(|e| (e, 1))?;
    let report = super::layers::rescan(&book, &advisories, &policy.in_force(), None)
        .ok_or_else(|| ("the rescan failed".to_string(), 1))?;
    Ok(i32::from(!report.unchecked.is_empty()))
}

/// Re-hash every stored artifact now, at the configured rate.
#[mvl::partial]
#[mvl::effect(Console, Fs, Clock, Net)]
fn verify(args: &[String]) -> Result<i32, (String, i32)> {
    let (config_path, rest) = take_config(args)?;
    if let Some(arg) = rest.first() {
        return Err((format!("unexpected argument: {arg}"), 2));
    }
    let config = load_config(config_path.as_deref()).map_err(|e| (e, 1))?;
    let (book, _) = admin_book(config_path.as_deref()).map_err(|e| (e, 1))?;
    let report = reverify::run(&book, config.verify_rate_bytes_per_sec)
        .map_err(|e| (format!("re-verification failed: {e}"), 1))?;
    println!(
        "verified {} artifacts ({} bytes): {} failed",
        report.checked,
        report.bytes,
        report.failed.len()
    );
    for (purl, reason) in &report.failed {
        println!("INTEGRITY INCIDENT: {purl}: {reason}");
    }
    Ok(i32::from(!report.failed.is_empty()))
}

/// `--config FILE` out of `args`: the file, if given, and the arguments that
/// are not it, in order. `verify` and `rescan` read the same configuration as
/// the server they work beside, so they take the flag the server takes.
#[mvl::total]
fn take_config(
    args: &[String],
) -> Result<(Option<std::path::PathBuf>, Vec<String>), (String, i32)> {
    let mut config = None;
    let mut rest = Vec::new();
    let mut awaiting = false;
    for arg in args {
        match (awaiting, arg.as_str()) {
            (true, value) => {
                config = Some(std::path::PathBuf::from(value));
                awaiting = false;
            }
            (false, "--config") => awaiting = true,
            (false, other) => rest.push(other.to_string()),
        }
    }
    match awaiting {
        true => Err(("--config needs a value".to_string(), 2)),
        false => Ok((config, rest)),
    }
}

/// The book a change acts on, and where it is for the output. A client
/// machine refuses before the book is opened (see `refuse_in_client_mode`).
#[mvl::partial]
#[mvl::effect(Console, Fs, Clock, Net, Env)]
fn change_book(
    action: &str,
) -> Result<(std::sync::Arc<sluis_core::book::Book>, String), (String, i32)> {
    refuse_in_client_mode(action)?;
    let config = load_config(None).map_err(|e| (e, 1))?;
    let place = book_place(&config);
    let (book, _) = admin_book(None).map_err(|e| (e, 1))?;
    Ok((book, place))
}

/// The book a change acts on, for the output: the bucket when `blob-store`
/// is set, else the state directory this machine keeps records in.
#[mvl::partial]
#[mvl::effect(Env)]
fn book_place(config: &sluis_core::serverconfig::ServerConfig) -> String {
    match config.blob_store.as_deref() {
        Some(bucket) => format!("bucket {bucket}"),
        None => {
            dirs::data_dir().map_or_else(|| "(no $HOME)".to_string(), |d| d.display().to_string())
        }
    }
}

/// A machine enrolled as a client (`sluis login` left a client certificate)
/// and with no server configuration holds no records of the deployed server;
/// its local book is empty. Say so instead of reporting "no record".
#[mvl::partial]
#[mvl::effect(Fs, Env)]
fn refuse_in_client_mode(action: &str) -> Result<(), (String, i32)> {
    let no_server_config = super::layers::config_path(None).is_ok_and(|p| !p.exists());
    let enrolled = super::layers::client_files(None, None, None).is_ok_and(|f| f.cert.exists());
    match no_server_config && enrolled {
        false => Ok(()),
        true => Err((
            format!(
                "this machine is a client of a server, not the server: its records are not reachable from this CLI, so `{action}` would act on an empty local book. Use the dashboard (/admin, ADR-0027), or run it on the server host (see docs/admin-actions.md)"
            ),
            1,
        )),
    }
}

/// The book, for a command run beside (or without) the server: its
/// decisions go to the `decisions` table, or to its spool while the server
/// holds the table (ADR-0023). Same configuration as the server (the file
/// `config` names, else the default one), so the same table.
#[mvl::partial]
#[mvl::effect(Console, Fs, Clock, Net)]
fn admin_book(
    config: Option<&std::path::Path>,
) -> Result<
    (
        std::sync::Arc<sluis_core::book::Book>,
        sluis_core::mirror::Mirror,
    ),
    String,
> {
    let config = load_config(config)?;
    let decisions = open_log("decisions", sluis_core::logs::SyncPolicy::Every, &config)?;
    open_book(
        true,
        decisions,
        config.blob_store.as_deref(),
        config.released_blob_store.as_deref(),
    )
}
