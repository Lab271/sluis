//! `sluis setup` / `--undo` (E1-S6, spec 001 Req 2): point cargo and npm at
//! `sluis dev` by editing `~/.cargo/config.toml` and `~/.npmrc`, and record
//! what changed under `$XDG_STATE_HOME/sluis/setup` so `--undo` restores the
//! previous state byte for byte. The merge itself (`sluis_core::setup`) is
//! pure; this module only does the reading, writing and undo-log bookkeeping.

use sluis_core::setup::{self, Edit};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Options for `sluis setup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub undo: bool,
    pub port: u16,
}

/// Parse `sluis setup` arguments.
#[mvl::total]
pub fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut options = Options {
        undo: false,
        port: 7271,
    };
    let mut awaiting_port = false;
    for arg in args {
        if awaiting_port {
            options.port = arg.parse().map_err(|_| format!("invalid port: {arg}"))?;
            awaiting_port = false;
            continue;
        }
        match arg.as_str() {
            "--undo" => options.undo = true,
            "--port" => awaiting_port = true,
            other => return Err(format!("unknown argument for setup: {other}")),
        }
    }
    if awaiting_port {
        return Err("--port needs a value".to_string());
    }
    Ok(options)
}

/// Run `sluis setup` (or `--undo`). Returns the process exit code.
#[mvl::partial]
#[mvl::effect(Console, Fs, Env)]
pub fn command(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let options = match parse_options(args) {
        Ok(o) => o,
        Err(e) => return fail(&mut stderr, "sluis setup", &e, 2),
    };
    match run(&options) {
        Ok(()) => 0,
        Err(e) => fail(&mut stderr, "sluis setup", &e, 1),
    }
}

/// Print `{prefix}: {message}` to `stderr` and return `code` regardless of
/// whether the write itself succeeded.
#[mvl::total]
#[mvl::effect(Console)]
fn fail(stderr: &mut impl Write, prefix: &str, message: &str, code: i32) -> i32 {
    match writeln!(stderr, "{prefix}: {message}") {
        Ok(()) | Err(_) => {}
    }
    code
}

/// One tool's config file and the edits `sluis setup` makes to it.
struct Target {
    name: &'static str,
    path: PathBuf,
    edits: Vec<(Option<&'static str>, &'static str, String)>,
}

/// The user's home directory, from `$HOME`. `None` if unset.
#[mvl::total]
#[mvl::effect(Env)]
fn home() -> Option<PathBuf> {
    std::env::var("HOME").ok().map(PathBuf::from)
}

#[mvl::total]
#[mvl::effect(Env)]
fn targets(port: u16, home: &Path) -> Vec<Target> {
    vec![
        Target {
            name: "cargo-config",
            path: home.join(".cargo").join("config.toml"),
            edits: vec![
                (
                    Some("source.crates-io"),
                    "replace-with",
                    "sluis".to_string(),
                ),
                (
                    Some("source.sluis"),
                    "registry",
                    format!("sparse+http://127.0.0.1:{port}/cargo/"),
                ),
            ],
        },
        Target {
            name: "npmrc",
            path: home.join(".npmrc"),
            edits: vec![(None, "registry", format!("http://127.0.0.1:{port}/npm/"))],
        },
    ]
}

#[mvl::total]
#[mvl::effect(Console, Fs, Env)]
fn run(options: &Options) -> Result<(), String> {
    let home_dir = home().ok_or_else(|| "$HOME is not set".to_string())?;
    let state_dir = sluis_core::dirs::state_dir()
        .ok_or_else(|| "$HOME is not set".to_string())?
        .join("setup");
    for target in targets(options.port, &home_dir) {
        let log_path = state_dir.join(format!("{}.edits", target.name));
        if options.undo {
            undo_target(&target, &log_path)?;
        } else {
            apply_target(&target, &log_path, &state_dir)?;
        }
    }
    Ok(())
}

#[mvl::total]
#[mvl::effect(Console, Fs)]
fn apply_target(target: &Target, log_path: &Path, state_dir: &Path) -> Result<(), String> {
    if log_path.exists() {
        println!("sluis setup: {} already configured", target.name);
        return Ok(());
    }
    let existed = target.path.exists();
    let mut content = read_or_empty(&target.path)?;
    let mut edits = Vec::new();
    for (table, key, value) in &target.edits {
        let (new_content, edit) = match table {
            Some(t) => setup::set_toml_key(&content, t, key, value),
            None => setup::set_ini_key(&content, key, value),
        };
        content = new_content;
        edits.push(edit);
    }
    write_file(&target.path, &content)?;
    std::fs::create_dir_all(state_dir).map_err(|e| e.to_string())?;
    write_file(log_path, &serialize_log(existed, &edits))?;
    println!("sluis setup: {} -> {}", target.name, target.path.display());
    Ok(())
}

#[mvl::total]
#[mvl::effect(Console, Fs)]
fn undo_target(target: &Target, log_path: &Path) -> Result<(), String> {
    let Some(log) = std::fs::read_to_string(log_path).ok() else {
        println!("sluis setup --undo: {} was not configured", target.name);
        return Ok(());
    };
    let Some((existed, edits)) = parse_log(&log) else {
        return Err(format!("corrupt undo log: {}", log_path.display()));
    };
    let mut content = read_or_empty(&target.path)?;
    for (table, edit) in target
        .edits
        .iter()
        .map(|(t, _, _)| *t)
        .zip(edits.iter())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        content = match table {
            Some(_) => setup::revert_toml_key(&content, edit),
            None => setup::revert_ini_key(&content, edit),
        };
    }
    if existed {
        write_file(&target.path, &content)?;
    } else {
        std::fs::remove_file(&target.path).map_err(|e| e.to_string())?;
    }
    std::fs::remove_file(log_path).map_err(|e| e.to_string())?;
    println!("sluis setup --undo: restored {}", target.path.display());
    Ok(())
}

#[mvl::total]
#[mvl::effect(Fs)]
fn read_or_empty(path: &Path) -> Result<String, String> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

#[mvl::total]
#[mvl::effect(Fs)]
fn write_file(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, content).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// One line, then 7 lines per edit; see `parse_log`.
#[mvl::total]
fn serialize_log(existed: bool, edits: &[Edit]) -> String {
    let mut out = String::new();
    out.push_str(if existed {
        "existed=1\n"
    } else {
        "existed=0\n"
    });
    for edit in edits {
        out.push_str(&format!(
            "table_present={}\n",
            i32::from(edit.table.is_some())
        ));
        out.push_str(&format!(
            "table={}\n",
            edit.table.clone().unwrap_or_default()
        ));
        out.push_str(&format!(
            "created_table={}\n",
            i32::from(edit.created_table)
        ));
        out.push_str(&format!("key={}\n", edit.key));
        out.push_str(&format!(
            "trailing={}\n",
            i32::from(edit.had_trailing_newline)
        ));
        out.push_str(&format!(
            "previous_present={}\n",
            i32::from(edit.previous.is_some())
        ));
        out.push_str(&format!(
            "previous={}\n",
            edit.previous.clone().unwrap_or_default()
        ));
    }
    out
}

/// The inverse of `serialize_log`.
#[mvl::total]
fn parse_log(content: &str) -> Option<(bool, Vec<Edit>)> {
    let mut lines = content.lines();
    let existed = match lines.next()? {
        "existed=1" => true,
        "existed=0" => false,
        _ => return None,
    };
    let rest: Vec<&str> = lines.collect();
    let mut edits = Vec::new();
    for chunk in rest.chunks(7) {
        let mut it = chunk.iter();
        let table_present = it.next()?.strip_prefix("table_present=")? == "1";
        let table_value = it.next()?.strip_prefix("table=")?.to_string();
        let created_table = it.next()?.strip_prefix("created_table=")? == "1";
        let key = it.next()?.strip_prefix("key=")?.to_string();
        let trailing = it.next()?.strip_prefix("trailing=")? == "1";
        let previous_present = it.next()?.strip_prefix("previous_present=")? == "1";
        let previous_value = it.next()?.strip_prefix("previous=")?.to_string();
        edits.push(Edit {
            table: table_present.then_some(table_value),
            created_table,
            key,
            previous: previous_present.then_some(previous_value),
            had_trailing_newline: trailing,
        });
    }
    Some((existed, edits))
}
