//! `sluis setup` / `--undo` (E1-S6, E5-S7, E6-S3, spec 001 Req 2): point
//! cargo, npm, uv, pip and go at `sluis dev` by editing
//! `~/.cargo/config.toml`, `~/.npmrc`, `uv.toml`, `pip.conf` and go's env
//! file, and record
//! what changed under `$XDG_STATE_HOME/sluis/setup` so `--undo` restores the
//! previous state byte for byte. The merge itself (`sluis_core::setup`) is
//! pure; this module only does the reading, writing and undo-log bookkeeping.

use sluis_core::guard;
use sluis_core::setup::{self, Edit};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Options for `sluis setup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub undo: bool,
    pub port: u16,
    /// `Cargo.lock` files whose git dependencies are routed through sluis
    /// (ADR-0032). Cargo replaces a git source per URL, so each repository
    /// gets its own block.
    pub lockfiles: Vec<PathBuf>,
}

/// Parse `sluis setup` arguments.
#[mvl::total]
pub fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut options = Options {
        undo: false,
        port: 7271,
        lockfiles: Vec::new(),
    };
    let mut awaiting: Option<&str> = None;
    for arg in args {
        match (awaiting.take(), arg.as_str()) {
            (Some("--port"), value) => {
                options.port = value
                    .parse()
                    .map_err(|_| format!("invalid port: {value}"))?;
            }
            (Some(_), value) => options.lockfiles.push(PathBuf::from(value)),
            (None, "--undo") => options.undo = true,
            (None, flag @ ("--port" | "--lockfile")) => awaiting = Some(flag),
            (None, other) => return Err(format!("unknown argument for setup: {other}")),
        }
    }
    if let Some(flag) = awaiting {
        return Err(format!("{flag} needs a value"));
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
    /// `(table, key, value)`; no table for a flat ini file, `""` for the top
    /// of a TOML file.
    edits: Vec<(Option<String>, String, String)>,
    /// An ini file with sections (pip's): values are written unquoted.
    ini: bool,
    /// Holds the token: written user-only (0600).
    secret: bool,
}

/// The port `sluis dev` and `sluis proxy` listen on by default: the one in
/// every `uv.lock` written through sluis (ADR-0014).
const DEFAULT_PORT: u16 = 7271;

/// A path from an environment variable, if it is set and not empty.
#[mvl::total]
#[mvl::effect(Env)]
fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var(var)
        .ok()
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// The user's home directory, from `$HOME`. `None` if unset.
#[mvl::total]
#[mvl::effect(Env)]
fn home() -> Option<PathBuf> {
    std::env::var("HOME").ok().map(PathBuf::from)
}

/// The repositories a `Cargo.lock` takes from git, normalised and without
/// repeats; a source that is not a plain `https://HOST/OWNER/REPO` is left
/// out (sluis refuses it anyway).
#[mvl::total]
fn git_repos(lock: &str) -> Vec<sluis_core::policy::git::GitRepo> {
    let mut repos: Vec<sluis_core::policy::git::GitRepo> = Vec::new();
    for line in lock.lines() {
        let Some(url) = line
            .trim()
            .strip_prefix("source = \"")
            .and_then(|rest| rest.strip_suffix('"'))
        else {
            continue;
        };
        if !url.starts_with("git+") {
            continue;
        }
        if let Some(repo) = sluis_core::policy::git::normalize(url) {
            if !repos.contains(&repo) {
                repos.push(repo);
            }
        }
    }
    repos
}

/// The `config.toml` edits that send each git repository in `repos` to
/// sluis: the original source, replaced by one on the data plane. The token
/// is the first path segment, as for Go.
#[mvl::total]
fn git_edits(
    repos: &[sluis_core::policy::git::GitRepo],
    port: u16,
    token: &str,
) -> Vec<(Option<String>, String, String)> {
    let mut edits = Vec::new();
    for r in repos {
        let slug = format!("{}-{}-{}", r.host, r.owner, r.repo).replace(['.', '/'], "-");
        let (from, to) = (
            format!("source.git-{slug}"),
            format!("source.sluis-git-{slug}"),
        );
        let origin = format!("https://{}/{}/{}", r.host, r.owner, r.repo);
        let sluis = format!(
            "http://127.0.0.1:{port}/git/{token}/{}/{}/{}",
            r.host, r.owner, r.repo
        );
        edits.push((Some(from.clone()), "git".to_string(), origin));
        edits.push((
            Some(from),
            "replace-with".to_string(),
            format!("sluis-git-{slug}"),
        ));
        edits.push((Some(to), "git".to_string(), sluis));
    }
    edits
}

/// Where each tool's user config is.
struct Places {
    cargo_home: PathBuf,
    npmrc: PathBuf,
    uv_toml: PathBuf,
    pip_conf: PathBuf,
    /// Go's env file; none when `GOENV=off` says go reads none.
    go_env: Option<PathBuf>,
}

#[mvl::total]
#[mvl::effect(Env)]
fn targets(port: u16, places: &Places, token: &str) -> Vec<Target> {
    let cargo_home = &places.cargo_home;
    let index = format!("sparse+http://127.0.0.1:{port}/cargo/index/");
    // uv and pip send the URL's credentials as `Basic`; the token is the
    // password. uv keeps them out of uv.lock (tests/integration/setup.rs).
    let pypi = format!("http://__token__:{token}@127.0.0.1:{port}/pypi/simple");
    // Go sends no credentials to a plain-HTTP URL, so the token is the first
    // path segment. No `,direct`: a 404 would otherwise send go to the
    // module's own host, around sluis (ADR-0015).
    let go = format!("http://127.0.0.1:{port}/go/{token}");
    let mut targets = vec![
        Target {
            name: "cargo-config",
            path: cargo_home.join("config.toml"),
            edits: vec![
                (
                    Some("source.crates-io".to_string()),
                    "replace-with".to_string(),
                    "sluis".to_string(),
                ),
                (
                    Some("source.sluis".to_string()),
                    "registry".to_string(),
                    index.clone(),
                ),
                // The same index as a registry, so cargo sends it the token
                // (sluis's config.json sets `auth-required`, E2-S6).
                (
                    Some("registries.sluis".to_string()),
                    "index".to_string(),
                    index,
                ),
                (
                    Some("registries.sluis".to_string()),
                    "credential-provider".to_string(),
                    "cargo:token".to_string(),
                ),
            ],
            ini: false,
            secret: false,
        },
        Target {
            name: "cargo-credentials",
            path: cargo_home.join("credentials.toml"),
            edits: vec![(
                Some("registries.sluis".to_string()),
                "token".to_string(),
                token.to_string(),
            )],
            ini: false,
            secret: true,
        },
        Target {
            name: "npmrc",
            path: places.npmrc.clone(),
            edits: vec![
                (
                    None,
                    "registry".to_string(),
                    format!("http://127.0.0.1:{port}/npm/"),
                ),
                (
                    None,
                    format!("//127.0.0.1:{port}/npm/:_authToken"),
                    token.to_string(),
                ),
            ],
            ini: false,
            secret: true,
        },
        Target {
            name: "uv-config",
            path: places.uv_toml.clone(),
            edits: vec![
                (Some("".to_string()), "index-url".to_string(), pypi.clone()),
                // No Python downloads from releases.astral.sh and GitHub,
                // around sluis (spike 004, finding 12).
                (
                    Some("".to_string()),
                    "python-downloads".to_string(),
                    "never".to_string(),
                ),
            ],
            ini: false,
            secret: true,
        },
        Target {
            name: "pip-config",
            path: places.pip_conf.clone(),
            edits: vec![
                (Some("global".to_string()), "index-url".to_string(), pypi),
                (
                    Some("global".to_string()),
                    "disable-pip-version-check".to_string(),
                    "true".to_string(),
                ),
            ],
            ini: true,
            secret: true,
        },
    ];
    if let Some(go_env) = &places.go_env {
        targets.push(Target {
            name: "go-env",
            path: go_env.clone(),
            edits: vec![(None, "GOPROXY".to_string(), go)],
            ini: false,
            secret: true,
        });
    }
    targets
}

/// Every target to edit: the tools' own, and cargo's git sources for the
/// lockfiles named.
#[mvl::total]
#[mvl::effect(Env, Fs)]
fn all_targets(options: &Options, places: &Places, token: &str) -> Result<Vec<Target>, String> {
    let mut repos = Vec::new();
    for lockfile in &options.lockfiles {
        let text = std::fs::read_to_string(lockfile)
            .map_err(|e| format!("cannot read {}: {e}", lockfile.display()))?;
        repos.extend(git_repos(&text));
    }
    let mut all = targets(options.port, places, token);
    // The token is in the URLs, so the file is user-only like the others.
    // On `--undo` the target is always there, to take recorded edits out.
    if matches!((options.undo, repos.is_empty()), (true, _) | (_, false)) {
        all.push(Target {
            name: "cargo-git",
            path: places.cargo_home.join("config.toml"),
            edits: git_edits(&repos, options.port, token),
            ini: false,
            secret: true,
        });
    }
    Ok(all)
}

#[mvl::total]
#[mvl::effect(Console, Fs, Env)]
fn run(options: &Options) -> Result<(), String> {
    let home_dir = home().ok_or_else(|| "$HOME is not set".to_string())?;
    let state_dir = sluis_core::dirs::state_dir()
        .ok_or_else(|| "$HOME is not set".to_string())?
        .join("setup");
    // `--undo` only reverts recorded edits, so it never creates a token.
    let token_path = super::layers::token_path()?;
    let token = if options.undo {
        String::new()
    } else {
        guard::load_or_create(&token_path).map_err(|e| {
            format!(
                "cannot read or create the token at {}: {e}",
                token_path.display()
            )
        })?
    };
    // Where each tool really reads its user config: many developers move
    // them out of $HOME (XDG-style dotfiles), and writing the default path
    // then would leave the tools going around sluis.
    let config_home = env_path("XDG_CONFIG_HOME").unwrap_or_else(|| home_dir.join(".config"));
    let places = Places {
        cargo_home: env_path("CARGO_HOME").unwrap_or_else(|| home_dir.join(".cargo")),
        npmrc: env_path("npm_config_userconfig")
            .or_else(|| env_path("NPM_CONFIG_USERCONFIG"))
            .unwrap_or_else(|| home_dir.join(".npmrc")),
        // A config file named in the environment is the one the tool reads.
        uv_toml: env_path("UV_CONFIG_FILE")
            .unwrap_or_else(|| config_home.join("uv").join("uv.toml")),
        pip_conf: env_path("PIP_CONFIG_FILE")
            .filter(|p| p != Path::new("/dev/null"))
            .unwrap_or_else(|| pip_user_config(&home_dir, &config_home)),
        go_env: go_env_file(&home_dir, &config_home),
    };
    if !options.undo {
        for warning in go_bypasses(&places) {
            println!("sluis setup: warning: {warning}");
        }
    }
    if let (false, false) = (options.undo, options.port == DEFAULT_PORT) {
        println!(
            "sluis setup: warning: port {} is not the default {DEFAULT_PORT}; a uv.lock written through it records that port, and installs on machines where sluis listens on {DEFAULT_PORT} fail (ADR-0014)",
            options.port
        );
    }
    let all = all_targets(options, &places, &token)?;
    for target in all {
        let log_path = state_dir.join(format!("{}.edits", target.name));
        let legacy = legacy_path(target.name, &home_dir);
        if options.undo {
            undo_target(target.name, &log_path, &legacy)?;
        } else {
            apply_target(&target, &log_path, &state_dir, &legacy)?;
        }
    }
    Ok(())
}

/// pip's per-user config: `$HOME/.config/pip/pip.conf` on macOS, where pip
/// ignores `XDG_CONFIG_HOME`; `$XDG_CONFIG_HOME/pip/pip.conf` elsewhere.
#[mvl::total]
fn pip_user_config(home: &Path, config_home: &Path) -> PathBuf {
    let base = if std::env::consts::OS == "macos" {
        home.join(".config")
    } else {
        config_home.to_path_buf()
    };
    base.join("pip").join("pip.conf")
}

/// Go's env file: `$GOENV`, or `go/env` in the user config directory, which
/// on macOS is `~/Library/Application Support` and ignores `XDG_CONFIG_HOME`.
/// None for `GOENV=off`, which tells go to read none.
#[mvl::total]
#[mvl::effect(Env)]
fn go_env_file(home: &Path, config_home: &Path) -> Option<PathBuf> {
    match std::env::var("GOENV").ok().filter(|v| !v.is_empty()) {
        Some(off) if off == "off" => None,
        Some(path) => Some(PathBuf::from(path)),
        None => {
            let base = if std::env::consts::OS == "macos" {
                home.join("Library").join("Application Support")
            } else {
                config_home.to_path_buf()
            };
            Some(base.join("go").join("env"))
        }
    }
}

/// What in the Go setup (the environment, and the env file as it is now)
/// lets modules go around sluis.
#[mvl::total]
#[mvl::effect(Env, Fs)]
fn go_bypasses(places: &Places) -> Vec<String> {
    let environment: Vec<(String, String)> =
        ["GOPRIVATE", "GONOPROXY", "GONOSUMDB", "GOSUMDB", "GOPROXY"]
            .iter()
            .filter_map(|name| std::env::var(name).ok().map(|v| (name.to_string(), v)))
            .collect();
    let mut warnings = setup::go_warnings(
        &environment,
        &places
            .go_env
            .as_deref()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .unwrap_or_default(),
    );
    if places.go_env.is_none() {
        warnings.push(
            "GOENV=off: go reads no env file, so setup cannot point it at sluis; set GOPROXY=http://127.0.0.1:<port>/go/<your sluis token> in the environment"
                .to_string(),
        );
    }
    warnings
}

/// Where sluis 0.1.0 wrote each target: it always used `$HOME`'s defaults,
/// and its undo logs don't name the file.
#[mvl::total]
fn legacy_path(name: &str, home: &Path) -> PathBuf {
    match name {
        "cargo-config" => home.join(".cargo").join("config.toml"),
        "cargo-credentials" => home.join(".cargo").join("credentials.toml"),
        // Added after 0.1.0, so their logs always name the file.
        "uv-config" => home.join(".config").join("uv").join("uv.toml"),
        "pip-config" => home.join(".config").join("pip").join("pip.conf"),
        _ => home.join(".npmrc"),
    }
}

/// One file `sluis setup` edited, as its undo log records it.
struct Recorded {
    path: PathBuf,
    existed: bool,
    edits: Vec<Edit>,
}

/// The undo log at `log_path`, if there is one. A log without a `path=`
/// line (sluis 0.1.0) is for `legacy`.
#[mvl::total]
#[mvl::effect(Fs)]
fn read_log(log_path: &Path, legacy: &Path) -> Result<Option<Recorded>, String> {
    let Some(log) = std::fs::read_to_string(log_path).ok() else {
        return Ok(None);
    };
    let (path, existed, edits) =
        parse_log(&log).ok_or_else(|| format!("corrupt undo log: {}", log_path.display()))?;
    Ok(Some(Recorded {
        path: path.unwrap_or_else(|| legacy.to_path_buf()),
        existed,
        edits,
    }))
}

/// Take a recorded set of edits back out of the file they were made in,
/// leaving it as it was before `sluis setup` (or gone, if setup created it).
#[mvl::total]
#[mvl::effect(Fs)]
fn revert(recorded: &Recorded) -> Result<(), String> {
    let mut content = read_or_empty(&recorded.path)?;
    for edit in recorded.edits.iter().rev() {
        content = match edit.table {
            Some(_) => setup::revert_toml_key(&content, edit),
            None => setup::revert_ini_key(&content, edit),
        };
    }
    if recorded.existed {
        write_file(&recorded.path, &content)
    } else if recorded.path.exists() {
        std::fs::remove_file(&recorded.path).map_err(|e| e.to_string())
    } else {
        Ok(())
    }
}

/// Configure one target. An earlier setup (possibly by an older sluis, in
/// another file) is taken back first, so the result is always today's
/// configuration in the file the tool reads, with the original backed up.
#[mvl::total]
#[mvl::effect(Console, Fs)]
fn apply_target(
    target: &Target,
    log_path: &Path,
    state_dir: &Path,
    legacy: &Path,
) -> Result<(), String> {
    if let Some(recorded) = read_log(log_path, legacy)? {
        revert(&recorded)?;
        std::fs::remove_file(log_path).map_err(|e| e.to_string())?;
        if recorded.path != target.path {
            println!(
                "sluis setup: {}: removed the earlier configuration from {}",
                target.name,
                recorded.path.display()
            );
        }
    }
    let existed = target.path.exists();
    let mut content = read_or_empty(&target.path)?;
    let mut edits = Vec::new();
    for (table, key, value) in &target.edits {
        let (new_content, edit) = match (table, target.ini) {
            (Some(t), true) => setup::set_section_key(&content, t, key, value),
            (Some(t), false) => setup::set_toml_key(&content, t, key, value),
            (None, _) => setup::set_ini_key(&content, key, value),
        };
        content = new_content;
        edits.push(edit);
    }
    if target.secret {
        write_secret_file(&target.path, &content)?;
    } else {
        write_file(&target.path, &content)?;
    }
    std::fs::create_dir_all(state_dir).map_err(|e| e.to_string())?;
    write_file(log_path, &serialize_log(&target.path, existed, &edits))?;
    println!("sluis setup: {} -> {}", target.name, target.path.display());
    Ok(())
}

/// Undo one target, in the file its log names: never a path recomputed from
/// today's environment, which may point somewhere setup never wrote.
#[mvl::total]
#[mvl::effect(Console, Fs)]
fn undo_target(name: &str, log_path: &Path, legacy: &Path) -> Result<(), String> {
    let Some(recorded) = read_log(log_path, legacy)? else {
        println!("sluis setup --undo: {name} was not configured");
        return Ok(());
    };
    revert(&recorded)?;
    std::fs::remove_file(log_path).map_err(|e| e.to_string())?;
    println!("sluis setup --undo: restored {}", recorded.path.display());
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

/// Write a file that will hold the token so that no other user can ever
/// read it: an existing file is made user-only before its content changes,
/// and a new one is created user-only (never written first and chmod-ed
/// after).
#[mvl::total]
#[mvl::effect(Fs)]
fn write_secret_file(path: &Path, content: &str) -> Result<(), String> {
    let describe = |e: std::io::Error| format!("cannot write {} user-only: {e}", path.display());
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if path.exists() {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(describe)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(describe)?;
    file.write_all(content.as_bytes()).map_err(describe)
}

#[mvl::total]
#[mvl::effect(Fs)]
fn write_file(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, content).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// The edited file's path, one line, then 7 lines per edit; see `parse_log`.
#[mvl::total]
fn serialize_log(path: &Path, existed: bool, edits: &[Edit]) -> String {
    let mut out = format!("path={}\n", path.display());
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

/// The inverse of `serialize_log`: the edited file's path (`None` in a
/// sluis 0.1.0 log, which starts at `existed=`), and its edits.
#[mvl::total]
fn parse_log(content: &str) -> Option<(Option<PathBuf>, bool, Vec<Edit>)> {
    let mut lines = content.lines().peekable();
    let path = lines
        .peek()
        .and_then(|l| l.strip_prefix("path="))
        .map(PathBuf::from);
    if path.is_some() {
        lines.next();
    }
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
    Some((path, existed, edits))
}
