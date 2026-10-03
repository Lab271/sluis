//! `sluis setup` / `--undo` (E1-S6): the real binary, against a temporary
//! `HOME` and temporary `XDG_*` directories (spec 001, Req 2, Req 13).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

/// A temporary directory removed when the test ends, pass or fail. No crate
/// dependency: a plain `std::env::temp_dir()` subdirectory named after the
/// process id and a per-process counter, so parallel tests never collide.
struct Home {
    dir: PathBuf,
}

impl Home {
    fn new() -> Home {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("sluis-setup-{}-{n}", std::process::id()));
        ok(std::fs::create_dir_all(&dir));
        Home { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }

    fn sluis(&self, args: &[&str]) -> std::process::Output {
        self.sluis_with(args, &[])
    }

    /// `sluis` with extra env, e.g. a `CARGO_HOME` inside this home.
    fn sluis_with(&self, args: &[&str], env: &[(&str, PathBuf)]) -> std::process::Output {
        let state = self.path().join("state");
        // The developer's own CARGO_HOME and npm userconfig must never be
        // touched by a test: without them, setup uses $HOME's defaults.
        ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
            .args(args)
            .env("HOME", self.path())
            .env("XDG_STATE_HOME", &state)
            .env("XDG_DATA_HOME", self.path().join("data"))
            // uv's and pip's config live under it: never the developer's.
            .env("XDG_CONFIG_HOME", self.path().join(".config"))
            .env_remove("UV_CONFIG_FILE")
            .env_remove("PIP_CONFIG_FILE")
            .env_remove("CARGO_HOME")
            .env_remove("NPM_CONFIG_USERCONFIG")
            .env_remove("npm_config_userconfig")
            .envs(env.iter().map(|(k, v)| (*k, v.as_os_str())))
            .output())
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.dir).is_err() {}
    }
}

fn read(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

#[test]
fn setup_and_undo_round_trip_byte_identical() {
    let home = Home::new();
    ok(std::fs::create_dir_all(home.path().join(".cargo")));
    let cargo_config = home.path().join(".cargo/config.toml");
    let npmrc = home.path().join(".npmrc");
    let original_cargo = "[registries.mine]\nindex = \"sparse+https://example.com\"\n";
    let original_npmrc = "always-auth=true\n";
    ok(std::fs::write(&cargo_config, original_cargo));
    ok(std::fs::write(&npmrc, original_npmrc));

    let setup = home.sluis(&["setup", "--port", "7271"]);
    assert!(setup.status.success(), "{:?}", setup);

    assert!(read(&cargo_config).is_some_and(|c| c.contains("[source.sluis]")));
    assert!(read(&npmrc).is_some_and(|c| c.contains("registry=http://127.0.0.1:7271/npm/")));

    let undo = home.sluis(&["setup", "--undo", "--port", "7271"]);
    assert!(undo.status.success(), "{:?}", undo);

    assert_eq!(read(&cargo_config).as_deref(), Some(original_cargo));
    assert_eq!(read(&npmrc).as_deref(), Some(original_npmrc));
}

#[test]
fn setup_creates_files_that_did_not_exist_and_undo_removes_them() {
    let home = Home::new();

    let setup = home.sluis(&["setup"]);
    assert!(setup.status.success(), "{:?}", setup);
    assert!(home.path().join(".cargo/config.toml").exists());
    assert!(home.path().join(".npmrc").exists());

    let undo = home.sluis(&["setup", "--undo"]);
    assert!(undo.status.success(), "{:?}", undo);
    assert!(!home.path().join(".cargo/config.toml").exists());
    assert!(!home.path().join(".npmrc").exists());
}

#[test]
fn running_setup_twice_does_not_stack_or_lose_the_backup() {
    let home = Home::new();
    ok(std::fs::create_dir_all(home.path().join(".cargo")));
    let cargo_config = home.path().join(".cargo/config.toml");
    let original = "[registries.mine]\nindex = \"sparse+https://example.com\"\n";
    ok(std::fs::write(&cargo_config, original));

    assert!(home.sluis(&["setup"]).status.success());
    let after_first = read(&cargo_config);
    assert!(home.sluis(&["setup"]).status.success());
    let after_second = read(&cargo_config);
    assert_eq!(
        after_first, after_second,
        "a second setup must not stack changes"
    );

    assert!(home.sluis(&["setup", "--undo"]).status.success());
    assert_eq!(
        read(&cargo_config).as_deref(),
        Some(original),
        "the original backup must survive the repeated setup"
    );
}

#[test]
fn every_file_sluis_creates_lies_under_the_xdg_directories() {
    let home = Home::new();
    assert!(home.sluis(&["setup"]).status.success());

    let state = home.path().join("state");
    assert!(state.join("sluis/setup/cargo-config.edits").exists());
    assert!(state.join("sluis/setup/npmrc.edits").exists());
}

/// A test that runs `sluis setup` with nothing but the sandbox's env must not
/// reach the developer's cargo or npm config, even when the shell names them
/// (`CARGO_HOME`, `NPM_CONFIG_USERCONFIG`): a helper that didn't remove them
/// once rewrote both on a developer's machine.
#[test]
fn setup_with_the_sandbox_env_alone_leaves_the_developers_config_alone() {
    let xdg = crate::dev::XdgSandbox::without_advisories("setup-sandbox-env");
    let developer = Home::new();
    let cargo_home = developer.path().join("cargo");
    let npmrc = developer.path().join("npmrc");
    let output = ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
        .arg("setup")
        .env("CARGO_HOME", &cargo_home)
        .env("NPM_CONFIG_USERCONFIG", &npmrc)
        .env("npm_config_userconfig", &npmrc)
        .envs(xdg.env())
        .output());
    assert!(output.status.success(), "setup failed: {output:?}");

    assert!(
        !cargo_home.exists(),
        "setup wrote the developer's CARGO_HOME"
    );
    assert!(read(&npmrc).is_none(), "setup wrote the developer's npmrc");
    let home = xdg.root.join("home");
    assert!(home.join(".cargo/config.toml").exists());
    assert!(home.join(".npmrc").exists());
}

/// What sluis 0.1.0 left behind: its edits in `$HOME`'s defaults, and undo
/// logs in its own format (no `path=` line). Built with the same core edit
/// functions 0.1.0 used, so the file contents match byte for byte.
fn install_0_1_0(home: &Home, original_npmrc: &str) {
    use sluis_core::setup::{Edit, set_ini_key, set_toml_key};
    let log = |existed: bool, edits: &[Edit]| {
        let mut out = format!("existed={}\n", i32::from(existed));
        for e in edits {
            out.push_str(&format!(
                "table_present={}\ntable={}\ncreated_table={}\nkey={}\ntrailing={}\nprevious_present={}\nprevious={}\n",
                i32::from(e.table.is_some()),
                e.table.clone().unwrap_or_default(),
                i32::from(e.created_table),
                e.key,
                i32::from(e.had_trailing_newline),
                i32::from(e.previous.is_some()),
                e.previous.clone().unwrap_or_default()
            ));
        }
        out
    };
    let (cargo, e1) = set_toml_key("", "source.crates-io", "replace-with", "sluis");
    let (cargo, e2) = set_toml_key(
        &cargo,
        "source.sluis",
        "registry",
        "sparse+http://127.0.0.1:7271/cargo/",
    );
    let (npmrc, e3) = set_ini_key(original_npmrc, "registry", "http://127.0.0.1:7271/npm/");
    ok(std::fs::create_dir_all(home.path().join(".cargo")));
    ok(std::fs::write(
        home.path().join(".cargo/config.toml"),
        cargo,
    ));
    ok(std::fs::write(home.path().join(".npmrc"), npmrc));
    let logs = home.path().join("state/sluis/setup");
    ok(std::fs::create_dir_all(&logs));
    ok(std::fs::write(
        logs.join("cargo-config.edits"),
        log(false, &[e1, e2]),
    ));
    ok(std::fs::write(logs.join("npmrc.edits"), log(true, &[e3])));
}

#[test]
fn a_0_1_0_setup_is_upgraded_to_where_the_tools_now_read() {
    let home = Home::new();
    install_0_1_0(&home, "fund=false\n");
    // Since then, the developer moved their tool config (XDG-style), and it
    // holds their own settings.
    let cargo_home = home.path().join("cargo-home");
    let npm_userconfig = home.path().join("npm").join("npmrc");
    ok(std::fs::create_dir_all(&cargo_home));
    ok(std::fs::create_dir_all(
        npm_userconfig.parent().unwrap_or(home.path()),
    ));
    let own_cargo = "[net]\nretry = 2\n";
    let own_npmrc = "audit=false\n";
    ok(std::fs::write(cargo_home.join("config.toml"), own_cargo));
    ok(std::fs::write(&npm_userconfig, own_npmrc));
    let env = [
        ("CARGO_HOME", cargo_home.clone()),
        ("NPM_CONFIG_USERCONFIG", npm_userconfig.clone()),
    ];

    let setup = home.sluis_with(&["setup"], &env);
    assert!(setup.status.success(), "{setup:?}");

    // 0.1.0's edits are gone from $HOME: the file it created is removed, the
    // one it edited is back to what it was.
    assert!(!home.path().join(".cargo/config.toml").exists());
    assert_eq!(
        read(&home.path().join(".npmrc")).as_deref(),
        Some("fund=false\n")
    );
    // Today's configuration is where the tools read, next to the developer's
    // own settings, with the fixed index path and the token.
    let cargo = read(&cargo_home.join("config.toml")).unwrap_or_default();
    assert!(cargo.starts_with(own_cargo), "{cargo}");
    assert!(
        cargo.contains("sparse+http://127.0.0.1:7271/cargo/index/"),
        "{cargo}"
    );
    assert!(cargo_home.join("credentials.toml").exists());
    let npmrc = read(&npm_userconfig).unwrap_or_default();
    assert!(
        npmrc.starts_with(own_npmrc) && npmrc.contains(":_authToken="),
        "{npmrc}"
    );

    // Undo restores exactly the developer's own files.
    let undo = home.sluis_with(&["setup", "--undo"], &env);
    assert!(undo.status.success(), "{undo:?}");
    assert_eq!(
        read(&cargo_home.join("config.toml")).as_deref(),
        Some(own_cargo)
    );
    assert_eq!(read(&npm_userconfig).as_deref(), Some(own_npmrc));
    assert!(!cargo_home.join("credentials.toml").exists());
    assert_eq!(
        read(&home.path().join(".npmrc")).as_deref(),
        Some("fund=false\n")
    );
}

#[test]
fn undo_reverts_the_file_setup_edited_not_the_one_the_environment_names_now() {
    let home = Home::new();
    let first = home.path().join("cargo-a");
    let second = home.path().join("cargo-b");
    ok(std::fs::create_dir_all(&second));
    let own = "[build]\njobs = 4\n";
    ok(std::fs::write(second.join("config.toml"), own));

    let setup = home.sluis_with(&["setup"], &[("CARGO_HOME", first.clone())]);
    assert!(setup.status.success(), "{setup:?}");
    assert!(first.join("config.toml").exists());

    // CARGO_HOME changes before the undo: the file in `second` was never
    // edited, and must not be touched, let alone deleted.
    let undo = home.sluis_with(&["setup", "--undo"], &[("CARGO_HOME", second.clone())]);
    assert!(undo.status.success(), "{undo:?}");
    assert_eq!(read(&second.join("config.toml")).as_deref(), Some(own));
    assert!(
        !first.join("config.toml").exists(),
        "the file setup created is gone"
    );
}

// == uv and pip (E5-S7, #123) ===============================================

fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    ok(std::fs::metadata(path)).permissions().mode() & 0o777
}

#[test]
fn setup_points_uv_and_pip_at_sluis_and_undo_restores_them_byte_for_byte() {
    let home = Home::new();
    let uv_toml = home.path().join(".config/uv/uv.toml");
    let pip_conf = home.path().join(".config/pip/pip.conf");
    ok(std::fs::create_dir_all(home.path().join(".config/pip")));
    let original_pip = "[global]\ntimeout = 60\n\n[install]\nuser = true\n";
    ok(std::fs::write(&pip_conf, original_pip));

    let setup = home.sluis(&["setup"]);
    assert!(setup.status.success(), "{setup:?}");
    let token = ok(std::fs::read_to_string(
        home.path().join("data/sluis/token"),
    ));
    let index = format!(
        "http://__token__:{}@127.0.0.1:7271/pypi/simple",
        token.trim()
    );

    let uv = read(&uv_toml).unwrap_or_default();
    assert!(uv.contains(&format!("index-url = \"{index}\"")), "{uv}");
    assert!(uv.contains("python-downloads = \"never\""), "{uv}");
    let pip = read(&pip_conf).unwrap_or_default();
    assert!(pip.contains(&format!("index-url = {index}\n")), "{pip}");
    assert!(pip.contains("disable-pip-version-check = true"), "{pip}");
    assert!(
        pip.contains("timeout = 60") && pip.contains("[install]"),
        "{pip}"
    );
    // Both hold the token.
    assert_eq!(mode(&uv_toml), 0o600);
    assert_eq!(mode(&pip_conf), 0o600);
    assert!(!String::from_utf8_lossy(&setup.stdout).contains(token.trim()));

    let undo = home.sluis(&["setup", "--undo"]);
    assert!(undo.status.success(), "{undo:?}");
    assert!(!uv_toml.exists(), "setup created it, undo removes it");
    assert_eq!(read(&pip_conf).as_deref(), Some(original_pip));
}

#[test]
fn a_port_other_than_the_default_warns_that_uv_lock_records_it() {
    let home = Home::new();
    let setup = home.sluis(&["setup", "--port", "7300"]);
    assert!(setup.status.success(), "{setup:?}");
    let out = String::from_utf8_lossy(&setup.stdout);
    assert!(
        out.contains("warning: port 7300") && out.contains("uv.lock"),
        "{out}"
    );
    let default = home.sluis(&["setup"]);
    assert!(!String::from_utf8_lossy(&default.stdout).contains("warning"));
}
