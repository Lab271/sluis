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
            // Go's settings are the developer's own: none of them reach a test.
            .env_remove("GOENV")
            .env_remove("GOPROXY")
            .env_remove("GOPRIVATE")
            .env_remove("GONOPROXY")
            .env_remove("GONOSUMDB")
            .env_remove("GOSUMDB")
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
    // own settings, with the fixed index path and no token (#496).
    let cargo = read(&cargo_home.join("config.toml")).unwrap_or_default();
    assert!(cargo.starts_with(own_cargo), "{cargo}");
    assert!(
        cargo.contains("sparse+http://127.0.0.1:7271/cargo/index/"),
        "{cargo}"
    );
    assert!(!cargo_home.join("credentials.toml").exists());
    let npmrc = read(&npm_userconfig).unwrap_or_default();
    assert!(
        npmrc.starts_with(own_npmrc) && npmrc.contains("registry=http://127.0.0.1:7271/npm/"),
        "{npmrc}"
    );
    assert!(!npmrc.contains("_authToken"), "{npmrc}");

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

/// The token `sluis setup` wrote before #496.
const OLD_TOKEN: &str = "5e11755e11755e11755e11755e11755e11755e11755e11755e11755e11755e11";

/// What `sluis setup` wrote before #496: the token in every setting, and the
/// undo logs that recorded it. Built with the same core edit functions the
/// earlier setup used, so a re-run and `--undo` see exactly what it left.
fn install_before_496(
    home: &Home,
    files: &[(&str, PathBuf)],
) -> Vec<(&'static str, PathBuf, bool)> {
    use sluis_core::setup::{set_ini_key, set_section_key, set_toml_key};
    let index = "sparse+http://127.0.0.1:7271/cargo/index/";
    let pypi = format!("http://__token__:{OLD_TOKEN}@127.0.0.1:7271/pypi/simple");
    let (cargo, e1) = set_toml_key(
        "[net]\nretry = 2\n",
        "source.crates-io",
        "replace-with",
        "sluis",
    );
    let (cargo, e2) = set_toml_key(&cargo, "source.sluis", "registry", index);
    let (cargo, e3) = set_toml_key(&cargo, "registries.sluis", "index", index);
    let (cargo, e4) = set_toml_key(
        &cargo,
        "registries.sluis",
        "credential-provider",
        "cargo:token",
    );
    let credentials = "[registries.other]\ntoken = \"keep-me\"\n";
    let (credentials_now, e5) = set_toml_key(credentials, "registries.sluis", "token", OLD_TOKEN);
    let (npmrc, e6) = set_ini_key("fund=false\n", "registry", "http://127.0.0.1:7271/npm/");
    let (npmrc, e7) = set_ini_key(&npmrc, "//127.0.0.1:7271/npm/:_authToken", OLD_TOKEN);
    let (uv, e8) = set_toml_key("", "", "index-url", &pypi);
    let (uv, e9) = set_toml_key(&uv, "", "python-downloads", "never");
    let pip = "[install]\ntimeout = 60\n";
    let (pip_now, e10) = set_section_key(pip, "global", "index-url", &pypi);
    let (pip_now, e11) = set_section_key(&pip_now, "global", "disable-pip-version-check", "true");
    let (go_env, e12) = set_ini_key(
        "",
        "GOPROXY",
        &format!("http://127.0.0.1:7271/go/{OLD_TOKEN}"),
    );

    let logs = home.path().join("state/sluis/setup");
    ok(std::fs::create_dir_all(&logs));
    let mut placed = Vec::new();
    for (name, edits, now, existed) in [
        ("cargo-config", vec![&e1, &e2, &e3, &e4], cargo, true),
        ("cargo-credentials", vec![&e5], credentials_now, true),
        ("npmrc", vec![&e6, &e7], npmrc, true),
        ("uv-config", vec![&e8, &e9], uv, false),
        ("pip-config", vec![&e10, &e11], pip_now, true),
        ("go-env", vec![&e12], go_env, false),
    ] {
        let (_, path) = files
            .iter()
            .find(|(placed, _)| *placed == name)
            .unwrap_or_else(|| unreachable!("no file for {name}"));
        if let Some(parent) = path.parent() {
            ok(std::fs::create_dir_all(parent));
        }
        ok(std::fs::write(path, now));
        let mut log = format!("path={}\nexisted={}\n", path.display(), i32::from(existed));
        for e in edits {
            log.push_str(&format!(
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
        ok(std::fs::write(logs.join(format!("{name}.edits")), log));
        placed.push((name, path.clone(), existed));
    }
    placed
}

#[test]
fn a_setup_from_before_496_loses_its_tokens_on_the_next_run() {
    let home = Home::new();
    let root = home.path();
    let env: Vec<(&'static str, PathBuf)> = vec![
        ("CARGO_HOME", root.join("cargo-home")),
        ("NPM_CONFIG_USERCONFIG", root.join("npmrc")),
        ("UV_CONFIG_FILE", root.join("uv.toml")),
        ("PIP_CONFIG_FILE", root.join("pip.conf")),
        ("GOENV", root.join("go.env")),
    ];
    let files: Vec<(&str, PathBuf)> = vec![
        ("cargo-config", root.join("cargo-home/config.toml")),
        (
            "cargo-credentials",
            root.join("cargo-home/credentials.toml"),
        ),
        ("npmrc", root.join("npmrc")),
        ("uv-config", root.join("uv.toml")),
        ("pip-config", root.join("pip.conf")),
        ("go-env", root.join("go.env")),
    ];
    let placed = install_before_496(&home, &files);
    assert_eq!(placed.len(), 6, "every earlier target was placed");
    let file = |name: &str| {
        placed
            .iter()
            .find(|(n, _, _)| *n == name)
            .map(|(_, p, _)| p.clone())
    };
    let read_or = |name: &str| file(name).and_then(|p| read(&p)).unwrap_or_default();
    // `config.toml` never held the token itself, only the lines that made
    // cargo send it.
    assert!(read_or("cargo-config").contains("registries.sluis"));
    for name in [
        "cargo-credentials",
        "npmrc",
        "uv-config",
        "pip-config",
        "go-env",
    ] {
        assert!(
            read_or(name).contains(OLD_TOKEN),
            "{name} starts with the token"
        );
    }

    // A re-run writes today's settings, and takes the token out of every
    // file the earlier setup put it in (#496).
    let setup = home.sluis_with(&["setup"], &env);
    assert!(setup.status.success(), "{setup:?}");
    for name in [
        "cargo-config",
        "cargo-credentials",
        "npmrc",
        "uv-config",
        "pip-config",
        "go-env",
    ] {
        let text = read_or(name);
        assert!(
            !text.contains(OLD_TOKEN),
            "{name} still holds the token:\n{text}"
        );
    }
    assert!(read_or("cargo-config").contains("sparse+http://127.0.0.1:7271/cargo/index/"));
    assert!(!read_or("cargo-config").contains("registries.sluis"));
    assert!(
        read_or("cargo-credentials") == "[registries.other]\ntoken = \"keep-me\"\n",
        "{}",
        read_or("cargo-credentials")
    );
    assert!(read_or("npmrc").contains("registry=http://127.0.0.1:7271/npm/"));
    assert!(read_or("uv-config").contains("index-url = \"http://127.0.0.1:7271/pypi/simple\""));
    assert!(read_or("go-env").contains("GOPROXY=http://127.0.0.1:7271/go"));
    // Setup no longer creates the token the proxy presents to a server.
    assert!(!root.join("data/sluis/token").exists());

    // `--undo` then restores every file byte for byte, the one that held
    // the token included, and removes the two the earlier setup created.
    let undo = home.sluis_with(&["setup", "--undo"], &env);
    assert!(undo.status.success(), "{undo:?}");
    assert_eq!(read_or("cargo-config"), "[net]\nretry = 2\n");
    assert_eq!(
        read_or("cargo-credentials"),
        "[registries.other]\ntoken = \"keep-me\"\n"
    );
    assert_eq!(read_or("npmrc"), "fund=false\n");
    assert_eq!(read_or("pip-config"), "[install]\ntimeout = 60\n");
    assert!(
        file("uv-config").is_some_and(|p| !p.exists()),
        "uv.toml was created by setup"
    );
    assert!(
        file("go-env").is_some_and(|p| !p.exists()),
        "go's env file was created by setup"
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

#[test]
fn undo_keeps_a_created_file_that_holds_settings_of_its_own() {
    let home = Home::new();
    let uv_toml = home.path().join(".config/uv/uv.toml");
    let setup = home.sluis(&["setup"]);
    assert!(setup.status.success(), "{setup:?}");
    assert!(read(&uv_toml).is_some(), "setup created uv's file");

    // The developer adds settings of their own to the file setup created.
    ok(std::fs::write(
        &uv_toml,
        "index-url = \"http://127.0.0.1:7271/pypi/simple\"\npython-downloads = \"never\"\nnative-tls = true\n",
    ));
    let undo = home.sluis(&["setup", "--undo"]);
    assert!(undo.status.success(), "{undo:?}");
    // sluis's edits are taken out; the developer's own setting stays.
    assert_eq!(read(&uv_toml).as_deref(), Some("native-tls = true\n"));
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
    // The proxy asks for no token (#496): the index URL is plain.
    let index = "http://127.0.0.1:7271/pypi/simple";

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

/// Where go reads its env file when `GOENV` says nothing.
fn default_go_env(home: &Home) -> PathBuf {
    if std::env::consts::OS == "macos" {
        home.path().join("Library/Application Support/go/env")
    } else {
        home.path().join(".config/go/env")
    }
}

#[test]
fn setup_points_go_at_sluis_without_direct_and_undo_restores_the_env_file() {
    let home = Home::new();
    let go_env = default_go_env(&home);
    ok(std::fs::create_dir_all(ok(go_env.parent().ok_or("parent"))));
    let original = "GOFLAGS=-mod=mod\nGOPROXY=https://proxy.example.com,direct\n";
    ok(std::fs::write(&go_env, original));

    let setup = home.sluis(&["setup", "--port", "7271"]);
    assert!(setup.status.success(), "{setup:?}");
    // The proxy asks for no token (#496): Go's path is plain.
    let env = read(&go_env).unwrap_or_default();
    assert!(env.contains("GOPROXY=http://127.0.0.1:7271/go\n"), "{env}");
    assert!(!env.contains("direct"), "{env}");
    assert!(env.contains("GOFLAGS=-mod=mod"), "{env}");
    assert!(!String::from_utf8_lossy(&setup.stdout).contains("warning"));

    let undo = home.sluis(&["setup", "--undo"]);
    assert!(undo.status.success(), "{undo:?}");
    assert_eq!(read(&go_env).as_deref(), Some(original));
}

#[test]
fn setup_makes_the_go_env_file_it_needs_and_undo_removes_it() {
    let home = Home::new();
    let go_env = home.path().join("elsewhere/go.env");
    let env = [("GOENV", go_env.clone())];
    let setup = home.sluis_with(&["setup"], &env);
    assert!(setup.status.success(), "{setup:?}");
    assert!(read(&go_env).is_some_and(|c| c.starts_with("GOPROXY=http://127.0.0.1:7271/go")));
    assert!(
        !default_go_env(&home).exists(),
        "GOENV names the file, not the default place"
    );
    let undo = home.sluis_with(&["setup", "--undo"], &env);
    assert!(undo.status.success(), "{undo:?}");
    assert!(!go_env.exists());
}

#[test]
fn setup_warns_about_what_lets_go_modules_around_sluis() {
    let home = Home::new();
    let go_env = home.path().join("go.env");
    ok(std::fs::write(&go_env, "GONOPROXY=internal.example\n"));
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(["setup"])
        .env("HOME", home.path())
        .env("XDG_STATE_HOME", home.path().join("state"))
        .env("XDG_DATA_HOME", home.path().join("data"))
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env_remove("UV_CONFIG_FILE")
        .env_remove("PIP_CONFIG_FILE")
        .env_remove("CARGO_HOME")
        .env_remove("NPM_CONFIG_USERCONFIG")
        .env_remove("npm_config_userconfig")
        .env("GOENV", &go_env)
        .env("GOPRIVATE", "corp.example")
        .env("GOSUMDB", "off")
        .env("GOPROXY", "https://other.example")
        .env_remove("GONOSUMDB")
        .env_remove("GONOPROXY")
        .output();
    let output = ok(output);
    assert!(output.status.success(), "{output:?}");
    let out = String::from_utf8_lossy(&output.stdout);
    for expected in [
        "GOPRIVATE is set (corp.example)",
        "GONOPROXY is set (internal.example)",
        "GOSUMDB is off",
        "GOPROXY is set in the environment",
    ] {
        assert!(out.contains(expected), "{expected}\n{out}");
    }
}

#[test]
fn goenv_off_is_warned_about_and_nothing_is_written_for_go() {
    let home = Home::new();
    let output = ok(std::process::Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(["setup"])
        .env("HOME", home.path())
        .env("XDG_STATE_HOME", home.path().join("state"))
        .env("XDG_DATA_HOME", home.path().join("data"))
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env_remove("UV_CONFIG_FILE")
        .env_remove("PIP_CONFIG_FILE")
        .env_remove("CARGO_HOME")
        .env_remove("NPM_CONFIG_USERCONFIG")
        .env_remove("npm_config_userconfig")
        .env("GOENV", "off")
        .output());
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("GOENV=off"));
    assert!(!default_go_env(&home).exists());
}

#[test]
fn setup_routes_the_git_dependencies_of_a_lockfile_and_undo_restores_the_file() {
    let home = Home::new();
    ok(std::fs::create_dir_all(home.path().join(".cargo")));
    let config = home.path().join(".cargo/config.toml");
    let original = "[registries.mine]\nindex = \"sparse+https://example.com\"\n";
    ok(std::fs::write(&config, original));
    let lock = home.path().join("Cargo.lock");
    ok(std::fs::write(
        &lock,
        "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"git+https://GitHub.com/Mvl-Lang/Mvl-Rust.git?rev=abc#0123\"\n\n[[package]]\nname = \"b\"\nversion = \"1.0.0\"\nsource = \"git+https://github.com/mvl-lang/mvl-rust#0123\"\n\n[[package]]\nname = \"c\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    ));
    let lock = lock.to_string_lossy().to_string();

    let setup = home.sluis(&["setup", "--lockfile", &lock]);
    assert!(setup.status.success(), "{setup:?}");
    let text = read(&config).unwrap_or_default();
    // Both spellings are one repository: one block, and no registry in it.
    assert_eq!(
        text.matches("replace-with = \"sluis-git-").count(),
        1,
        "{text}"
    );
    assert!(
        text.contains("git = \"https://github.com/mvl-lang/mvl-rust\""),
        "{text}"
    );
    assert!(
        text.contains("/git/") && text.contains("/github.com/mvl-lang/mvl-rust\""),
        "{text}"
    );

    let undo = home.sluis(&["setup", "--undo"]);
    assert!(undo.status.success(), "{undo:?}");
    assert_eq!(read(&config).as_deref(), Some(original));
}
