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
        let state = self.path().join("state");
        // The developer's own CARGO_HOME and npm userconfig must never be
        // touched by a test: without them, setup uses $HOME's defaults.
        ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
            .args(args)
            .env("HOME", self.path())
            .env("XDG_STATE_HOME", &state)
            .env("XDG_DATA_HOME", self.path().join("data"))
            .env_remove("CARGO_HOME")
            .env_remove("NPM_CONFIG_USERCONFIG")
            .env_remove("npm_config_userconfig")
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
