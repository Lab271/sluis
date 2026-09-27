use std::process::Command;

fn sluis(args: &[&str]) -> std::process::Output {
    match Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(args)
        .output()
    {
        Ok(output) => output,
        Err(e) => unreachable!("cannot run the sluis binary: {e}"),
    }
}

#[test]
fn version_prints_the_workspace_version() {
    let out = sluis(&["--version"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout.trim(),
        format!("sluis {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn an_unknown_command_fails_with_usage() {
    let out = sluis(&["frobnicate"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown command `frobnicate`"));
}
