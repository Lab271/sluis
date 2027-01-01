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

#[test]
fn help_prints_usage() {
    for arg in ["help", "--help", "-h"] {
        let out = sluis(&[arg]);
        assert!(out.status.success(), "{arg}");
        assert!(String::from_utf8_lossy(&out.stdout).contains("prefetch"));
    }
    assert!(sluis(&[]).status.success());
}

/// `sluis prefetch ARGS` with `HOME` and the XDG directories in an empty
/// directory of its own, so there's no token and no state.
fn prefetch(tag: &str, args: &[&str], setup: impl FnOnce(&std::path::Path)) -> (i32, String) {
    let root = std::env::temp_dir().join(format!("sluis-cli-{tag}-{}", std::process::id()));
    if std::fs::create_dir_all(&root).is_err() {
        unreachable!("cannot create {}", root.display());
    }
    setup(&root);
    let out = match Command::new(env!("CARGO_BIN_EXE_sluis"))
        .arg("prefetch")
        .args(args)
        .current_dir(&root)
        .env("HOME", &root)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_STATE_HOME", root.join("state"))
        .output()
    {
        Ok(out) => out,
        Err(e) => unreachable!("cannot run the sluis binary: {e}"),
    };
    match std::fs::remove_dir_all(&root) {
        Ok(()) | Err(_) => {}
    }
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn prefetch_refuses_bad_arguments() {
    for (args, message) in [
        (&["--bogus"][..], "unknown argument for prefetch: --bogus"),
        (&["a", "b"][..], "takes one project directory"),
        (&["--port"][..], "--port needs a value"),
        (&["--port", "nope"][..], "invalid port: nope"),
    ] {
        let (code, stderr) = prefetch("args", args, |_| {});
        assert_eq!(code, 2, "{args:?}");
        assert!(stderr.contains(message), "{args:?}: {stderr}");
    }
}

/// `sluis explain ARGS` with `HOME` and the XDG directories in an empty
/// directory of its own, so there is no state of the user's.
fn explain(tag: &str, args: &[&str]) -> (i32, String) {
    let root = std::env::temp_dir().join(format!("sluis-cli-{tag}-{}", std::process::id()));
    if std::fs::create_dir_all(&root).is_err() {
        unreachable!("cannot create {}", root.display());
    }
    let out = match Command::new(env!("CARGO_BIN_EXE_sluis"))
        .arg("explain")
        .args(args)
        .current_dir(&root)
        .env("HOME", &root)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .output()
    {
        Ok(out) => out,
        Err(e) => unreachable!("cannot run the sluis binary: {e}"),
    };
    match std::fs::remove_dir_all(&root) {
        Ok(()) | Err(_) => {}
    }
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

/// Over plain HTTP the token travels in the clear, so `--server` names
/// loopback or it is `https://` — the rule `sluis audit` has always had.
#[test]
fn explain_off_loopback_http_is_refused() {
    let (code, stderr) = explain(
        "explain-plain-off-loopback",
        &[
            "--server",
            "http://attacker.example:7272",
            "cargo",
            "cfg-if",
        ],
    );
    assert_eq!(code, 2);
    assert!(stderr.contains("http:// is for loopback"), "{stderr}");
}

#[test]
fn prefetch_explains_what_is_missing() {
    let (code, stderr) = prefetch("empty", &["nothing"], |root| {
        if std::fs::create_dir_all(root.join("nothing")).is_err() {
            unreachable!("cannot create the project directory");
        }
    });
    assert_eq!(code, 1);
    assert!(
        stderr.contains("no lockfile with registry packages"),
        "{stderr}"
    );

    // A lockfile with a registry package, but no proxy on the port: start
    // `sluis dev` first. The proxy asks for no token (#496). The port is
    // one nothing listens on, so the test does not depend on what else
    // runs on this machine.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .ok()
        .and_then(|listener| listener.local_addr().ok())
        .map(|addr| addr.port())
        .unwrap_or(7271);
    let lock = "version = 3\n\n[[package]]\nname = \"itoa\"\nversion = \"1.0.11\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"49f1f14873335454500d59611f1cf4a4b0f786f9ac11f4312a78e4cf2566695b\"\n";
    let (code, stderr) = prefetch(
        "no-proxy",
        &["--port", &closed.to_string(), "project"],
        |root| {
            let project = root.join("project");
            if std::fs::create_dir_all(&project).is_err()
                || std::fs::write(project.join("Cargo.lock"), lock).is_err()
            {
                unreachable!("cannot write the lockfile");
            }
        },
    );
    assert_eq!(code, 1);
    assert!(stderr.contains("isn't answering"), "{stderr}");

    // A lockfile that doesn't parse.
    let (code, stderr) = prefetch("broken", &["project"], |root| {
        let project = root.join("project");
        if std::fs::create_dir_all(&project).is_err()
            || std::fs::write(project.join("package-lock.json"), "{").is_err()
        {
            unreachable!("cannot write the lockfile");
        }
    });
    assert_eq!(code, 1);
    assert!(stderr.contains("package-lock.json"), "{stderr}");
}

#[test]
fn status_without_an_enrollment_says_so() {
    let home = std::env::temp_dir().join(format!("sluis-status-{}", std::process::id()));
    std::fs::create_dir_all(&home).ok();
    let out = match Command::new(env!("CARGO_BIN_EXE_sluis"))
        .arg("status")
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join("data"))
        .output()
    {
        Ok(output) => output,
        Err(e) => unreachable!("cannot run the sluis binary: {e}"),
    };
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("not enrolled"));
}

#[test]
fn renew_without_an_enrollment_says_so() {
    let home = std::env::temp_dir().join(format!("sluis-renew-{}", std::process::id()));
    std::fs::create_dir_all(&home).ok();
    let out = match Command::new(env!("CARGO_BIN_EXE_sluis"))
        .arg("renew")
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join("data"))
        .output()
    {
        Ok(output) => output,
        Err(e) => unreachable!("cannot run the sluis binary: {e}"),
    };
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not enrolled"));
}

#[test]
fn renew_takes_no_arguments() {
    assert_eq!(sluis(&["renew", "now"]).status.code(), Some(2));
}

/// With no `--server`, `sluis explain` asks the server this machine is
/// enrolled with — the same server `sluis proxy` starts against — so nobody
/// keeps an address or a policy around for it (#500).
#[test]
fn explain_with_no_server_asks_the_enrolled_one() {
    let root = std::env::temp_dir().join(format!("sluis-cli-explain-{}", std::process::id()));
    ok_or_die(&root);
    // An enrollment record naming a control plane on a port nothing answers:
    // the gate it implies (7272) is then asked, and the failure names it.
    let credentials = root.join("data/sluis");
    if std::fs::create_dir_all(&credentials).is_err() {
        unreachable!("cannot create {}", credentials.display());
    }
    if std::fs::write(
        credentials.join("enrolled.json"),
        format!(
            r#"{{"control":"http://127.0.0.1:{}","name":"ci","issued":0,"expires":9999999999,"attempt":0,"failure":""}}"#,
            7273
        ),
    ).is_err() {
        unreachable!("cannot write the enrollment record");
    }
    // The credential for a server over plain HTTP: the token the proxy
    // keeps (#496).
    if std::fs::write(
        credentials.join("token"),
        "5e11755e11755e11755e11755e11755e11755e11755e11755e11755e11755e11",
    )
    .is_err()
    {
        unreachable!("cannot write the token");
    }
    let out = match Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(["explain", "cfg-if"])
        .current_dir(&root)
        .env("HOME", &root)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .output()
    {
        Ok(out) => out,
        Err(e) => unreachable!("cannot run the sluis binary: {e}"),
    };
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(2), "{said}");
    assert!(
        said.contains("sluis server on 127.0.0.1:7272"),
        "the enrolled server's gate, not the local proxy: {said}"
    );
    if std::fs::remove_dir_all(&root).is_err() {}
}

fn ok_or_die(root: &std::path::Path) {
    if std::fs::create_dir_all(root).is_err() {
        unreachable!("cannot create {}", root.display());
    }
}
