//! Local protection (E2-S6, #41; spec 001, Req 5): layer 3 wants the per-user
//! token, every layer refuses a foreign `Host`, and `sluis setup` configures
//! real cargo and npm with the token and takes it all back with `--undo`.

use crate::adversarial::{Dev, dev_against};
use crate::cache::write;
use crate::dev::{TEST_TOKEN, XdgSandbox, ok};
use crate::upstream_server::UpstreamServer;
use sluis_core::http::Limits;
use sluis_core::http::response::{Response, read_response};
use std::io::{BufReader, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const MS_INTEGRITY: &str = "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==";

/// A GET written by hand, so a test controls every header, `Host` included.
fn raw_get(port: u16, path: &str, host: &str, authorization: Option<&str>) -> Response {
    let mut stream = ok(TcpStream::connect(("127.0.0.1", port)));
    let auth = authorization.map_or(String::new(), |a| format!("Authorization: {a}\r\n"));
    ok(stream.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{auth}Connection: close\r\n\r\n")
            .as_bytes(),
    ));
    ok(read_response(
        &mut BufReader::new(stream),
        &Limits::standard(),
        false,
    ))
}

fn text(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).to_string()
}

/// The ports of layers 2 and 1, from `sluis dev`'s startup line
/// `  layers: 3 on :P, 2 on :Q, 1 on :R`, or from `sluis server`'s
/// `  server: 2 on http://127.0.0.1:Q, 1 on :R` when the layers are split.
fn inner_ports(dev: &Dev) -> Vec<u16> {
    let log = dev.log();
    let starting = |l: &&String, prefix: &str| l.trim_start().starts_with(prefix);
    let (line, skip) = match log.iter().find(|l| starting(l, "server:")) {
        Some(line) => (line, 0),
        None => match log.iter().find(|l| starting(l, "layers:")) {
            Some(line) => (line, 1),
            None => unreachable!("no layers line in:\n{}", log.join("\n")),
        },
    };
    line.split(':')
        .filter_map(|part| {
            part.split(|c: char| !c.is_ascii_digit())
                .next()?
                .parse()
                .ok()
        })
        .skip(skip)
        .collect()
}

#[test]
fn no_token_refused() {
    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("guard-token"));
    for (path, auth) in [
        ("/cargo/dl/cfg-if/1.0.0/download", None),
        ("/cargo/index/cf/g-/cfg-if", Some("not-the-token")),
        ("/npm/ms/-/ms-2.1.3.tgz", Some("Bearer not-the-token")),
    ] {
        let r = raw_get(dev.port, path, "127.0.0.1", auth);
        assert_eq!(r.status, 401, "{path}");
        assert!(text(&r).contains("sluis setup"), "{path}: {}", text(&r));
        assert!(
            !text(&r).contains(TEST_TOKEN),
            "a refusal never shows the token"
        );
    }
    assert_eq!(server.total_requests(), 0, "nothing was served or fetched");

    // cargo's config.json needs no token: it's how cargo learns it needs one.
    let config = raw_get(dev.port, "/cargo/index/config.json", "localhost:1234", None);
    assert_eq!(config.status, 200);
    assert!(
        text(&config).contains(r#""auth-required":true"#),
        "{}",
        text(&config)
    );

    // With the token, raw (cargo) or as a bearer token (npm), it's served.
    let bearer = format!("Bearer {TEST_TOKEN}");
    assert_eq!(
        raw_get(dev.port, "/npm/ms", "127.0.0.1", Some(&bearer)).status,
        200
    );
    assert_eq!(
        raw_get(
            dev.port,
            "/cargo/index/cf/g-/cfg-if",
            "127.0.0.1",
            Some(TEST_TOKEN)
        )
        .status,
        200
    );
}

#[test]
fn foreign_host_refused() {
    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("guard-host"));
    for host in [
        "attacker.example",
        "attacker.example:7271",
        "127.0.0.1.attacker.example",
        "192.168.1.10",
    ] {
        let r = raw_get(dev.port, "/npm/ms", host, Some(TEST_TOKEN));
        assert_eq!(r.status, 421, "Host: {host}");
    }
    // Layers 1 and 2 listen on loopback too: they refuse a rebinding page,
    // and a local process that found their port but has no token.
    let inner = inner_ports(&dev);
    assert_eq!(inner.len(), 2, "{inner:?}");
    for port in inner {
        assert_eq!(
            raw_get(port, "/npm/ms", "attacker.example", Some(TEST_TOKEN)).status,
            421,
            "layer on {port}"
        );
        assert_eq!(
            raw_get(port, "/npm/ms", "127.0.0.1", None).status,
            401,
            "layer on {port} without the token"
        );
        assert_eq!(
            raw_get(port, "/npm/ms", "127.0.0.1", Some("not-the-token")).status,
            401,
            "layer on {port} with a wrong token"
        );
        // With the token it gets past the guard (and on to the layer's own
        // protocol check, which this raw request doesn't satisfy).
        assert_ne!(
            raw_get(port, "/npm/ms", "127.0.0.1", Some(TEST_TOKEN)).status,
            401,
            "layer on {port} with the token"
        );
    }
    assert_eq!(server.total_requests(), 0);
}

/// Run a program with only `env` deciding where cargo and npm keep their
/// config: the developer's own CARGO_HOME and npm userconfig are removed
/// first, so no test ever touches them.
fn run(program: &str, args: &[&str], dir: &Path, env: &[(&str, PathBuf)]) -> Output {
    ok(Command::new(program)
        .args(args)
        .current_dir(dir)
        .env_remove("CARGO_HOME")
        .env_remove("NPM_CONFIG_USERCONFIG")
        .env_remove("npm_config_userconfig")
        .env_remove("CARGO_NET_OFFLINE")
        .envs(env.iter().map(|(k, v)| (*k, v.as_os_str())))
        .output())
}

fn succeeded(what: &str, out: &Output) {
    assert!(
        out.status.success(),
        "{what} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn mode(path: &Path) -> u32 {
    ok(std::fs::metadata(path)).permissions().mode() & 0o777
}

#[test]
fn sluis_setup_configures_real_cargo_and_npm_with_the_token() {
    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("guard-setup"));
    let root = dev.xdg.root.clone();
    let home = root.join("home");

    // A developer who keeps cargo and npm config outside $HOME's defaults
    // (XDG-style dotfiles): setup must write where the tools actually look.
    let cargo_home = root.join("cargo-home");
    let npmrc = root.join("npm").join("npmrc");
    let tool_env = vec![
        ("HOME", home.clone()),
        ("CARGO_HOME", cargo_home.clone()),
        ("NPM_CONFIG_USERCONFIG", npmrc.clone()),
    ];
    let sluis_env: Vec<(&str, PathBuf)> = [dev.xdg.env(), tool_env.clone()].concat();

    // Their existing configs, which --undo must restore exactly.
    let cargo_config = cargo_home.join("config.toml");
    let original_cargo = "[net]\nretry = 0\n";
    let original_npmrc = "fund=false\naudit=false\nfetch-retries=0\n";
    write(&cargo_config, original_cargo.as_bytes());
    write(&npmrc, original_npmrc.as_bytes());

    let setup = run(
        env!("CARGO_BIN_EXE_sluis"),
        &["setup", "--port", &dev.port.to_string()],
        &root,
        &sluis_env,
    );
    succeeded("sluis setup", &setup);
    for file in [cargo_home.join("credentials.toml"), npmrc.clone()] {
        assert_eq!(mode(&file), 0o600, "{file:?} holds the token");
    }

    // Real cargo and npm, configured only by sluis setup (no project config).
    let project = root.join("project");
    write(
        &project.join("Cargo.toml"),
        b"[package]\nname = \"e2-s6-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[workspace]\n\n[dependencies]\ncfg-if = \"=1.0.0\"\n",
    );
    write(&project.join("src/main.rs"), b"fn main() {}\n");
    write(
        &project.join("package.json"),
        br#"{"name":"e2-s6-demo","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3"}}"#,
    );
    write(
        &project.join("package-lock.json"),
        format!(
            r#"{{"name":"e2-s6-demo","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{{"":{{"name":"e2-s6-demo","version":"1.0.0","dependencies":{{"ms":"2.1.3"}}}},"node_modules/ms":{{"version":"2.1.3","resolved":"https://registry.npmjs.org/ms/-/ms-2.1.3.tgz","integrity":"{MS_INTEGRITY}"}}}}}}"#
        )
        .as_bytes(),
    );
    succeeded(
        "cargo build",
        &run("cargo", &["build"], &project, &tool_env),
    );
    let npm_env = [
        tool_env.clone(),
        vec![("npm_config_cache", root.join("npm-cache"))],
    ]
    .concat();
    succeeded("npm ci", &run("npm", &["ci"], &project, &npm_env));

    // Both went through sluis (not around it), and the token never shows up
    // in what sluis prints.
    let log = dev.log();
    for artifact in ["/cargo/dl/cfg-if/1.0.0/download", "/npm/ms/-/ms-2.1.3.tgz"] {
        assert!(
            log.iter().any(|l| l.contains(artifact)),
            "{artifact} didn't go through sluis:\n{}",
            log.join("\n")
        );
    }
    let printed = [
        log.join("\n"),
        String::from_utf8_lossy(&setup.stdout).to_string(),
        String::from_utf8_lossy(&setup.stderr).to_string(),
    ]
    .concat();
    assert!(!printed.contains(TEST_TOKEN), "the token was printed");

    // --undo restores both configs byte for byte, and removes what it created.
    let undo = run(
        env!("CARGO_BIN_EXE_sluis"),
        &["setup", "--undo"],
        &root,
        &sluis_env,
    );
    succeeded("sluis setup --undo", &undo);
    assert_eq!(ok(std::fs::read_to_string(&cargo_config)), original_cargo);
    assert_eq!(ok(std::fs::read_to_string(&npmrc)), original_npmrc);
    assert!(!cargo_home.join("credentials.toml").exists());
    assert!(
        !home.join(".cargo").exists() && !home.join(".npmrc").exists(),
        "nothing was written to $HOME's defaults"
    );
}

#[test]
fn the_token_sluis_creates_is_user_only() {
    let root = ok(std::env::temp_dir().canonicalize())
        .join(format!("sluis-guard-mode-{}", std::process::id()));
    ok(std::fs::create_dir_all(root.join("home")));
    let setup = run(
        env!("CARGO_BIN_EXE_sluis"),
        &["setup"],
        &root,
        &[
            ("HOME", root.join("home")),
            ("XDG_DATA_HOME", root.join("xdg-data")),
            ("XDG_STATE_HOME", root.join("xdg-state")),
        ],
    );
    succeeded("sluis setup", &setup);
    let token = root.join("xdg-data/sluis/token");
    assert_eq!(mode(&token), 0o600);
    assert_eq!(mode(&root.join("xdg-data/sluis")), 0o700);
    let value = ok(std::fs::read_to_string(&token));
    assert_eq!(value.len(), 64, "32 random bytes, as hex");
    assert!(!String::from_utf8_lossy(&setup.stdout).contains(&value));
    ok(std::fs::remove_dir_all(&root));
}
