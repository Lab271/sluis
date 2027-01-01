//! Local protection (#41, #496; spec 001, Req 5): the proxy wants no token
//! from any program, every layer refuses a foreign `Host`, the server's own
//! listeners on loopback still want the token, and `sluis setup` configures
//! real cargo and npm with no token and takes it all back with `--undo`.

use crate::dev::{TEST_TOKEN, XdgSandbox, ok, sluis_dev, spawn_dev};
use crate::harness::{
    Dev, MS_INTEGRITY, body, cargo_toml, dev_against, ms_lock, run, succeeded, write,
};
use crate::upstream_server::UpstreamServer;
use sluis_core::http::Limits;
use sluis_core::http::response::{Response, read_response};
use std::io::{BufReader, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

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

/// The ports of layers 2 and 1, from the `gate:` and `upstream:` lines that
/// `sluis dev` and `sluis server` print at startup.
fn inner_ports(dev: &Dev) -> Vec<u16> {
    let log = dev.log();
    ["gate:", "upstream:"]
        .iter()
        .map(|label| {
            log.iter()
                .find_map(|line| crate::dev::announced_port(line, label))
                .unwrap_or_else(|| unreachable!("no {label} line in:\n{}", log.join("\n")))
        })
        .collect()
}

#[test]
fn no_token_needed() {
    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("guard-token"));
    // Any local program is served, with no `Authorization` at all (#496).
    for path in [
        "/cargo/index/cf/g-/cfg-if",
        "/cargo/dl/cfg-if/1.0.0/download",
        "/npm/ms",
        "/npm/ms/-/ms-2.1.3.tgz",
    ] {
        let r = raw_get(dev.port, path, "127.0.0.1", None);
        assert_eq!(r.status, 200, "{path}: {}", body(&r));
    }
    // A token a program still sends (settings written before #496) changes
    // nothing: a wrong one is not refused either.
    for auth in [Some("not-the-token"), Some(TEST_TOKEN)] {
        assert_eq!(
            raw_get(dev.port, "/npm/ms", "127.0.0.1", auth).status,
            200,
            "{auth:?}"
        );
    }

    // Two `Host` headers are refused with 400 on their own test below.

    // cargo's config.json asks for no token.
    let config = raw_get(dev.port, "/cargo/index/config.json", "localhost:1234", None);
    assert_eq!(config.status, 200);
    assert!(
        !body(&config).contains("auth-required"),
        "{}",
        body(&config)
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
        let r = raw_get(dev.port, "/npm/ms", host, None);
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

#[test]
fn a_request_with_two_host_headers_is_refused() {
    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("guard-two-hosts"));
    // Which host the client meant is not knowable (RFC 9112), so 400, even
    // with loopback first.
    let mut stream = ok(TcpStream::connect(("127.0.0.1", dev.port)));
    ok(stream.write_all(
        b"GET /npm/ms HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: attacker.example\r\nConnection: close\r\n\r\n",
    ));
    let r = ok(read_response(
        &mut BufReader::new(stream),
        &Limits::standard(),
        false,
    ));
    assert_eq!(r.status, 400, "{}", body(&r));
    assert_eq!(server.total_requests(), 0);
}

fn mode(path: &Path) -> u32 {
    ok(std::fs::metadata(path)).permissions().mode() & 0o777
}

#[test]
fn sluis_setup_configures_real_cargo_and_npm_with_no_token() {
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
        // npm, and sluis setup, read the lower-case name first.
        ("npm_config_userconfig", npmrc.clone()),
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
    // No setting holds a token any more (#496).
    assert!(!cargo_home.join("credentials.toml").exists());
    assert!(!ok(std::fs::read_to_string(&cargo_config)).contains("registries.sluis"));
    assert!(!ok(std::fs::read_to_string(&npmrc)).contains("_authToken"));

    // Real cargo and npm, configured only by sluis setup (no project config).
    let project = root.join("project");
    write(
        &project.join("Cargo.toml"),
        &cargo_toml("e2-s6-demo", "cfg-if = \"=1.0.0\""),
    );
    write(&project.join("src/main.rs"), b"fn main() {}\n");
    write(
        &project.join("package.json"),
        br#"{"name":"e2-s6-demo","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3"}}"#,
    );
    write(
        &project.join("package-lock.json"),
        ms_lock("e2-s6-demo", MS_INTEGRITY).as_bytes(),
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

    // Both went through sluis, not around it.
    let log = dev.log();
    for artifact in ["/cargo/dl/cfg-if/1.0.0/download", "/npm/ms/-/ms-2.1.3.tgz"] {
        assert!(
            log.iter().any(|l| l.contains(artifact)),
            "{artifact} didn't go through sluis:\n{}",
            log.join("\n")
        );
    }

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
    // `sluis proxy` and `sluis dev` keep the token the proxy presents to a
    // server over plain HTTP; `sluis setup` no longer creates one (#496).
    let mut command = sluis_dev(&["--offline"]);
    command.env("HOME", root.join("home"));
    command.env("XDG_DATA_HOME", root.join("xdg-data"));
    command.env("XDG_STATE_HOME", root.join("xdg-state"));
    let dev = spawn_dev(command);
    let token = root.join("xdg-data/sluis/token");
    assert_eq!(mode(&token), 0o600);
    assert_eq!(mode(&root.join("xdg-data/sluis")), 0o700);
    let value = ok(std::fs::read_to_string(&token));
    assert_eq!(value.len(), 64, "32 random bytes, as hex");
    let printed = dev
        .log
        .lock()
        .map(|lines| lines.join("\n"))
        .unwrap_or_default();
    assert!(!printed.contains(&value));
    ok(std::fs::remove_dir_all(&root));
}
