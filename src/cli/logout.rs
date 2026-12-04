//! `sluis logout` (#371): forget this machine's enrollment. Deletes what
//! `sluis login` stored (the client key and certificate, the server's CA and
//! its snapshot key, and the enrollment record). It does not tell the server:
//! the server's control plane has no endpoint for that, and only an
//! administrator's `sluis admin revoke NAME` ends the certificate's life.

use super::layers::{client_files, fail};
use super::login::enrolled;
use sluis_core::fsutil::remove_if_present;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

const USAGE: &str = "usage: sluis logout [--port N]   (the port of the proxy that must not be running, default 7271)";

/// The proxy port from the arguments: `--port N`, or the default.
#[mvl::total]
fn port_of(args: &[String]) -> Result<u16, String> {
    match args {
        [] => Ok(7271),
        [flag, value] if flag == "--port" => value
            .parse()
            .map_err(|_| format!("`{value}` is not a port\n{USAGE}")),
        _ => Err(USAGE.to_string()),
    }
}

#[mvl::partial]
#[mvl::effect(Net)]
fn proxy_is_listening(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
}

/// Delete each file that exists; the ones that did are returned.
#[mvl::partial]
#[mvl::effect(Fs)]
fn remove_all(paths: Vec<PathBuf>) -> Result<Vec<PathBuf>, String> {
    let mut removed = Vec::new();
    for path in paths {
        let existed = path.exists();
        remove_if_present(&path).map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
        if existed {
            removed.push(path);
        }
    }
    Ok(removed)
}

/// Run `sluis logout`; `args` follow `logout`.
#[mvl::partial]
#[mvl::effect(Console, Env, Fs, Net)]
pub fn command(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let port = match port_of(args) {
        Ok(port) => port,
        Err(e) => return fail(&mut stderr, "sluis logout", &e, 2),
    };
    let files = match client_files(None, None, None) {
        Ok(files) => files,
        Err(e) => return fail(&mut stderr, "sluis logout", &e, 1),
    };
    if proxy_is_listening(port) {
        let why = format!(
            "a proxy is listening on port {port}: stop it first (brew services stop sluis)"
        );
        return fail(&mut stderr, "sluis logout", &why, 1);
    }
    let record = enrolled(&files);
    let mut paths = vec![
        files.key.clone(),
        files.cert.clone(),
        files.server_ca.clone(),
    ];
    if let Some((_, record_path)) = &record {
        paths.push(record_path.clone());
    }
    if let Some(state) = sluis_core::dirs::state_dir() {
        paths.push(state.join("server.pub"));
    }
    match remove_all(paths) {
        Ok(removed) if removed.is_empty() => {
            println!("not enrolled; nothing to remove");
            0
        }
        Ok(removed) => {
            for path in &removed {
                println!("removed {}", path.display());
            }
            if let Some((record, _)) = record {
                println!(
                    "the server still lists {} until an administrator runs `sluis admin revoke {}`",
                    record.name, record.name
                );
            }
            0
        }
        Err(e) => fail(&mut stderr, "sluis logout", &e, 1),
    }
}
