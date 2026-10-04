//! `sluis sbom check FILE` (E10 story 3, #215): send a CycloneDX or SPDX SBOM
//! to the sluis server's control plane and report, per component, whether it
//! came through sluis, its state, and the advisories that applied when it was
//! first fetched and now. Exit 0 when nothing fails, 1 when something does
//! (recalled, blocked, unknown to sluis, malware now), 2 when it couldn't run.

use super::layers::{fail, open_token};
use sluis_core::http::Limits;
use sluis_core::http::client::post_plain;
use sluis_core::protocol::{PROTOCOL_HEADER, PROTOCOL_VERSION};
use sluis_core::review;
use sluis_core::upstream::Origin;
use std::path::PathBuf;

const USAGE: &str =
    "usage: sluis sbom check FILE [--control http://127.0.0.1:7273] [--format text|json] [-q]";

/// What `sluis sbom check` was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Options {
    file: PathBuf,
    control: (String, u16),
    json: bool,
    quiet: bool,
}

/// Parse `sluis sbom` arguments.
#[mvl::total]
fn parse_args(args: &[String]) -> Result<Options, String> {
    let Some((command, rest)) = args.split_first() else {
        return Err(USAGE.to_string());
    };
    if command != "check" {
        return Err(USAGE.to_string());
    }
    let mut file = None;
    let mut control = ("127.0.0.1".to_string(), 7273);
    let mut json = false;
    let mut quiet = false;
    let mut awaiting: Option<&str> = None;
    for arg in rest {
        match (awaiting.take(), arg.as_str()) {
            (Some("--control"), value) => {
                let origin = Origin::parse(value).map_err(|e| format!("--control: {e}"))?;
                // The per-user token travels in the clear until E8 brings mTLS.
                let loopback = matches!(origin.host.as_str(), "127.0.0.1" | "localhost" | "::1");
                if [origin.tls, !loopback].contains(&true) {
                    return Err(format!(
                        "--control must be http:// on loopback until E8 brings mTLS: {value}"
                    ));
                }
                control = (origin.host, origin.port);
            }
            (Some(_), value) => {
                json = match value {
                    "json" => true,
                    "text" => false,
                    other => {
                        return Err(format!("unknown format `{other}`; expected text or json"));
                    }
                };
            }
            (None, flag @ ("--control" | "--format")) => awaiting = Some(flag),
            (None, "-q" | "--quiet") => quiet = true,
            (None, flag) if flag.starts_with('-') => {
                return Err(format!("unknown argument: {flag}"));
            }
            (None, path) => match file {
                None => file = Some(PathBuf::from(path)),
                Some(_) => return Err(USAGE.to_string()),
            },
        }
    }
    if let Some(flag) = awaiting {
        return Err(format!("{flag} needs a value"));
    }
    Ok(Options {
        file: file.ok_or_else(|| USAGE.to_string())?,
        control,
        json,
        quiet,
    })
}

/// Run `sluis sbom`. Returns the process exit code.
#[mvl::partial]
#[mvl::effect(Console, Fs, Net, Env)]
pub fn command(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let options = match parse_args(args) {
        Ok(options) => options,
        Err(e) => return fail(&mut stderr, "sluis sbom", &e, 2),
    };
    match run(&options) {
        Ok(code) => code,
        Err(e) => fail(&mut stderr, "sluis sbom", &e, 2),
    }
}

#[mvl::partial]
#[mvl::effect(Console, Fs, Net, Env)]
fn run(options: &Options) -> Result<i32, String> {
    let body = std::fs::read(&options.file)
        .map_err(|e| format!("cannot read {}: {e}", options.file.display()))?;
    let token = open_token()?;
    let headers = vec![
        ("Authorization".to_string(), token),
        (PROTOCOL_HEADER.to_string(), PROTOCOL_VERSION.to_string()),
        ("Content-Type".to_string(), "application/json".to_string()),
    ];
    let (host, port) = &options.control;
    let response = post_plain(
        host,
        *port,
        sluis_core::control::SBOM_PATH,
        &headers,
        &body,
        &Limits::control(),
    )
    .map_err(|e| {
        format!("cannot reach the sluis server's control plane on {host}:{port} (is sluis server running?): {e:?}")
    })?;
    let answer = sluis_core::json::parse(&response.body).ok();
    if response.status != 200 {
        let why = answer
            .as_ref()
            .and_then(|a| a.get("error"))
            .and_then(sluis_core::json::Value::as_str)
            .map_or_else(
                || format!("the server answered {}", response.status),
                str::to_string,
            );
        return Err(why);
    }
    let answer = answer.ok_or("the server's answer is not JSON")?;
    if options.json {
        println!("{}", answer.to_json());
    } else {
        print!("{}", review::text(&answer, options.quiet));
    }
    Ok(i32::from(review::failed(&answer)))
}
