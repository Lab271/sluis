//! The artifact record (E3-S6, #53) and re-verification (E3-S7, #54): a signed
//! CycloneDX sidecar next to every stored artifact, rewritten and signed again
//! at every change, and trusted only if it verifies.

use crate::dev::{XdgSandbox, control_port, ok, spawn_proxy, spawn_server};
use crate::harness::{body, get};
use crate::split::upstream_args;
use crate::upstream_server::{CARGO_CRATE, NPM_TARBALL, UpstreamServer, fixture};
use sluis_core::hash::Sha256;
use sluis_core::json::{self, Value};
use sluis_core::record::{Record, State};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

pub(crate) const CRATE: &str = "/cargo/dl/cfg-if/1.0.0/download";
pub(crate) const TARBALL: &str = "/npm/ms/-/ms-2.1.3.tgz";
pub(crate) const CRATE_PURL: &str = "pkg:cargo/cfg-if@1.0.0";
pub(crate) const TARBALL_PURL: &str = "pkg:npm/ms@2.1.3";

/// The server's retained data in a sandbox.
pub(crate) fn data(xdg: &XdgSandbox) -> PathBuf {
    xdg.root.join("xdg-data/sluis")
}

/// Every `*.cdx.json` under the server's store.
pub(crate) fn sidecars(xdg: &XdgSandbox) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut dirs = vec![data(xdg).join("store")];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.to_string_lossy().ends_with(".cdx.json") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

pub(crate) fn public_key(xdg: &XdgSandbox) -> String {
    ok(fs::read_to_string(data(xdg).join("keys/server.pub")))
        .trim()
        .to_string()
}

/// The verified record of a sidecar, or a test failure.
pub(crate) fn read_record(xdg: &XdgSandbox, path: &Path) -> Record {
    let text = ok(fs::read_to_string(path));
    match Record::from_signed_json(&text, &public_key(xdg)) {
        Ok(record) => record,
        Err(e) => unreachable!("{} doesn't verify: {e:?}", path.display()),
    }
}

/// The record for `purl`, verified.
pub(crate) fn record_of(xdg: &XdgSandbox, purl: &str) -> Record {
    for path in sidecars(xdg) {
        let record = read_record(xdg, &path);
        if record.purl() == purl {
            return record;
        }
    }
    unreachable!("no record for {purl} among {:?}", sidecars(xdg))
}

/// Every event of the log table `name` under a sandbox's state directory,
/// oldest first, read as another process does (ADR-0023): no lock taken,
/// the rows still in the write-ahead log included.
pub(crate) fn log_events(root: &std::path::Path, name: &str) -> Vec<Value> {
    ok(sluis_core::logs::read(
        &root.join("xdg-state/sluis/log"),
        name,
        0,
    ))
}

/// Every event of the `decisions` table.
pub(crate) fn decisions(xdg: &XdgSandbox) -> Vec<Value> {
    log_events(&xdg.root, "decisions")
}

pub(crate) fn field(line: &Value, name: &str) -> String {
    line.get(name)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

/// Run `sluis <args>` in a sandbox and collect its output.
pub(crate) fn sluis(xdg: &XdgSandbox, args: &[&str]) -> Output {
    ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(args)
        .envs(xdg.env())
        .output())
}

pub(crate) fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// A server and a fresh proxy in front of it.
pub(crate) struct Stack {
    pub(crate) upstream: UpstreamServer,
    pub(crate) xdg: XdgSandbox,
    pub(crate) server: crate::dev::Spawned,
    tag: String,
}

impl Stack {
    pub(crate) fn start(tag: &str) -> Stack {
        Stack::start_with(tag, &[])
    }

    /// [`Stack::start`] with extra `sluis server` arguments, such as `--policy`.
    pub(crate) fn start_with(tag: &str, extra: &[String]) -> Stack {
        let upstream = UpstreamServer::start();
        let xdg = XdgSandbox::new(&format!("{tag}-server"));
        let mut args = upstream_args(&upstream);
        args.extend_from_slice(extra);
        let server = spawn_server(&xdg, &args);
        Stack {
            upstream,
            xdg,
            server,
            tag: tag.to_string(),
        }
    }

    /// A proxy with an empty cache of its own, so it asks the server.
    pub(crate) fn proxy(&self, n: usize) -> crate::dev::Spawned {
        spawn_proxy(
            &XdgSandbox::new(&format!("{}-proxy{n}", self.tag)),
            self.server.port,
            &[],
        )
    }

    /// Stop the server and start it again on the same directories.
    pub(crate) fn restart(self) -> Stack {
        self.restart_with(&[])
    }

    /// [`Stack::restart`] with extra `sluis server` arguments.
    pub(crate) fn restart_with(self, extra: &[String]) -> Stack {
        let Stack {
            upstream,
            xdg,
            server,
            tag,
        } = self;
        drop(server);
        let mut args = upstream_args(&upstream);
        args.extend_from_slice(extra);
        let server = spawn_server(&xdg, &args);
        Stack {
            upstream,
            xdg,
            server,
            tag,
        }
    }
}

#[test]
fn sidecar_for_every_stored_artifact() {
    let stack = Stack::start("record-every");
    let proxy = stack.proxy(0);
    for path in [CRATE, TARBALL] {
        assert_eq!(get(proxy.port, path).status, 200, "{path}");
    }

    // Every artifact blob the mirror keeps has a sidecar beside it...
    let mut checked = 0;
    for kind in ["mirror"] {
        for registry in fs::read_dir(data(&stack.xdg).join(kind))
            .into_iter()
            .flatten()
            .flatten()
        {
            for pointer in fs::read_dir(registry.path())
                .into_iter()
                .flatten()
                .flatten()
            {
                let doc = ok(json::parse(&ok(fs::read(pointer.path()))));
                let digest = field(&doc, "sha256");
                let blob = data(&stack.xdg)
                    .join("store/sha256")
                    .join(&digest[..2])
                    .join(&digest);
                let sidecar = PathBuf::from(format!("{}.cdx.json", blob.display()));
                assert!(sidecar.exists(), "no sidecar for {}", blob.display());
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 2);

    // ...that verifies against the server's public key, and is CycloneDX.
    let files = sidecars(&stack.xdg);
    assert_eq!(files.len(), 2, "{files:?}");
    for path in &files {
        let text = ok(fs::read_to_string(path));
        let record = read_record(&stack.xdg, path);
        assert_eq!(record.state, State::Released);
        let doc = ok(json::parse(text.as_bytes()));
        assert_eq!(field(&doc, "bomFormat"), "CycloneDX");
        assert_eq!(field(&doc, "specVersion"), "1.6");
        assert!(field(&doc, "serialNumber").starts_with("urn:uuid:"));
        let sluis_sha = record
            .sluis_sha256
            .clone()
            .unwrap_or_else(|| unreachable!("no hash"));
        assert!(
            path.to_string_lossy()
                .contains(&format!("{}.cdx.json", sluis_sha.hex())),
            "the sidecar is named for its blob's hash"
        );
    }
    let crate_record = record_of(&stack.xdg, CRATE_PURL);
    assert_eq!(
        crate_record.sluis_sha256,
        Some(Sha256::of(fixture(CARGO_CRATE)))
    );
    assert_eq!(
        crate_record.published_at,
        Some(1_602_009_852),
        "the pubtime from the index"
    );
    assert!(
        crate_record
            .upstream_url
            .ends_with("/crates/cfg-if/cfg-if-1.0.0.crate")
    );
    let tarball_record = record_of(&stack.xdg, TARBALL_PURL);
    assert_eq!(
        tarball_record.sluis_sha256,
        Some(Sha256::of(fixture(NPM_TARBALL)))
    );
    assert_eq!(
        tarball_record.published_at,
        Some(1_607_435_675),
        "the time from the packument"
    );
    assert_eq!(tarball_record.first_seen, tarball_record.state_at);
}

#[test]
fn a_state_change_rewrites_the_sidecar_and_logs_it() {
    let stack = Stack::start("record-recall");
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, CRATE).status, 200);
    let path = sidecars(&stack.xdg).remove(0);
    let released = ok(fs::read_to_string(&path));

    let out = sluis(
        &stack.xdg,
        &[
            "server",
            "recall",
            CRATE_PURL,
            "--reason",
            "malware advisory",
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    let recalled = ok(fs::read_to_string(&path));
    assert_ne!(released, recalled);
    let record = read_record(&stack.xdg, &path);
    assert_eq!((record.state, record.revision), (State::Recalled, 2));
    assert_eq!(record.reason, "malware advisory");

    let lines = decisions(&stack.xdg);
    let states: Vec<(String, String, String)> = lines
        .iter()
        .filter(|l| field(l, "event") == "state")
        .map(|l| (field(l, "from"), field(l, "to"), field(l, "purl")))
        .collect();
    assert_eq!(
        states,
        [
            (
                "none".to_string(),
                "released".to_string(),
                CRATE_PURL.to_string()
            ),
            (
                "released".to_string(),
                "recalled".to_string(),
                CRATE_PURL.to_string()
            ),
        ]
    );
}

#[test]
fn a_tampered_sidecar_is_not_served() {
    let stack = Stack::start("record-tamper");
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, CRATE).status, 200);
    let path = sidecars(&stack.xdg).remove(0);

    // The state is edited by hand while the server runs: the signature no
    // longer matches, so the artifact is held, whatever the file now says.
    let edited = ok(fs::read_to_string(&path)).replace("integrity checked", "trust me");
    ok(fs::write(&path, edited));
    let other = stack.proxy(1);
    let r = get(other.port, CRATE);
    assert_eq!(r.status, 403, "{}", body(&r));
    assert!(body(&r).contains("can't be trusted"), "{}", body(&r));
    assert_eq!(stack.upstream.requests(CARGO_CRATE), 1);
}

#[test]
fn an_unsigned_sidecar_at_startup_is_an_incident_and_the_artifact_stays_held() {
    let stack = Stack::start("record-unsigned");
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, CRATE).status, 200);
    assert_eq!(get(proxy.port, TARBALL).status, 200);
    let path = sidecars(&stack.xdg)
        .into_iter()
        .find(|p| read_record(&stack.xdg, p).purl() == CRATE_PURL)
        .unwrap_or_else(|| unreachable!("no record for the crate"));
    let text = ok(fs::read_to_string(&path));
    let unsigned = &text[..text.find(",\"signature\"").unwrap_or(0)];
    ok(fs::write(&path, format!("{unsigned}}}")));

    let stack = stack.restart();
    // The incident is printed while the book is read at startup; the reader
    // of the server's output may be behind, more so on a busy CI runner.
    let incident = |l: &String| {
        ![
            l.contains("event=integrity-incident"),
            l.contains("no signature"),
        ]
        .contains(&false)
    };
    // The decisions table is written after the line is printed, so wait for
    // both, not only the printed line.
    let mut log = Vec::new();
    let mut recorded = Vec::new();
    for _ in 0..50 {
        log = stack
            .server
            .log
            .lock()
            .map(|l| l.clone())
            .unwrap_or_default();
        recorded = decisions(&stack.xdg);
        if log.iter().any(incident) && recorded.iter().any(|l| field(l, "event") == "incident") {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(log.iter().any(incident), "{log:?}");
    assert!(
        recorded.iter().any(|l| field(l, "event") == "incident"),
        "{recorded:?}"
    );

    let other = stack.proxy(1);
    let held = get(other.port, CRATE);
    assert_eq!(held.status, 403, "{}", body(&held));
    assert_eq!(
        get(other.port, TARBALL).status,
        200,
        "the other artifact is unaffected"
    );
}

#[test]
fn a_restart_rebuilds_the_same_released_set_and_etags() {
    let stack = Stack::start("record-restart");
    let proxy = stack.proxy(0);
    for path in [CRATE, TARBALL, "/cargo/index/cf/g-/cfg-if", "/npm/ms"] {
        assert_eq!(get(proxy.port, path).status, 200, "{path}");
    }
    let etags = |stack: &Stack| {
        let proxy = stack.proxy(9);
        ["/cargo/index/cf/g-/cfg-if", "/npm/ms"]
            .map(|p| get(proxy.port, p).header("etag").map(str::to_string))
    };
    let before = etags(&stack);
    let mut records_before: Vec<Record> = sidecars(&stack.xdg)
        .iter()
        .map(|p| read_record(&stack.xdg, p))
        .collect();
    records_before.sort_by(|a, b| a.package.cmp(&b.package));

    let stack = stack.restart();
    assert_eq!(etags(&stack), before);
    let mut records_after: Vec<Record> = sidecars(&stack.xdg)
        .iter()
        .map(|p| read_record(&stack.xdg, p))
        .collect();
    records_after.sort_by(|a, b| a.package.cmp(&b.package));
    assert_eq!(records_before, records_after);
    assert!(
        before.iter().all(Option::is_some),
        "the gate serves ETags of its own"
    );
}

#[test]
fn reverify_catches_tamper() {
    if crate::dev::blobs_in_bucket() {
        return; // alters the blob file on disk; the bucket's case is in tests/unit/s3_blobs.rs
    }
    let stack = Stack::start("record-reverify");
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, CRATE).status, 200);
    let record = record_of(&stack.xdg, CRATE_PURL);
    let digest = record
        .sluis_sha256
        .clone()
        .unwrap_or_else(|| unreachable!("no hash"));
    let blob = data(&stack.xdg)
        .join("store/sha256")
        .join(&digest.hex()[..2])
        .join(digest.hex());

    // The blob is modified on disk.
    let mut bytes = ok(fs::read(&blob));
    if let Some(last) = bytes.last_mut() {
        *last ^= 0xff;
    }
    ok(fs::write(&blob, bytes));

    let out = sluis(&stack.xdg, &["server", "verify"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("INTEGRITY INCIDENT"), "{}", text(&out));
    assert!(text(&out).contains(CRATE_PURL));
    let held = record_of(&stack.xdg, CRATE_PURL);
    assert_eq!(held.state, State::Quarantined);
    assert!(held.reason.contains("re-verification"), "{}", held.reason);
    assert!(!blob.exists(), "the modified bytes are gone");
    assert!(
        decisions(&stack.xdg)
            .iter()
            .any(|l| field(l, "event") == "incident" && field(l, "what").contains(CRATE_PURL)),
        "{:?}",
        decisions(&stack.xdg)
    );

    // Not served while it can't be checked again: the gate refuses it, and
    // the metadata no longer lists it, so no proxy can ask for it either.
    stack
        .upstream
        .set(CARGO_CRATE, crate::upstream_server::Scenario::Status(404));
    let refused = gate_get(stack.server.port, CRATE);
    assert_eq!(refused.status, 403, "{}", body(&refused));
    assert!(
        body(&refused).contains("re-verification"),
        "{}",
        body(&refused)
    );
    let via_proxy = get(stack.proxy(1).port, CRATE);
    assert_ne!(via_proxy.status, 200);
    assert_ne!(via_proxy.body, fixture(CARGO_CRATE));
    let index = get(stack.proxy(1).port, "/cargo/index/cf/g-/cfg-if");
    assert_eq!(index.status, 200);
    assert!(index.body.is_empty(), "the held version is not listed");

    // An administrator releases it once the registry has it again: it is
    // fetched, checked against its record and served; never the modified bytes.
    stack
        .upstream
        .set(CARGO_CRATE, crate::upstream_server::Scenario::Genuine);
    let out = sluis(&stack.xdg, &["server", "release", CRATE_PURL]);
    assert!(out.status.success(), "{}", text(&out));
    let healed = get(stack.proxy(2).port, CRATE);
    assert_eq!(healed.status, 200, "{}", body(&healed));
    assert_eq!(healed.body, fixture(CARGO_CRATE));
    assert_eq!(record_of(&stack.xdg, CRATE_PURL).state, State::Released);
}

/// A request to the server's gate itself, as a proxy would send it.
pub(crate) fn gate_get(port: u16, path: &str) -> sluis_core::http::response::Response {
    ok(sluis_core::http::client::fetch_plain(
        "127.0.0.1",
        port,
        path,
        &[
            (
                "Authorization".to_string(),
                crate::dev::TEST_TOKEN.to_string(),
            ),
            (
                sluis_core::protocol::PROTOCOL_HEADER.to_string(),
                "1".to_string(),
            ),
        ],
        &sluis_core::http::Limits::standard(),
    ))
}

/// The gate logs each artifact it hands out in its `downloads` table; on a
/// plain listener the caller is anonymous and its address is not logged
/// (ADR-0023, #472). A `HEAD`, an
/// index and a refused request hand out no artifact and log nothing.
#[test]
fn the_gate_logs_each_download_without_the_callers_address() {
    let stack = Stack::start("gate-downloads");
    let headers = [
        ("Authorization", crate::dev::TEST_TOKEN),
        (sluis_core::protocol::PROTOCOL_HEADER, "1"),
    ];
    let head = crate::listeners::raw_request(stack.server.port, "HEAD", TARBALL, &headers, b"");
    assert_eq!(head.status, 200);
    assert_eq!(gate_get(stack.server.port, "/npm/ms").status, 200);
    assert_eq!(
        gate_get(stack.server.port, "/npm/nope/-/nope-1.0.0.tgz").status,
        404
    );
    assert!(log_events(&stack.server.xdg().root, "downloads").is_empty());

    let crate_bytes = gate_get(stack.server.port, CRATE);
    assert_eq!(crate_bytes.status, 200);
    assert_eq!(gate_get(stack.server.port, TARBALL).status, 200);

    let downloads = log_events(&stack.xdg.root, "downloads");
    assert_eq!(downloads.len(), 2, "{downloads:?}");
    for event in &downloads {
        assert_eq!(field(event, "event"), "downloaded");
        assert_eq!(field(event, "identity-kind"), "anonymous");
        assert!(!format!("{event:?}").contains("127.0.0.1"), "{event:?}");
    }
    let purls: Vec<String> = downloads.iter().map(|e| field(e, "purl")).collect();
    assert!(
        purls.first().is_some_and(|p| p.starts_with(CRATE_PURL)),
        "{purls:?}"
    );
    assert!(
        purls.get(1).is_some_and(|p| p.starts_with(TARBALL_PURL)),
        "{purls:?}"
    );
    // The hash is of the bytes the peer got.
    let first = downloads.first().map(|e| field(e, "sluis-sha256"));
    assert_eq!(
        first.as_deref(),
        Some(sluis_core::hash::Sha256::of(&crate_bytes.body).hex())
    );
}

/// A crate of `size` bytes and its index line, served by the test server.
fn serve_big_crate(upstream: &UpstreamServer, size: usize) -> Vec<u8> {
    let bytes: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let cksum = Sha256::of(&bytes);
    upstream.set_body(
        "/3/b/big",
        "text/plain",
        format!("{{\"name\":\"big\",\"vers\":\"1.0.0\",\"deps\":[],\"cksum\":\"{}\",\"features\":{{}},\"yanked\":false,\"pubtime\":\"2020-01-01T00:00:00Z\"}}\n", cksum.hex()).into_bytes(),
    );
    upstream.set_body(
        "/crates/big/big-1.0.0.crate",
        "application/octet-stream",
        bytes.clone(),
    );
    bytes
}

#[test]
fn reverify_is_rate_limited_and_leaves_the_data_plane_alone() {
    let stack = Stack::start("record-rate");
    let proxy = stack.proxy(0);
    let bytes = serve_big_crate(&stack.upstream, 3 * 1024 * 1024);
    let r = get(proxy.port, "/cargo/dl/big/1.0.0/download");
    assert_eq!(r.status, 200, "{}", body(&r));
    assert_eq!(r.body, bytes);

    // One MiB a second: three MiB can't be read faster than about three seconds.
    let config = stack.xdg.root.join("xdg-config/sluis");
    ok(fs::create_dir_all(&config));
    ok(fs::write(
        config.join("server.toml"),
        format!(
            "verify-rate-bytes-per-sec = 1048576\nmetadata-ttl-secs = 0\n{}",
            crate::dev::storage_settings(&stack.xdg.root)
        ),
    ));
    let xdg_env = stack.xdg.env();
    let started = Instant::now();
    let job = std::thread::spawn(move || {
        ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
            .args(["server", "verify"])
            .envs(xdg_env)
            .output())
    });

    // While it runs, another proxy fetches and stays quick.
    std::thread::sleep(Duration::from_millis(300));
    let other = stack.proxy(1);
    let mut slowest = Duration::ZERO;
    for path in [CRATE, TARBALL, "/npm/ms", "/cargo/index/cf/g-/cfg-if"] {
        let t = Instant::now();
        assert_eq!(get(other.port, path).status, 200, "{path}");
        slowest = slowest.max(t.elapsed());
    }
    let out = ok(job.join().map_err(|_| "verify panicked"));
    let took = started.elapsed();
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        took >= Duration::from_millis(2000),
        "verify took {took:?}: not rate limited"
    );
    assert!(
        slowest < Duration::from_secs(1),
        "a fetch took {slowest:?} while verify ran"
    );
    let _ = control_port(&stack.server);
}

/// #279: `verify` and `rescan` took no `--config` and read the default
/// `server.toml`, whatever the server was started with. The default file here
/// is broken, so a command that reads it fails, and one given a good file does
/// not.
#[test]
fn verify_and_rescan_read_the_config_they_are_given() {
    let xdg = XdgSandbox::new("records-config");
    let default = xdg.root.join("xdg-config/sluis/server.toml");
    let mut broken = ok(fs::read_to_string(&default));
    broken.push_str("not-a-key = 1\n");
    ok(fs::write(&default, broken));
    let good = xdg.root.join("good.toml");
    ok(fs::write(&good, "metadata-ttl-secs = 0\n"));
    let good = good.to_string_lossy().into_owned();

    for command in ["verify", "rescan"] {
        let default_only = sluis(&xdg, &["server", command]);
        assert_eq!(default_only.status.code(), Some(1), "{command}");
        assert!(text(&default_only).contains("unknown key"), "{command}");

        let given = sluis(&xdg, &["server", command, "--config", &good]);
        assert_eq!(given.status.code(), Some(0), "{command}: {}", text(&given));

        let missing = sluis(&xdg, &["server", command, "--config", "/nonexistent.toml"]);
        assert_eq!(missing.status.code(), Some(1), "{command}");
        assert!(text(&missing).contains("no such file"), "{command}");

        let bare = sluis(&xdg, &["server", command, "--config"]);
        assert_eq!(bare.status.code(), Some(2), "{command}");
        assert!(text(&bare).contains("--config needs a value"), "{command}");
    }
    let extra = sluis(&xdg, &["server", "verify", "--config", &good, "now"]);
    assert_eq!(extra.status.code(), Some(2));
    assert!(text(&extra).contains("unexpected argument: now"));
}

#[test]
fn a_state_change_names_the_book_it_acted_on() {
    let stack = Stack::start("record-names-book");
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, CRATE).status, 200);
    let out = sluis(&stack.xdg, &["server", "recall", CRATE_PURL]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("[book: "), "{}", text(&out));
}

#[test]
fn no_record_names_the_book_it_looked_in() {
    let stack = Stack::start("record-no-record-book");
    let out = sluis(&stack.xdg, &["server", "release", CRATE_PURL]);
    assert!(!out.status.success());
    let said = text(&out);
    assert!(said.contains("the server has no record of"), "{said}");
    assert!(
        said.contains("no record of pkg:cargo/cfg-if@1.0.0 in "),
        "{said}"
    );
}

#[test]
fn a_client_machine_refuses_instead_of_reporting_no_record() {
    let xdg = XdgSandbox::without_advisories("record-client-mode");
    // A client machine has no server configuration.
    ok(fs::remove_file(
        xdg.root.join("xdg-config/sluis/server.toml"),
    ));
    let dir = xdg.root.join("xdg-data").join("sluis");
    ok(fs::create_dir_all(&dir));
    ok(fs::write(dir.join("client.pem"), "enrolled"));
    let out = sluis(&xdg, &["server", "release", CRATE_PURL]);
    assert!(!out.status.success());
    let said = text(&out);
    assert!(said.contains("not reachable from this CLI"), "{said}");
    assert!(said.contains("/admin"), "{said}");
    assert!(!said.contains("no record"), "{said}");
}

#[test]
fn a_dev_machine_without_a_server_config_names_its_own_book() {
    // No server.toml and no enrolled client: the local book of `sluis dev`.
    let xdg = XdgSandbox::without_advisories("record-dev-book");
    ok(fs::remove_file(
        xdg.root.join("xdg-config/sluis/server.toml"),
    ));
    let out = sluis(&xdg, &["server", "release", CRATE_PURL]);
    assert!(!out.status.success());
    let said = text(&out);
    assert!(
        said.contains("no record of pkg:cargo/cfg-if@1.0.0 in "),
        "{said}"
    );
    assert!(said.contains("xdg-data/sluis"), "{said}");
    assert!(!said.contains("not reachable"), "{said}");
}
