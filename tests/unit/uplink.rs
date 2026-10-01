//! The audit-log upload (E3-S8): a downstream sends its `served.jsonl` to the
//! control plane from the offset it recorded, whole lines only, each batch
//! once, across an outage, a rotation and a restart.

use crate::tmp::TempDir;
use sluis_core::control::{ControlPlane, original_line};
use sluis_core::http::Limits;
use sluis_core::http::server::serve_requests;
use sluis_core::json::Value;
use sluis_core::logs::{JsonlLog, SyncPolicy};
use sluis_core::protocol::LayerAddr;
use sluis_core::uplink::{Uplink, UplinkError};
use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

const START: i64 = 1_790_726_400;
const DAY: i64 = 86_400;

/// A control plane on a free port, storing under `dir`.
fn control_plane(dir: PathBuf) -> (LayerAddr, Arc<ControlPlane>) {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    let plane = Arc::new(ok(ControlPlane::open(dir)));
    let served = Arc::clone(&plane);
    std::thread::spawn(move || {
        serve_requests(listener, Limits::control(), move |req| served.handle(req))
    });
    (
        LayerAddr {
            host: "127.0.0.1".to_string(),
            port,
        },
        plane,
    )
}

fn closed_port() -> LayerAddr {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    LayerAddr {
        host: "127.0.0.1".to_string(),
        port: ok(listener.local_addr()).port(),
    }
}

fn entry(n: usize) -> Vec<(String, Value)> {
    vec![("n".to_string(), Value::Number(n as f64))]
}

fn received(plane: &ControlPlane) -> Vec<String> {
    fs::read_to_string(plane.received_path())
        .unwrap_or_default()
        .lines()
        .map(original_line)
        .collect()
}

fn local(dir: &TempDir) -> Vec<String> {
    fs::read_to_string(dir.path().join("served.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

#[test]
fn everything_arrives_in_order_and_is_not_sent_again() {
    let server = TempDir::new("uplink-server");
    let (addr, plane) = control_plane(server.path().to_path_buf());
    let dir = TempDir::new("uplink-client");
    let log = ok(JsonlLog::open(dir.path(), "served", SyncPolicy::Every));
    let mut uplink = ok(Uplink::open(dir.path(), addr, "token".to_string()));

    assert_eq!(ok(uplink.tick()), 0, "nothing logged yet");
    for n in 0..5 {
        ok(log.append_at(START, entry(n)));
    }
    assert_eq!(ok(uplink.tick()), 5);
    assert_eq!(ok(uplink.tick()), 0, "nothing is sent twice");
    for n in 5..8 {
        ok(log.append_at(START, entry(n)));
    }
    assert_eq!(ok(uplink.tick()), 3);
    assert_eq!(received(&plane), local(&dir));
    assert_eq!(received(&plane).len(), 8);
}

#[test]
fn a_server_outage_is_caught_up_from_the_recorded_offset() {
    let server = TempDir::new("uplink-outage-server");
    let dir = TempDir::new("uplink-outage-client");
    let log = ok(JsonlLog::open(dir.path(), "served", SyncPolicy::Every));

    // The server is down while entries are written.
    let mut uplink = ok(Uplink::open(dir.path(), closed_port(), "token".to_string()));
    for n in 0..4 {
        ok(log.append_at(START, entry(n)));
    }
    assert!(matches!(uplink.tick(), Err(UplinkError::Server(_))));
    assert!(matches!(uplink.tick(), Err(UplinkError::Server(_))));

    // It comes back: a new process for the downstream, same directory.
    drop(uplink);
    let (addr, plane) = control_plane(server.path().to_path_buf());
    let mut uplink = ok(Uplink::open(dir.path(), addr, "token".to_string()));
    ok(log.append_at(START, entry(4)));
    assert_eq!(ok(uplink.tick()), 5);
    assert_eq!(received(&plane), local(&dir));
}

#[test]
fn a_restart_resumes_without_duplicates_even_if_the_position_was_lost_after_sending() {
    let server = TempDir::new("uplink-resume-server");
    let (addr, plane) = control_plane(server.path().to_path_buf());
    let dir = TempDir::new("uplink-resume-client");
    let log = ok(JsonlLog::open(dir.path(), "served", SyncPolicy::Every));
    for n in 0..3 {
        ok(log.append_at(START, entry(n)));
    }
    let mut uplink = ok(Uplink::open(dir.path(), addr.clone(), "token".to_string()));
    assert_eq!(ok(uplink.tick()), 3);

    // The answer was lost, so the position wasn't saved: rewind it.
    let state_path = dir.path().join("served.upload");
    let state = ok(fs::read_to_string(&state_path));
    let rewound = state.replace("\"offset\":", "\"offset\":0,\"was\":");
    ok(fs::write(&state_path, rewound));
    let mut again = ok(Uplink::open(dir.path(), addr, "token".to_string()));
    assert_eq!(ok(again.tick()), 3, "sent again...");
    assert_eq!(
        received(&plane).len(),
        3,
        "...and stored once: the same batch key"
    );
}

#[test]
fn a_torn_last_line_is_never_uploaded_half() {
    let server = TempDir::new("uplink-torn-server");
    let (addr, plane) = control_plane(server.path().to_path_buf());
    let dir = TempDir::new("uplink-torn-client");
    {
        let log = ok(JsonlLog::open(dir.path(), "served", SyncPolicy::Every));
        ok(log.append_at(START, entry(1)));
        ok(log.append_at(START, entry(2)));
    }
    let path = dir.path().join("served.jsonl");
    let mut file = ok(fs::OpenOptions::new().append(true).open(&path));
    ok(file.write_all(b"{\"schema\":1,\"n\":3,\"half"));
    drop(file);

    let mut uplink = ok(Uplink::open(dir.path(), addr, "token".to_string()));
    assert_eq!(ok(uplink.tick()), 2);
    assert_eq!(received(&plane).len(), 2);
    assert!(received(&plane).iter().all(|l| l.ends_with('}')));

    // The writer restarts, cuts the fragment off, and carries on.
    let log = ok(JsonlLog::open(dir.path(), "served", SyncPolicy::Every));
    ok(log.append_at(START, entry(4)));
    assert_eq!(ok(uplink.tick()), 1);
    assert_eq!(received(&plane), local(&dir));
    assert_eq!(received(&plane).len(), 3);
}

#[test]
fn after_a_rotation_the_upload_finishes_the_old_file_then_the_new_one() {
    let server = TempDir::new("uplink-rotate-server");
    let (addr, plane) = control_plane(server.path().to_path_buf());
    let dir = TempDir::new("uplink-rotate-client");
    let log = ok(JsonlLog::open_at(
        dir.path(),
        "served",
        SyncPolicy::Every,
        START,
    ));
    let mut uplink = ok(Uplink::open(dir.path(), addr, "token".to_string()));

    for n in 0..3 {
        ok(log.append_at(START + 10, entry(n)));
    }
    assert_eq!(ok(uplink.tick()), 3);
    // More is written the same day, but not uploaded yet, and then the day
    // changes.
    for n in 3..6 {
        ok(log.append_at(START + 20, entry(n)));
    }
    for n in 6..9 {
        ok(log.append_at(START + DAY + 20, entry(n)));
    }
    assert!(dir.path().join("served-2026-09-30.jsonl").exists());
    assert_eq!(
        ok(uplink.tick()),
        6,
        "the rest of the old file, then the new one"
    );
    let sent = received(&plane);
    let ns: Vec<String> = sent
        .iter()
        .map(|l| {
            l.split("\"n\":")
                .nth(1)
                .unwrap_or("")
                .trim_end_matches('}')
                .to_string()
        })
        .collect();
    assert_eq!(
        ns,
        ["0", "1", "2", "3", "4", "5", "6", "7", "8"],
        "in order, none twice, none lost"
    );
    assert_eq!(ok(uplink.tick()), 0);

    // And a later day, after the upload caught up.
    ok(log.append_at(START + 2 * DAY + 5, entry(9)));
    assert_eq!(ok(uplink.tick()), 1);
    assert_eq!(received(&plane).len(), 10);
}

#[test]
fn batches_are_bounded_and_a_damaged_line_does_not_block_the_rest() {
    let server = TempDir::new("uplink-batches-server");
    let (addr, plane) = control_plane(server.path().to_path_buf());
    let dir = TempDir::new("uplink-batches-client");
    let log = ok(JsonlLog::open(dir.path(), "served", SyncPolicy::BATCHED));
    for n in 0..502 {
        ok(log.append_at(START, entry(n)));
    }
    ok(log.flush());
    // One line that isn't JSON at all, in the middle of the next batch.
    let mut file = ok(fs::OpenOptions::new().append(true).open(log.path()));
    ok(file.write_all(b"not json\n"));
    drop(file);
    ok(log.append_at(START, entry(502)));

    let mut uplink = ok(Uplink::open(dir.path(), addr, "token".to_string()));
    let sent = ok(uplink.tick());
    assert_eq!(sent, 503, "everything but the damaged line");
    assert_eq!(received(&plane).len(), 503);
    assert!(!received(&plane).iter().any(|l| l == "not json"));
    assert_eq!(ok(uplink.tick()), 0);
}

#[test]
fn several_rotations_while_the_server_was_away_are_all_uploaded_in_order() {
    let server = TempDir::new("uplink-multi-server");
    let (addr, plane) = control_plane(server.path().to_path_buf());
    let dir = TempDir::new("uplink-multi-client");
    let log = ok(JsonlLog::open(dir.path(), "served", SyncPolicy::Every));
    let mut uplink = ok(Uplink::open(dir.path(), addr, "token".to_string()));
    ok(log.append_at(START + 5, entry(0)));
    assert_eq!(ok(uplink.tick()), 1);
    // Three days pass with nothing uploaded, a file per day.
    for day in 1..=3usize {
        ok(log.append_at(START + day as i64 * DAY + 5, entry(day)));
        ok(log.append_at(START + day as i64 * DAY + 6, entry(day * 10)));
    }
    assert_eq!(ok(uplink.tick()), 6);
    let ns: Vec<String> = received(&plane)
        .iter()
        .map(|l| {
            l.split("\"n\":")
                .nth(1)
                .unwrap_or("")
                .trim_end_matches('}')
                .to_string()
        })
        .collect();
    assert_eq!(ns, ["0", "1", "10", "2", "20", "3", "30"]);
}

/// A relay in front of `plane` that, for the first connection only, lets the
/// plane answer and then drops the answer: the batch is stored, and the
/// uploader never hears so.
fn losing_the_first_answer(plane: LayerAddr) -> LayerAddr {
    use std::io::Read;
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    std::thread::spawn(move || {
        for (n, client) in listener.incoming().enumerate() {
            let Ok(mut client) = client else { continue };
            let Ok(mut upstream) = std::net::TcpStream::connect(("127.0.0.1", plane.port)) else {
                continue;
            };
            let (Ok(mut client_in), Ok(mut upstream_out)) =
                (client.try_clone(), upstream.try_clone())
            else {
                continue;
            };
            std::thread::spawn(
                move || match std::io::copy(&mut client_in, &mut upstream_out) {
                    Ok(_) | Err(_) => {}
                },
            );
            if n == 0 {
                let mut first = [0u8; 1];
                match upstream.read(&mut first) {
                    Ok(_) | Err(_) => {}
                }
                match client.shutdown(std::net::Shutdown::Both) {
                    Ok(_) | Err(_) => {}
                }
            } else {
                std::thread::spawn(move || match std::io::copy(&mut upstream, &mut client) {
                    Ok(_) | Err(_) => {}
                });
            }
        }
    });
    LayerAddr {
        host: "127.0.0.1".to_string(),
        port,
    }
}

#[test]
fn a_batch_whose_answer_was_lost_is_sent_again_as_that_batch() {
    let server = TempDir::new("uplink-lost-server");
    let (addr, plane) = control_plane(server.path().to_path_buf());
    let dir = TempDir::new("uplink-lost-client");
    let log = ok(JsonlLog::open(dir.path(), "served", SyncPolicy::Every));
    let mut uplink = ok(Uplink::open(
        dir.path(),
        losing_the_first_answer(addr),
        "token".to_string(),
    ));

    ok(log.append_at(START, entry(0)));
    // Stored, but the answer never arrives.
    assert!(matches!(uplink.tick(), Err(UplinkError::Server(_))));
    assert_eq!(received(&plane).len(), 1);

    // More is written before the next attempt: the lost batch goes again as
    // it was (stored once), and the new lines after it.
    for n in 1..5 {
        ok(log.append_at(START, entry(n)));
    }
    assert_eq!(ok(uplink.tick()), 5);
    assert_eq!(received(&plane), local(&dir));
    assert_eq!(received(&plane).len(), 5);
}

#[test]
fn a_lost_answer_survives_a_restart_of_the_downstream() {
    let server = TempDir::new("uplink-lost-restart-server");
    let (addr, plane) = control_plane(server.path().to_path_buf());
    let dir = TempDir::new("uplink-lost-restart-client");
    let log = ok(JsonlLog::open(dir.path(), "served", SyncPolicy::Every));
    let mut uplink = ok(Uplink::open(
        dir.path(),
        losing_the_first_answer(addr.clone()),
        "token".to_string(),
    ));
    for n in 0..2 {
        ok(log.append_at(START, entry(n)));
    }
    assert!(matches!(uplink.tick(), Err(UplinkError::Server(_))));
    drop(uplink);

    for n in 2..4 {
        ok(log.append_at(START, entry(n)));
    }
    let mut uplink = ok(Uplink::open(dir.path(), addr, "token".to_string()));
    assert_eq!(ok(uplink.tick()), 4);
    assert_eq!(received(&plane), local(&dir));
}
