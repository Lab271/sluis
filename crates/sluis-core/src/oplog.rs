//! Operational log lines (ADR-0018): one logfmt line per event, with a
//! timestamp, level, layer, event name, the request id and fields. Layer 3
//! mints the request id and passes it down in `Sluis-Request-Id`; each layer
//! adopts it for the thread serving the request, so every line it prints,
//! and every row in the log tables ([`crate::logs`], ADR-0023), carries it
//! without threading a parameter through the code.

use crate::clock::now_unix;
use crate::http::request::RequestHead;
use crate::time::format_rfc3339;
use ring::rand::{SecureRandom, SystemRandom};
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{ThreadId, current as current_thread};

/// The header layer 3 sets and layers 2 and 1 read.
pub const REQUEST_ID_HEADER: &str = "Sluis-Request-Id";

/// Longest request id accepted from a peer; a longer or odd one is replaced.
const MAX_ID_LEN: usize = 64;

/// How serious a line is: `error` goes to stderr, the rest to stdout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    #[mvl::total]
    pub fn name(self) -> &'static str {
        match self {
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Error => "error",
        }
    }
}

/// Which layer printed the line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    One,
    Two,
    Three,
    /// Background work and the control plane, not tied to a layer.
    Server,
}

impl Layer {
    #[mvl::total]
    pub fn name(self) -> &'static str {
        match self {
            Layer::One => "1",
            Layer::Two => "2",
            Layer::Three => "3",
            Layer::Server => "server",
        }
    }
}

/// The request id each serving thread is working on. A few entries at most
/// (one per in-flight request); a plain list, as `thread_local!` is outside
/// the qualified subset (ADR-0004).
static CURRENT: Mutex<Vec<(ThreadId, String)>> = Mutex::new(Vec::new());

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A fresh request id: 8 random bytes in hex (a counter if the system
/// random source fails, so an id is never missing).
#[mvl::partial]
pub fn new_request_id() -> String {
    let mut bytes = [0u8; 8];
    match SystemRandom::new().fill(&mut bytes) {
        Ok(()) => {}
        Err(_) => bytes = COUNTER.fetch_add(1, Ordering::Relaxed).to_be_bytes(),
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether a peer's id is safe to log and forward as is.
#[mvl::total]
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The id of the request being served on this thread, if any.
#[mvl::partial]
pub fn current() -> Option<String> {
    let me = current_thread().id();
    let held = CURRENT.lock().ok()?;
    held.iter()
        .rev()
        .find(|(thread, _)| *thread == me)
        .map(|(_, id)| id.clone())
}

/// Run `serve` with `id` as this thread's request id.
#[mvl::partial]
pub fn scoped<T>(id: &str, serve: impl FnOnce() -> T) -> T {
    let me = current_thread().id();
    if let Ok(mut held) = CURRENT.lock() {
        held.push((me, id.to_string()));
    }
    let out = serve();
    if let Ok(mut held) = CURRENT.lock() {
        if let Some(at) = held.iter().rposition(|(thread, _)| *thread == me) {
            held.remove(at);
        }
    }
    out
}

/// The id a request carries when it is valid, else a new one.
#[mvl::partial]
pub fn id_of(request: &RequestHead) -> String {
    match request.header(REQUEST_ID_HEADER) {
        Some(id) if valid_id(id) => id.to_string(),
        Some(_) | None => new_request_id(),
    }
}

/// `value` as a logfmt value: quoted when it has a space, a quote or `=`.
#[mvl::total]
fn quote(value: &str) -> String {
    let plain = !value.is_empty()
        && !value
            .chars()
            .any(|c| c.is_whitespace() || c == '"' || c == '=' || c.is_control());
    if plain {
        value.to_string()
    } else {
        let mut out = String::from("\"");
        for c in value.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                c if c.is_control() => out.push(' '),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }
}

/// The line for an event: `ts=… level=… layer=… event=… [req=…] k=v…`.
#[mvl::total]
pub fn format_line(
    now: i64,
    level: Level,
    layer: Layer,
    event: &str,
    request_id: Option<&str>,
    fields: &[(&str, String)],
) -> String {
    let mut line = format!(
        "ts={} level={} layer={} event={}",
        format_rfc3339(now),
        level.name(),
        layer.name(),
        quote(event)
    );
    if let Some(id) = request_id {
        line.push_str(" req=");
        line.push_str(&quote(id));
    }
    for (key, value) in fields {
        line.push(' ');
        line.push_str(key);
        line.push('=');
        line.push_str(&quote(value));
    }
    line
}

/// Print one operational line: `error` to stderr, the rest to stdout. A
/// failure to write never fails a request.
#[mvl::partial]
#[mvl::effect(Console, Clock)]
pub fn emit(level: Level, layer: Layer, event: &str, fields: &[(&str, String)]) {
    let line = format_line(
        now_unix(),
        level,
        layer,
        event,
        current().as_deref(),
        fields,
    );
    let result = match level {
        Level::Error => writeln!(std::io::stderr().lock(), "{line}"),
        Level::Info | Level::Warn => writeln!(std::io::stdout().lock(), "{line}"),
    };
    match result {
        Ok(()) | Err(_) => {}
    }
}

/// Print one operational line marked `class=security`: a sign-in, an admin
/// change, an enrollment. Never put a secret, a cookie, a token or a code in
/// `fields`.
#[mvl::partial]
#[mvl::effect(Console, Clock)]
pub fn emit_security(level: Level, layer: Layer, event: &str, fields: &[(&str, String)]) {
    let mut all = fields.to_vec();
    all.push(("class", "security".to_string()));
    emit(level, layer, event, &all);
}
