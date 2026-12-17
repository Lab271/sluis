//! The query screen (#291): one read-only SQL `SELECT` over a log table,
//! run by db-core's column engine, `sluis dev` only.
//!
//! The engine parses the text as a `SELECT` and nothing else, but it has no
//! row cap and no timeout, so the screen adds its own: the text is at most
//! [`SQL_MAX`] bytes and one statement, the answer is cut at [`ROWS_MAX`]
//! rows, a query gets [`TIMEOUT`] before the request gives up, and one query
//! runs at a time. A query that outlives its timeout finishes in its thread
//! and keeps the slot until then.

use crate::json::Value;
use crate::logs::Log;
use db_core::engine::{Cell, QueryResult};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

/// The longest SQL text accepted, in bytes.
pub const SQL_MAX: usize = 2048;

/// The most rows an answer shows.
pub const ROWS_MAX: usize = 500;

/// How long a request waits for a query.
pub const TIMEOUT: Duration = Duration::from_secs(5);

/// The tables that can be queried, and the one-at-a-time slot.
pub struct Queries {
    tables: Vec<(String, Arc<Log>)>,
    busy: Arc<AtomicBool>,
    timeout: Duration,
}

impl Queries {
    /// Queries over `tables`, each named as its log (and its table).
    #[must_use]
    #[mvl::partial]
    pub fn new(tables: Vec<(String, Arc<Log>)>) -> Queries {
        Queries {
            tables,
            busy: Arc::new(AtomicBool::new(false)),
            timeout: TIMEOUT,
        }
    }

    /// The same, with another time limit.
    #[must_use]
    #[mvl::total]
    pub fn with_timeout(mut self, timeout: Duration) -> Queries {
        self.timeout = timeout;
        self
    }

    /// The names of the tables, in the order given.
    #[mvl::total]
    pub fn names(&self) -> Vec<&str> {
        self.tables.iter().map(|(n, _)| n.as_str()).collect()
    }

    #[mvl::total]
    fn table(&self, name: &str) -> Option<&Arc<Log>> {
        self.tables.iter().find(|(n, _)| n == name).map(|(_, l)| l)
    }
}

/// What a query came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Columns and rows as text, and whether the rows were cut at [`ROWS_MAX`].
    Rows {
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
        truncated: bool,
    },
    /// The request was refused before it ran, or the engine rejected it.
    Refused(String),
    /// Another query is running.
    Busy,
    /// The query did not finish in time.
    TimedOut,
}

/// The one statement to run: at most [`SQL_MAX`] bytes, starting with
/// `SELECT`, one trailing `;` allowed and no other. A `;` inside a string
/// literal is refused too: the check is conservative, not a parser.
#[mvl::total]
pub fn check_sql(sql: &str) -> Result<String, String> {
    let sql = sql.trim();
    if sql.len() > SQL_MAX {
        return Err(format!("the query is longer than {SQL_MAX} bytes"));
    }
    let sql = sql.strip_suffix(';').unwrap_or(sql).trim_end();
    if sql.contains(';') {
        return Err("one statement only".to_string());
    }
    let first = sql.split_whitespace().next().unwrap_or("");
    if !first.eq_ignore_ascii_case("select") {
        return Err("only SELECT is accepted".to_string());
    }
    Ok(sql.to_string())
}

/// The value of `key` in a query string, percent-decoded (`+` is a space).
#[mvl::total]
pub fn param(query: &str, key: &str) -> Option<String> {
    let raw = query
        .split('&')
        .find_map(|pair| pair.strip_prefix(key)?.strip_prefix('='))?;
    Some(decode(raw))
}

#[mvl::total]
fn decode(raw: &str) -> String {
    let spaced = raw.replace('+', " ");
    let mut parts = spaced.split('%');
    let mut out: Vec<u8> = parts.next().unwrap_or("").as_bytes().to_vec();
    for part in parts {
        let byte = part
            .get(..2)
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match byte {
            Some(b) => {
                out.push(b);
                out.extend_from_slice(part.get(2..).unwrap_or("").as_bytes());
            }
            None => {
                out.push(b'%');
                out.extend_from_slice(part.as_bytes());
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[mvl::total]
fn cell_text(cell: &Cell) -> String {
    match cell {
        Cell::Null => "NULL".to_string(),
        Cell::Int(n) => n.to_string(),
        Cell::Real(x) => x.to_string(),
        Cell::Bool(b) => b.to_string(),
        Cell::Text(s) => s.clone(),
        Cell::Blob(b) => format!("<{} bytes>", b.len()),
        other => format!("{other:?}"),
    }
}

/// Run `work` on its own thread and wait `timeout` for it. The slot `busy`
/// is taken for as long as the thread runs, even past the timeout.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn bounded(
    busy: &Arc<AtomicBool>,
    timeout: Duration,
    work: impl FnOnce() -> io::Result<QueryResult> + Send + 'static,
) -> Outcome {
    if busy.swap(true, Ordering::SeqCst) {
        return Outcome::Busy;
    }
    let (tx, rx) = mpsc::channel();
    let slot = Arc::clone(busy);
    std::thread::spawn(move || {
        let result = work();
        slot.store(false, Ordering::SeqCst);
        // The receiver is gone after a timeout; nobody wants the answer.
        tx.send(result).ok();
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(result)) => {
            let truncated = result.rows.len() > ROWS_MAX;
            Outcome::Rows {
                columns: result.columns,
                rows: result
                    .rows
                    .iter()
                    .take(ROWS_MAX)
                    .map(|cells| cells.iter().map(cell_text).collect())
                    .collect(),
                truncated,
            }
        }
        Ok(Err(e)) => Outcome::Refused(e.to_string()),
        Err(_) => Outcome::TimedOut,
    }
}

/// The table a `SELECT` reads: the word after its first `FROM`, unquoted.
#[mvl::total]
pub fn table_of(sql: &str) -> Option<String> {
    let mut words = sql.split_whitespace();
    words.find(|w| w.eq_ignore_ascii_case("from"))?;
    let name = words
        .next()?
        .trim_matches(|c| matches!(c, '"' | ';' | ',' | '(' | ')'));
    (!name.is_empty()).then(|| name.to_string())
}

/// Check and run `sql`. `table` names the table; empty, it is the one the
/// SQL reads `FROM`.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn run(queries: &Queries, table: &str, sql: &str) -> Outcome {
    let table = if table.is_empty() {
        table_of(sql).unwrap_or_default()
    } else {
        table.to_string()
    };
    let Some(log) = queries.table(&table) else {
        return Outcome::Refused(format!(
            "no such table: {table}; the tables are {}",
            queries.names().join(", ")
        ));
    };
    let sql = match check_sql(sql) {
        Ok(sql) => sql,
        Err(why) => return Outcome::Refused(why),
    };
    let log = Arc::clone(log);
    bounded(&queries.busy, queries.timeout, move || log.query(&sql))
}

/// The HTTP status of an outcome.
#[mvl::total]
pub fn status(outcome: &Outcome) -> (u16, &'static str) {
    match outcome {
        Outcome::Rows { .. } => (200, "OK"),
        Outcome::Refused(_) => (400, "Bad Request"),
        Outcome::Busy => (429, "Too Many Requests"),
        Outcome::TimedOut => (504, "Gateway Timeout"),
    }
}

/// An outcome as JSON.
#[mvl::total]
pub fn to_json(outcome: &Outcome) -> String {
    let text = |s: &str| Value::String(s.to_string());
    let error = |why: &str| Value::Object(vec![("error".to_string(), text(why))]);
    match outcome {
        Outcome::Rows {
            columns,
            rows,
            truncated,
        } => Value::Object(vec![
            (
                "columns".to_string(),
                Value::Array(columns.iter().map(|c| text(c)).collect()),
            ),
            (
                "rows".to_string(),
                Value::Array(
                    rows.iter()
                        .map(|r| Value::Array(r.iter().map(|c| text(c)).collect()))
                        .collect(),
                ),
            ),
            ("truncated".to_string(), Value::Bool(*truncated)),
        ]),
        Outcome::Refused(why) => error(why),
        Outcome::Busy => error("another query is running"),
        Outcome::TimedOut => error("the query took too long"),
    }
    .to_json()
}

/// The `decisions` example that lists the refusals; the statistics page
/// links its refused count to it.
pub const REFUSALS: &str = "SELECT \"at\", \"purl\", \"fields\" FROM decisions WHERE \"fields\" LIKE '%\"to\":\"blocked\"%' OR \"fields\" LIKE '%\"to\":\"recalled\"%' ORDER BY \"at\" DESC LIMIT 20";

/// The members of a table's `fields` column that its rows usually carry.
/// They are inside the JSON, not columns of their own; the screen lists
/// them so a query knows what to `LIKE` for.
#[mvl::total]
pub fn fields_of(table: &str) -> &'static [&'static str] {
    match table {
        "upstream" => &["url", "status", "bytes", "sha256", "error", "duration-ms"],
        "decisions" => &["from", "to", "reason", "revision", "sluis-sha256"],
        "downloads" => &[
            "identity-kind",
            "name",
            "cert-fingerprint",
            "issuer-fingerprint",
            "enrolment-id",
            "cert-serial",
            "sluis-sha256",
        ],
        "served" => &[
            "identity-kind",
            "name",
            "sluis-sha256",
            "state",
            "snapshot",
            "offline",
            "cache",
        ],
        _ => &[],
    }
}

/// The query that shows the newest rows of `table`, every column.
#[mvl::total]
pub fn latest(table: &str) -> String {
    format!(
        "SELECT \"at\", \"event\", \"request_id\", \"purl\", \"fields\" FROM {table} ORDER BY \"at\" DESC LIMIT 20"
    )
}

/// The example queries for one table: a label and the SQL. What the gate
/// and layer 3 hand out (`downloads`, `served`) share their questions, and
/// the `cache` one is layer 3's alone. A table the screen has no questions
/// for gets its newest rows.
#[mvl::total]
fn examples_of(table: &str) -> Vec<(String, String)> {
    let one = |what: &str, sql: String| (format!("{table}: {what}"), sql);
    match table {
        "served" | "downloads" => {
            let mut all = vec![
                one(
                    "latest 20",
                    format!(
                        "SELECT \"at\", \"purl\", \"fields\" FROM {table} ORDER BY \"at\" DESC LIMIT 20"
                    ),
                ),
                one(
                    "most often",
                    format!(
                        "SELECT \"purl\", COUNT(*) AS n FROM {table} GROUP BY \"purl\" ORDER BY n DESC LIMIT 20"
                    ),
                ),
                one(
                    "oldest, newest and total",
                    format!(
                        "SELECT MIN(\"at\") AS oldest, MAX(\"at\") AS newest, COUNT(*) AS n FROM {table}"
                    ),
                ),
                one(
                    "who asked, by identity",
                    format!(
                        "SELECT \"at\", \"purl\", \"fields\" FROM {table} WHERE \"fields\" LIKE '%\"identity-kind\":%' ORDER BY \"at\" DESC LIMIT 20"
                    ),
                ),
            ];
            if table == "served" {
                all.push(one(
                    "cache misses",
                    "SELECT \"at\", \"purl\" FROM served WHERE \"fields\" LIKE '%\"cache\":\"miss\"%' ORDER BY \"at\" DESC LIMIT 20".to_string(),
                ));
            }
            all
        }
        "decisions" => vec![
            one(
                "latest 20",
                "SELECT \"at\", \"event\", \"purl\", \"fields\" FROM decisions ORDER BY \"at\" DESC LIMIT 20".to_string(),
            ),
            one(
                "events by kind",
                "SELECT \"event\", COUNT(*) AS n FROM decisions GROUP BY \"event\" ORDER BY n DESC".to_string(),
            ),
            one("refusals", REFUSALS.to_string()),
            one(
                "most changed",
                "SELECT \"purl\", COUNT(*) AS n FROM decisions GROUP BY \"purl\" ORDER BY n DESC LIMIT 20".to_string(),
            ),
        ],
        "upstream" => vec![
            one(
                "latest 20",
                "SELECT \"at\", \"fields\" FROM upstream ORDER BY \"at\" DESC LIMIT 20".to_string(),
            ),
            one(
                "failed fetches",
                "SELECT \"at\", \"fields\" FROM upstream WHERE \"fields\" LIKE '%\"error\":%' OR \"fields\" LIKE '%\"status\":4%' OR \"fields\" LIKE '%\"status\":5%' ORDER BY \"at\" DESC LIMIT 20".to_string(),
            ),
            one(
                "oldest, newest and total",
                "SELECT MIN(\"at\") AS oldest, MAX(\"at\") AS newest, COUNT(*) AS n FROM upstream".to_string(),
            ),
        ],
        _ => vec![one("latest 20", latest(table))],
    }
}

/// The example queries on the screen, for the tables it has, in their
/// order: a label and the SQL.
#[mvl::total]
pub fn examples(names: &[&str]) -> Vec<(String, String)> {
    names.iter().flat_map(|t| examples_of(t)).collect()
}

/// The bytes a link carries as they are; every other byte is percent-encoded.
const UNRESERVED: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.*";

/// The link to an example: `/query?sql=…`, the SQL percent-encoded.
#[mvl::total]
pub fn example_link(sql: &str) -> String {
    let mut out = String::from("/query?sql=");
    for b in sql.bytes() {
        if UNRESERVED.contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
