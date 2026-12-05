//! The sign-in in front of the web screens (#236): `/sso/login`,
//! `/sso/callback` and `/sso/logout`, and a session check on everything else.
//! Modelled on FRANK: an opaque `HttpOnly` cookie, `SameSite=Lax`, and an
//! `Origin` check on every request that is not a plain read. Over https both
//! cookies carry the `__Host-` prefix (#300): a browser then refuses one that
//! is set without `Secure` and `Path=/`, or from a sibling subdomain.

use super::query::param;
use crate::guard::constant_time_eq;
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::http::server::{Request, text};
use crate::sso::{Http, Refusal, SESSION_SECS, Sso};

/// The session cookie's name: `__Host-` over https, plain over loopback http
/// (a browser refuses a `__Host-` cookie without `Secure`).
#[mvl::total]
pub(super) fn session_name(secure: bool) -> &'static str {
    if secure {
        "__Host-sluis_session"
    } else {
        "sluis_session"
    }
}

/// The name of the cookie that binds a browser to the sign-in it began.
#[mvl::total]
fn state_name(secure: bool) -> &'static str {
    if secure {
        "__Host-sluis_sso_state"
    } else {
        "sluis_sso_state"
    }
}

/// Whether the request carries a session cookie of either name. For the menu
/// only: a session is trusted where `guard` reads it under the name its
/// scheme calls for.
#[mvl::total]
pub(super) fn has_session(head: &RequestHead) -> bool {
    [false, true]
        .into_iter()
        .any(|secure| cookie(head, session_name(secure)).is_some())
}

/// Whether the cookie holds the `state` the callback came back with, compared
/// in constant time.
#[mvl::total]
fn state_bound(bound: Option<&str>, offered: Option<&str>) -> bool {
    match (bound, offered) {
        (Some(a), Some(b)) => constant_time_eq(a.as_bytes(), b.as_bytes()),
        _ => false,
    }
}

/// The value of one cookie.
#[mvl::total]
pub(super) fn cookie(head: &RequestHead, name: &str) -> Option<String> {
    head.header("Cookie")?
        .split(';')
        .find_map(|pair| pair.trim().strip_prefix(name)?.strip_prefix('='))
        .map(str::to_string)
}

/// A cookie line: `HttpOnly`, `SameSite=Lax`, `Secure` over https.
#[mvl::total]
fn set_cookie(secure: bool, name: &str, value: &str, path: &str, max_age: i64) -> (String, String) {
    let secure = if secure { "; Secure" } else { "" };
    (
        "Set-Cookie".to_string(),
        format!("{name}={value}; HttpOnly; SameSite=Lax; Path={path}; Max-Age={max_age}{secure}"),
    )
}

/// A redirect that also sets cookies.
#[mvl::total]
fn redirect(to: &str, cookies: Vec<(String, String)>) -> Response {
    let mut r = text(303, "See Other", "");
    r.headers = vec![("Location".to_string(), to.to_string())];
    r.headers.extend(cookies);
    super::with_headers(r)
}

/// Answer one request: the sign-in routes, or `inner` for a signed-in
/// session (given the request and the person's `sub`), or a redirect to sign in. `note` hears why a sign-in failed (never
/// the code or a cookie).
#[mvl::partial]
pub fn guard<H: Http>(
    sso: &Sso<H>,
    request: &Request,
    now: i64,
    note: &impl Fn(&str),
    inner: impl Fn(&Request, &str) -> Response,
) -> Response {
    let head = &request.head;
    let (path, query) = head.path.split_once('?').unwrap_or((&head.path, ""));
    let reading = matches!(head.method.as_str(), "GET" | "HEAD");
    let secure = sso.config().secure();
    let (session, state_cookie) = (session_name(secure), state_name(secure));
    // `__Host-` needs `Path=/`, so the state cookie lives there too.
    let state_gone = || set_cookie(secure, state_cookie, "", "/", 0);
    match (path, reading) {
        ("/sso/login", true) => match sso.begin(now) {
            Ok((url, state)) => redirect(
                &url,
                vec![set_cookie(secure, state_cookie, &state, "/", 600)],
            ),
            Err(why) => refused(note, &why, Vec::new()),
        },
        ("/sso/callback", true) => {
            let (state, code) = (param(query, "state"), param(query, "code"));
            let bound = cookie(head, state_cookie);
            // The browser must be the one that began this sign-in.
            let (Some(state), Some(code), true) = (
                state.as_deref(),
                code.as_deref(),
                state_bound(bound.as_deref(), state.as_deref()),
            ) else {
                return refused(note, &Refusal::State, vec![state_gone()]);
            };
            match sso.finish(state, code, now) {
                Ok(token) => redirect(
                    "/",
                    vec![
                        set_cookie(secure, session, &token, "/", SESSION_SECS),
                        state_gone(),
                    ],
                ),
                Err(why) => refused(note, &why, vec![state_gone()]),
            }
        }
        ("/sso/logout", false) if head.method == "POST" => logout(sso, head),
        ("/signed-out", true) => signed_out(),
        // The external monitor cannot sign in (#315); the answer carries nothing.
        ("/health", _) => super::health(&head.method),
        // A machine that was just handed an invitation has no session (#372).
        ("/help", true) => inner(request, ""),
        _ => {
            let who = cookie(head, session).and_then(|t| sso.who(&t, now));
            let Some(who) = who else {
                return if path.ends_with(".json") {
                    super::with_headers(text(401, "Unauthorized", "sluis: sign in first\n"))
                } else {
                    redirect("/sso/login", Vec::new())
                };
            };
            // A write with a session needs this site's own Origin (CSRF).
            if !reading {
                if !own_site(sso, head) {
                    return super::with_headers(text(403, "Forbidden", "sluis: wrong origin\n"));
                }
            }
            inner(request, &who)
        }
    }
}

/// The security event a finished web request amounts to: a sign-in that
/// ended in the redirect home, a sign-out. A refused sign-in is logged where
/// it is refused (`note`). Never the query: it carries the code and state.
#[mvl::total]
pub fn audit_event(method: &str, path: &str, status: u16) -> Option<&'static str> {
    if status != 303 {
        return None;
    }
    let path = path.split_once('?').map_or(path, |(p, _)| p);
    match (method, path) {
        ("GET", "/sso/callback") => Some("sign-in"),
        ("POST", "/sso/logout") => Some("sign-out"),
        _ => None,
    }
}

/// Whether a write comes from this site's own pages: the `Origin` is the
/// site's, or the browser says `Sec-Fetch-Site: same-origin`. The pages send
/// `Referrer-Policy: no-referrer`, so a browser puts `Origin: null` on their
/// own forms; `null` alone proves nothing (a sandboxed frame sends it too),
/// and a page on another site cannot set `Sec-Fetch-Site`.
#[mvl::total]
fn own_site<H: Http>(sso: &Sso<H>, head: &RequestHead) -> bool {
    if head.header("Origin") == Some(sso.config().origin().as_str()) {
        return true;
    }
    head.header("Sec-Fetch-Site") == Some("same-origin")
}

/// The answer to a refused sign-in: the browser learns it was refused, the
/// log learns why. `cookies` are set on the way out (a refused callback
/// clears its state cookie).
#[mvl::total]
fn refused(note: &impl Fn(&str), why: &Refusal, cookies: Vec<(String, String)>) -> Response {
    note(&why.to_string());
    let body = match why {
        Refusal::NotInGroup => "sluis: your account is not in the admin group\n",
        _ => "sluis: sign-in refused\n",
    };
    let mut r = text(403, "Forbidden", body);
    r.headers.extend(cookies);
    super::with_headers(r)
}

/// Sign out: end the session, clear the cookie, and go to the page that needs
/// none (a redirect to `/` would sign the browser straight back in).
#[mvl::partial]
fn logout<H: Http>(sso: &Sso<H>, head: &RequestHead) -> Response {
    if !own_site(sso, head) {
        return super::with_headers(text(403, "Forbidden", "sluis: wrong origin\n"));
    }
    let secure = sso.config().secure();
    let provider_end = cookie(head, session_name(secure)).and_then(|token| sso.end(&token));
    let gone = set_cookie(secure, session_name(secure), "", "/", 0);
    redirect(provider_end.as_deref().unwrap_or("/signed-out"), vec![gone])
}

/// The signed-out page.
#[mvl::total]
fn signed_out() -> Response {
    let mut r = text(200, "OK", &super::signed_out_html());
    r.headers = vec![(
        "Content-Type".to_string(),
        "text/html; charset=utf-8".to_string(),
    )];
    super::with_headers(r)
}
