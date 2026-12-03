//! The sign-in in front of the web screens (#236): `/sso/login`,
//! `/sso/callback` and `/sso/logout`, and a session check on everything else.
//! Modelled on FRANK: an opaque `HttpOnly` cookie, `SameSite=Lax`, and an
//! `Origin` check on every request that is not a plain read.

use super::query::param;
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::http::server::{Request, text};
use crate::sso::{Http, Refusal, SESSION_SECS, Sso};

const SESSION: &str = "sluis_session";
const STATE: &str = "sluis_sso_state";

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
    let state_gone = set_cookie(secure, STATE, "", "/sso", 0);
    match (path, reading) {
        ("/sso/login", true) => match sso.begin(now) {
            Ok((url, state)) => {
                redirect(&url, vec![set_cookie(secure, STATE, &state, "/sso", 600)])
            }
            Err(why) => refused(note, &why),
        },
        ("/sso/callback", true) => {
            let (state, code) = (param(query, "state"), param(query, "code"));
            let bound = cookie(head, STATE);
            // The browser must be the one that began this sign-in.
            let (Some(state), Some(code), true) = (
                state.as_deref(),
                code.as_deref(),
                bound.is_some() && bound == param(query, "state"),
            ) else {
                return refused(note, &Refusal::State);
            };
            match sso.finish(state, code, now) {
                Ok(token) => redirect(
                    "/",
                    vec![
                        set_cookie(secure, SESSION, &token, "/", SESSION_SECS),
                        state_gone,
                    ],
                ),
                Err(why) => refused(note, &why),
            }
        }
        ("/sso/logout", false) if head.method == "POST" => logout(sso, head),
        ("/signed-out", true) => signed_out(),
        // The external monitor cannot sign in (#315); the answer carries nothing.
        ("/health", _) => super::health(&head.method),
        _ => {
            let who = cookie(head, SESSION).and_then(|t| sso.who(&t, now));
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
/// log learns why.
#[mvl::total]
fn refused(note: &impl Fn(&str), why: &Refusal) -> Response {
    note(&why.to_string());
    let body = match why {
        Refusal::NotInGroup => "sluis: your account is not in the admin group\n",
        _ => "sluis: sign-in refused\n",
    };
    super::with_headers(text(403, "Forbidden", body))
}

/// Sign out: end the session, clear the cookie, and go to the page that needs
/// none (a redirect to `/` would sign the browser straight back in).
#[mvl::partial]
fn logout<H: Http>(sso: &Sso<H>, head: &RequestHead) -> Response {
    if !own_site(sso, head) {
        return super::with_headers(text(403, "Forbidden", "sluis: wrong origin\n"));
    }
    let provider_end = cookie(head, SESSION).and_then(|token| sso.end(&token));
    let gone = set_cookie(sso.config().secure(), SESSION, "", "/", 0);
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
