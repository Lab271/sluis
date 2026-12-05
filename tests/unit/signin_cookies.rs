//! The sign-in cookies (#300): `__Host-` names over https and plain ones over
//! loopback http, the state compared in constant time, and the state cookie
//! cleared by a refused callback.

use sluis_core::http::request::RequestHead;
use sluis_core::http::response::Response;
use sluis_core::http::server::{Peer, Request};
use sluis_core::sso::{Config, Credential, Http, Sso};
use sluis_core::web::signin;
use std::cell::RefCell;

/// A provider that answers discovery and nothing else, so a callback whose
/// state is accepted fails at the token exchange (a `provider:` refusal) and
/// one whose state is not fails before it (`unknown or expired state`).
struct Discovery(String);

impl Http for Discovery {
    fn get(&self, _: &str) -> Result<Vec<u8>, String> {
        let i = &self.0;
        Ok(format!(
            r#"{{"issuer":"{i}","authorization_endpoint":"{i}/authorize","token_endpoint":"{i}/token","jwks_uri":"{i}/jwks"}}"#
        )
        .into_bytes())
    }
    fn post_form(&self, _: &str, _: &str, _: &str) -> Result<Vec<u8>, String> {
        Err("no token exchange in this test".to_string())
    }
}

fn sso(issuer: &str, redirect_url: &str) -> Sso<Discovery> {
    Sso::new(
        Config {
            issuer: issuer.to_string(),
            client_id: "c".to_string(),
            client_secret: Credential::new("s"),
            redirect_url: redirect_url.to_string(),
            admin_group: "g".to_string(),
        },
        Discovery(issuer.to_string()),
    )
}

fn https() -> Sso<Discovery> {
    sso("https://idp.test", "https://sluis.test/sso/callback")
}

fn loopback() -> Sso<Discovery> {
    sso("http://127.0.0.1:9", "http://127.0.0.1:7274/sso/callback")
}

/// What one request through the guard answered, and what the log heard.
struct Answer {
    response: Response,
    noted: Vec<String>,
}

impl Answer {
    fn set_cookies(&self) -> Vec<&str> {
        let all = self.response.headers.iter();
        all.filter(|(k, _)| k == "Set-Cookie")
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// The one cookie set under `name`.
    fn cookie(&self, name: &str) -> Option<&str> {
        let prefix = format!("{name}=");
        let mut found = self
            .set_cookies()
            .into_iter()
            .filter(|c| c.starts_with(&prefix));
        found.next()
    }

    /// The `state` the sign-in began with, from the redirect to the provider.
    fn state(&self) -> String {
        let to = self
            .response
            .headers
            .iter()
            .find(|(k, _)| k == "Location")
            .map(|(_, v)| v.as_str())
            .unwrap_or_default();
        let tail = to.split("state=").nth(1).unwrap_or_default();
        tail.split('&').next().unwrap_or_default().to_string()
    }
}

fn call<H: Http>(sso: &Sso<H>, method: &str, path: &str, headers: &[(&str, &str)]) -> Answer {
    let mut head = RequestHead::get(path);
    head.method = method.to_string();
    for (k, v) in headers {
        head.headers.push((k.to_string(), v.to_string()));
    }
    let request = Request {
        head,
        body: Vec::new(),
        peer: Peer::default(),
    };
    let noted = RefCell::new(Vec::new());
    let response = signin::guard(
        sso,
        &request,
        2_000,
        &|why| noted.borrow_mut().push(why.to_string()),
        |_, _| unreachable!("no session: the inner handler must not run"),
    );
    Answer {
        response,
        noted: noted.into_inner(),
    }
}

fn callback<H: Http>(sso: &Sso<H>, state: &str, cookie: Option<&str>) -> Answer {
    let path = format!("/sso/callback?state={state}&code=c");
    match cookie {
        Some(c) => call(sso, "GET", &path, &[("Cookie", c)]),
        None => call(sso, "GET", &path, &[]),
    }
}

#[test]
fn over_https_the_state_cookie_is_host_prefixed_and_at_the_root() {
    let login = call(&https(), "GET", "/sso/login", &[]);
    assert_eq!(login.response.status, 303);
    let cookie = login.cookie("__Host-sluis_sso_state").unwrap_or_default();
    for part in [
        "Path=/;",
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
        "Max-Age=600",
    ] {
        assert!(cookie.contains(part), "{part} missing from {cookie}");
    }
    // `__Host-` forbids a Domain, and the cookie is the browser's own.
    assert!(!cookie.contains("Domain"), "{cookie}");
    assert!(login.cookie("sluis_sso_state").is_none());
}

#[test]
fn over_loopback_http_the_cookie_names_stay_plain() {
    let sso = loopback();
    let login = call(&sso, "GET", "/sso/login", &[]);
    let cookie = login.cookie("sluis_sso_state").unwrap_or_default();
    assert!(cookie.contains("Path=/;"), "{cookie}");
    assert!(!cookie.contains("Secure"), "{cookie}");
    assert!(login.cookie("__Host-sluis_sso_state").is_none());
    // The plain name is the one read back, so the sign-in goes on.
    let state = login.state();
    let back = callback(&sso, &state, Some(&format!("sluis_sso_state={state}")));
    assert_eq!(back.noted.len(), 1);
    let first = back.noted.first();
    assert!(
        first.is_some_and(|n| n.starts_with("provider:")),
        "{first:?}"
    );
}

#[test]
fn a_callback_whose_cookie_holds_the_state_goes_on_to_the_provider() {
    let sso = https();
    let state = call(&sso, "GET", "/sso/login", &[]).state();
    assert!(!state.is_empty());
    let back = callback(
        &sso,
        &state,
        Some(&format!("__Host-sluis_sso_state={state}")),
    );
    assert_eq!(back.response.status, 403);
    assert_eq!(back.noted.len(), 1);
    let first = back.noted.first();
    assert!(
        first.is_some_and(|n| n.starts_with("provider:")),
        "{first:?}"
    );
}

#[test]
fn a_callback_whose_cookie_differs_is_refused_as_a_state_mismatch() {
    let sso = https();
    let state = call(&sso, "GET", "/sso/login", &[]).state();
    let mut flipped = state.clone();
    flipped.pop();
    flipped.push('!');
    let mismatches = [
        // The same length, one character apart.
        Some(format!("__Host-sluis_sso_state={flipped}")),
        // A different length.
        Some(format!("__Host-sluis_sso_state={state}x")),
        Some("__Host-sluis_sso_state=".to_string()),
        // The plain name is not read over https: a sibling site could set it.
        Some(format!("sluis_sso_state={state}")),
        None,
    ];
    for cookie in mismatches {
        let back = callback(&sso, &state, cookie.as_deref());
        assert_eq!(back.response.status, 403, "{cookie:?}");
        assert_eq!(back.noted, ["unknown or expired state"], "{cookie:?}");
    }
}

#[test]
fn a_refused_callback_clears_the_state_cookie() {
    let sso = https();
    let state = call(&sso, "GET", "/sso/login", &[]).state();
    // Refused for its state, and refused by the provider.
    let wrong = callback(&sso, &state, Some("__Host-sluis_sso_state=other"));
    let right = callback(
        &sso,
        &state,
        Some(&format!("__Host-sluis_sso_state={state}")),
    );
    for back in [wrong, right] {
        assert_eq!(back.response.status, 403);
        let cleared = back.cookie("__Host-sluis_sso_state").unwrap_or_default();
        for part in ["__Host-sluis_sso_state=;", "Max-Age=0", "Path=/;", "Secure"] {
            assert!(cleared.contains(part), "{part} missing from {cleared}");
        }
        // No session is handed to a refused sign-in.
        assert!(back.cookie("__Host-sluis_session").is_none());
    }
}

#[test]
fn a_refused_login_sets_no_cookie() {
    // The provider's discovery is for another issuer: the login is refused.
    let broken = Sso::new(
        Config {
            issuer: "https://idp.test".to_string(),
            client_id: "c".to_string(),
            client_secret: Credential::new("s"),
            redirect_url: "https://sluis.test/sso/callback".to_string(),
            admin_group: "g".to_string(),
        },
        Discovery("https://other.test".to_string()),
    );
    let login = call(&broken, "GET", "/sso/login", &[]);
    assert_eq!(login.response.status, 403);
    assert!(login.set_cookies().is_empty());
}

#[test]
fn logout_clears_the_session_cookie_under_its_scheme_name() {
    let origin = [("Origin", "https://sluis.test")];
    let out = call(&https(), "POST", "/sso/logout", &origin);
    let cleared = out.cookie("__Host-sluis_session").unwrap_or_default();
    for part in ["Max-Age=0", "Path=/;", "Secure"] {
        assert!(cleared.contains(part), "{part} missing from {cleared}");
    }
    let plain = call(
        &loopback(),
        "POST",
        "/sso/logout",
        &[("Origin", "http://127.0.0.1:7274")],
    );
    assert!(
        plain
            .cookie("sluis_session")
            .is_some_and(|c| !c.contains("Secure"))
    );
}

#[test]
fn a_session_cookie_of_the_wrong_name_is_no_session() {
    // Over https only the `__Host-` name counts; a token under the plain name
    // gets the sign-in redirect even if it were valid.
    let out = call(&https(), "GET", "/", &[("Cookie", "sluis_session=tok")]);
    assert_eq!(out.response.status, 303);
    let json = call(
        &https(),
        "GET",
        "/stats.json",
        &[("Cookie", "sluis_session=tok")],
    );
    assert_eq!(json.response.status, 401);
}
