//! Okta sign-in for the web screens (#236, ADR-0008, ADR-0022): OpenID Connect
//! authorization code flow with PKCE, modelled on FRANK's `sso.rs`.
//!
//! Only the ID token is read: RS256 signature against the provider's keys,
//! then `iss`, `aud`, `azp`, `exp`, `nonce` and `sub`. Authorization comes
//! from the `groups` claim alone, never from the e-mail address: a person
//! signs in only when the admin group is in it, and a missing or unreadable
//! claim is a refusal. Sessions are opaque random cookies; only their SHA-256
//! is kept, in memory, so a restart signs everyone out.
//!
//! The provider is reached through [`Http`], so tests use a stand-in.

use crate::http::Limits;
use crate::http::client;
use crate::http::tls::TlsClient;
use crate::json::{self, Value};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

/// How long a sign-in may take between the redirect and the callback.
const LOGIN_SECS: i64 = 600;
/// At most this many sign-ins in progress; a flood is refused, not remembered.
const MAX_LOGINS: usize = 1_000;
/// A session lasts this long (8 hours), then the person signs in again.
pub const SESSION_SECS: i64 = 8 * 3600;
/// At most this many sessions at once.
const MAX_SESSIONS: usize = 1_000;
/// An unknown key id refetches the key set, at most this often.
const KEYS_REFETCH_SECS: i64 = 60;

/// A secret that never prints.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential(String);

impl Credential {
    /// Wrap a secret.
    #[mvl::total]
    pub fn new(value: &str) -> Credential {
        Credential(value.to_string())
    }
}

impl fmt::Debug for Credential {
    #[mvl::total]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential(***)")
    }
}

/// The sign-in settings (`server.toml`, `sso-*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The authorization server, e.g. `https://org.okta-emea.com/oauth2/default`.
    pub issuer: String,
    /// The client id of the Okta application.
    pub client_id: String,
    /// The client secret, read from a file.
    pub client_secret: Credential,
    /// Where the provider sends the browser back: the public origin plus `/sso/callback`.
    pub redirect_url: String,
    /// The group whose members may sign in.
    pub admin_group: String,
}

/// An address that is https, or plain http to the loopback (tests only).
#[mvl::total]
fn secure_url(url: &str) -> bool {
    if url.chars().any(|c| c.is_control() || c == ' ') {
        return false;
    }
    if url.starts_with("https://") {
        return true;
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', ':']).next().unwrap_or("");
    matches!(host, "127.0.0.1" | "localhost")
}

/// `scheme://host[:port]` of an address.
#[mvl::total]
fn origin_of(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let host = rest.split('/').next().unwrap_or("");
    format!("{scheme}://{host}")
}

impl Config {
    /// Refuse settings that can't work: an issuer or redirect that isn't
    /// https (a loopback is the one exception), a redirect that isn't
    /// `/sso/callback`, an empty id, secret or group.
    #[mvl::total]
    pub fn check(&self) -> Result<(), String> {
        if !secure_url(&self.issuer) {
            return Err("sso-issuer must be an https address".to_string());
        }
        if !secure_url(&self.redirect_url) {
            return Err("sso-redirect-url must be an https address".to_string());
        }
        if !self.redirect_url.ends_with("/sso/callback") {
            return Err("sso-redirect-url must end /sso/callback".to_string());
        }
        let blank = [
            self.client_id.trim().is_empty(),
            self.client_secret.0.trim().is_empty(),
            self.admin_group.trim().is_empty(),
        ];
        if blank.contains(&true) {
            return Err("sso needs a client id, a client secret and an admin group".to_string());
        }
        Ok(())
    }

    /// The origin of the redirect URL, which a write's `Origin` must equal.
    #[mvl::total]
    pub fn origin(&self) -> String {
        let rest = self
            .redirect_url
            .split_once("://")
            .map_or(("https", ""), |(scheme, rest)| (scheme, rest));
        let host = rest.1.split('/').next().unwrap_or("");
        format!("{}://{host}", rest.0)
    }

    /// Whether cookies carry `Secure`.
    #[mvl::total]
    pub fn secure(&self) -> bool {
        self.redirect_url.starts_with("https://")
    }
}

/// Why a sign-in was refused. The browser is told only that it was refused;
/// the reason goes to the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The `state` was unknown, used, or too old.
    State,
    /// The provider could not be reached or answered something unusable.
    Provider(String),
    /// The ID token failed a check.
    Token(String),
    /// The person is not in the admin group.
    NotInGroup,
}

impl fmt::Display for Refusal {
    #[mvl::total]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::State => f.write_str("unknown or expired state"),
            Refusal::Provider(why) => write!(f, "provider: {why}"),
            Refusal::Token(why) => write!(f, "token: {why}"),
            Refusal::NotInGroup => f.write_str("not in the admin group"),
        }
    }
}

/// How the sign-in talks to the provider.
pub trait Http: Send + Sync {
    /// `GET url`, the body of a 200 answer.
    fn get(&self, url: &str) -> Result<Vec<u8>, String>;
    /// `POST url` with a form body and a Basic authorization value.
    fn post_form(&self, url: &str, basic: &str, body: &str) -> Result<Vec<u8>, String>;
}

/// The real network: https through rustls, plain http only to a loopback.
pub struct Network {
    tls: TlsClient,
}

impl Network {
    /// A client with the compiled-in roots.
    #[mvl::partial]
    pub fn new() -> Result<Network, String> {
        Ok(Network {
            tls: TlsClient::with_mozilla_roots()?,
        })
    }
}

/// `https://host[:port]/path` as its parts; `plain` for http.
#[mvl::total]
fn split_url(url: &str) -> Option<(bool, String, u16, String)> {
    let (plain, rest) = match url.split_once("://")? {
        ("https", rest) => (false, rest),
        ("http", rest) => (true, rest),
        _ => return None,
    };
    let authority = rest.split('/').next().unwrap_or("");
    let path = rest.find('/').map_or("/".to_string(), |i| {
        rest.get(i..).unwrap_or("/").to_string()
    });
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().ok()?),
        None => (authority, if plain { 80 } else { 443 }),
    };
    (!host.is_empty()).then(|| (plain, host.to_string(), port, path))
}

impl Http for Network {
    #[mvl::partial]
    fn get(&self, url: &str) -> Result<Vec<u8>, String> {
        let (plain, host, port, path) = split_url(url).ok_or("bad address")?;
        let limits = Limits::standard();
        let answer = if plain {
            client::fetch_plain(&host, port, &path, &[], &limits)
        } else {
            client::fetch(&self.tls, &host, port, &path, &[], &limits)
        }
        .map_err(|e| format!("{e:?}"))?;
        (answer.status == 200)
            .then_some(answer.body)
            .ok_or_else(|| format!("status {}", answer.status))
    }

    #[mvl::partial]
    fn post_form(&self, url: &str, basic: &str, body: &str) -> Result<Vec<u8>, String> {
        let (plain, host, port, path) = split_url(url).ok_or("bad address")?;
        let limits = Limits::standard();
        let headers = [
            (
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            ),
            ("Accept".to_string(), "application/json".to_string()),
            ("Authorization".to_string(), format!("Basic {basic}")),
        ];
        let tls = (!plain).then_some(&self.tls);
        let answer = client::post_via(tls, &host, port, &path, &headers, body.as_bytes(), &limits)
            .map_err(|e| format!("{e:?}"))?;
        (answer.status == 200)
            .then_some(answer.body.clone())
            .ok_or_else(|| {
                // The provider's error code (invalid_grant, ...) says why; it
                // never carries the secret.
                let why = json::parse(&answer.body)
                    .ok()
                    .and_then(|d| d.get("error").and_then(Value::as_str).map(str::to_string))
                    .filter(|e| {
                        e.len() <= 40 && e.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                    })
                    .map_or(String::new(), |e| format!(" {e}"));
                format!("status {}{why}", answer.status)
            })
    }
}

/// Percent-encode a form value (RFC 3986 unreserved characters stay).
#[mvl::total]
pub fn form_encode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if matches!(b, b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Base64url without padding, as JWTs write it.
#[mvl::total]
fn b64url(bytes: &[u8]) -> String {
    crate::hash::to_base64(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

/// The bytes a base64url string spells, with or without padding.
#[mvl::total]
fn unb64url(text: &str) -> Option<Vec<u8>> {
    let mut standard = text
        .trim_end_matches('=')
        .replace('-', "+")
        .replace('_', "/");
    let pad = 4usize.saturating_sub(standard.len() & 3) & 3;
    standard.push_str(&"=".repeat(pad));
    crate::hash::from_base64(&standard)
}

/// `n` random bytes as base64url.
#[mvl::partial]
fn random(n: usize) -> Result<String, Refusal> {
    let mut bytes = vec![0u8; n];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Refusal::Provider("no system randomness".to_string()))?;
    Ok(b64url(&bytes))
}

/// The session id a log row names a dashboard session by (#472): the first
/// 16 hex digits of the hash the store keeps. It identifies the session in
/// the logs and can't be turned back into the cookie.
#[mvl::total]
pub fn session_id(token: &str) -> String {
    hashed(token).chars().take(16).collect()
}

/// The SHA-256 of a session token, hex: what the store keeps.
#[mvl::total]
fn hashed(token: &str) -> String {
    digest(&SHA256, token.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// What discovery named.
#[derive(Debug, Clone)]
struct Provider {
    authorize: String,
    token: String,
    keys: String,
    /// Where the provider ends its own session, if it says (OIDC RP-initiated logout).
    end_session: Option<String>,
}

/// One RSA signing key of the provider.
#[derive(Debug, Clone)]
struct Key {
    kid: String,
    n: Vec<u8>,
    e: Vec<u8>,
}

#[derive(Debug, Default)]
struct KeySet {
    keys: Vec<Key>,
    fetched: Option<i64>,
}

struct Login {
    nonce: String,
    verifier: String,
    expires: i64,
}

/// The sign-in: provider, keys, logins in progress, sessions.
pub struct Sso<H> {
    config: Config,
    http: H,
    provider: Mutex<Option<Provider>>,
    keys: Mutex<KeySet>,
    logins: Mutex<HashMap<String, Login>>,
    /// Session (hashed cookie value) to its expiry, the person's `sub` and
    /// the ID token the provider needs to end its own session.
    sessions: Mutex<HashMap<String, (i64, String, String)>>,
}

/// A held lock, or its data even if a thread panicked while holding it: the
/// maps are always left whole.
#[mvl::total]
fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl<H: Http> Sso<H> {
    /// Sign-in with these settings, talking to the provider through `http`.
    #[mvl::partial]
    pub fn new(config: Config, http: H) -> Sso<H> {
        Sso {
            config,
            http,
            provider: Mutex::new(None),
            keys: Mutex::new(KeySet::default()),
            logins: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// The settings.
    #[mvl::total]
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Discovery, once, at the first sign-in, so the provider being down
    /// never stops the server from starting.
    #[mvl::partial]
    fn provider(&self) -> Result<Provider, Refusal> {
        if let Some(found) = locked(&self.provider).clone() {
            return Ok(found);
        }
        let issuer = self.config.issuer.trim_end_matches('/');
        let body = self
            .http
            .get(&format!("{issuer}/.well-known/openid-configuration"))
            .map_err(Refusal::Provider)?;
        let doc =
            json::parse(&body).map_err(|_| Refusal::Provider("discovery is not JSON".into()))?;
        let field = |name: &str| {
            doc.get(name)
                .and_then(Value::as_str)
                .map(str::to_string)
                .filter(|v| secure_url(v))
                .filter(|v| origin_of(v) == origin_of(issuer))
                .ok_or_else(|| Refusal::Provider(format!("discovery has no usable {name}")))
        };
        let named = doc.get("issuer").and_then(Value::as_str).unwrap_or("");
        if named.trim_end_matches('/') != issuer {
            return Err(Refusal::Provider("discovery names another issuer".into()));
        }
        let found = Provider {
            authorize: field("authorization_endpoint")?,
            token: field("token_endpoint")?,
            keys: field("jwks_uri")?,
            end_session: field("end_session_endpoint").ok(),
        };
        *locked(&self.provider) = Some(found.clone());
        Ok(found)
    }

    /// Start a sign-in: the address to send the browser to, and the `state`
    /// (which the browser also keeps in a cookie).
    #[mvl::partial]
    pub fn begin(&self, now: i64) -> Result<(String, String), Refusal> {
        let provider = self.provider()?;
        let (state, nonce, verifier) = (random(16)?, random(16)?, random(32)?);
        let challenge = b64url(digest(&SHA256, verifier.as_bytes()).as_ref());
        {
            let mut logins = locked(&self.logins);
            logins.retain(|_, l| l.expires > now);
            if logins.len() >= MAX_LOGINS {
                return Err(Refusal::State);
            }
            logins.insert(
                state.clone(),
                Login {
                    nonce: nonce.clone(),
                    verifier,
                    expires: now.saturating_add(LOGIN_SECS),
                },
            );
        }
        let joiner = if provider.authorize.contains('?') {
            '&'
        } else {
            '?'
        };
        let url = format!(
            "{}{joiner}response_type=code&client_id={}&redirect_uri={}&scope=openid%20email%20profile&state={state}&nonce={nonce}&code_challenge={challenge}&code_challenge_method=S256",
            provider.authorize,
            form_encode(&self.config.client_id),
            form_encode(&self.config.redirect_url),
        );
        Ok((url, state))
    }

    /// Finish a sign-in: trade the code, check the ID token and the group,
    /// and open a session. Returns the session's cookie value.
    #[mvl::partial]
    pub fn finish(&self, state: &str, code: &str, now: i64) -> Result<String, Refusal> {
        let login = locked(&self.logins).remove(state).ok_or(Refusal::State)?;
        if login.expires <= now {
            return Err(Refusal::State);
        }
        let provider = self.provider()?;
        let basic = crate::hash::to_base64(
            format!(
                "{}:{}",
                form_encode(&self.config.client_id),
                form_encode(&self.config.client_secret.0)
            )
            .as_bytes(),
        );
        let form = format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={}",
            form_encode(code),
            form_encode(&self.config.redirect_url),
            form_encode(&login.verifier),
        );
        let answer = self
            .http
            .post_form(&provider.token, &basic, &form)
            .map_err(Refusal::Provider)?;
        let doc = json::parse(&answer)
            .map_err(|_| Refusal::Provider("token answer is not JSON".into()))?;
        let id_token = doc
            .get("id_token")
            .and_then(Value::as_str)
            .ok_or_else(|| Refusal::Provider("no id_token".into()))?;
        let claims = self.verify(id_token, &login.nonce, now, &provider)?;
        let groups: Vec<&str> = match claims.get("groups") {
            Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !groups.contains(&self.config.admin_group.as_str()) {
            return Err(Refusal::NotInGroup);
        }
        let sub = claims
            .get("sub")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Refusal::Token("no sub claim".to_string()))?
            .to_string();
        let token = random(32)?;
        let mut sessions = locked(&self.sessions);
        sessions.retain(|_, (expires, _, _)| *expires > now);
        if sessions.len() >= MAX_SESSIONS {
            return Err(Refusal::State);
        }
        sessions.insert(
            hashed(&token),
            (now.saturating_add(SESSION_SECS), sub, id_token.to_string()),
        );
        Ok(token)
    }

    /// Whether this cookie value is a live session.
    #[mvl::total]
    pub fn allows(&self, token: &str, now: i64) -> bool {
        self.who(token, now).is_some()
    }

    /// The `sub` of the person behind a live session: who a change is
    /// recorded against.
    #[mvl::total]
    pub fn who(&self, token: &str, now: i64) -> Option<String> {
        locked(&self.sessions)
            .get(&hashed(token))
            .filter(|(expires, _, _)| *expires > now)
            .map(|(_, sub, _)| sub.clone())
    }

    /// End a session. Returns where to send the browser to end the
    /// provider's session too, when the provider has such an endpoint: the
    /// person is then signed out of Okta as well, not just of sluis.
    #[mvl::total]
    pub fn end(&self, token: &str) -> Option<String> {
        let (_, _, id_token) = locked(&self.sessions).remove(&hashed(token))?;
        let end = locked(&self.provider).as_ref()?.end_session.clone()?;
        Some(format!(
            "{end}?id_token_hint={}&post_logout_redirect_uri={}",
            form_encode(&id_token),
            form_encode(&format!("{}/signed-out", self.config.origin()))
        ))
    }

    /// The ID token's checks, in order: form, algorithm, signature, then the
    /// claims. Returns the claims.
    #[mvl::partial]
    fn verify(
        &self,
        jwt: &str,
        nonce: &str,
        now: i64,
        provider: &Provider,
    ) -> Result<Value, Refusal> {
        let bad = |why: &str| Refusal::Token(why.to_string());
        let mut parts = jwt.split('.');
        let (Some(head), Some(body), Some(sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(bad("not three parts"));
        };
        let header = unb64url(head)
            .and_then(|b| json::parse(&b).ok())
            .ok_or_else(|| bad("header unreadable"))?;
        if header.get("alg").and_then(Value::as_str) != Some("RS256") {
            return Err(bad("algorithm is not RS256"));
        }
        let kid = header.get("kid").and_then(Value::as_str);
        let key = self.key(kid, now, provider)?;
        let signature = unb64url(sig).ok_or_else(|| bad("signature unreadable"))?;
        RsaPublicKeyComponents {
            n: &key.n,
            e: &key.e,
        }
        .verify(
            &RSA_PKCS1_2048_8192_SHA256,
            format!("{head}.{body}").as_bytes(),
            &signature,
        )
        .map_err(|_| bad("signature does not verify"))?;
        let claims = unb64url(body)
            .and_then(|b| json::parse(&b).ok())
            .ok_or_else(|| bad("claims unreadable"))?;
        check_claims(&self.config, &claims, nonce, now)?;
        Ok(claims)
    }

    /// The provider's key for this id. A token with no id takes the one key
    /// there is; an unknown id refetches the set, at most once a minute.
    #[mvl::partial]
    fn key(&self, kid: Option<&str>, now: i64, provider: &Provider) -> Result<Key, Refusal> {
        let find = |set: &KeySet| match kid {
            Some(kid) => set.keys.iter().find(|k| k.kid == kid).cloned(),
            None => (set.keys.len() == 1)
                .then(|| set.keys.first().cloned())
                .flatten(),
        };
        {
            let set = locked(&self.keys);
            if let Some(key) = find(&set) {
                return Ok(key);
            }
            if set
                .fetched
                .is_some_and(|at| now < at.saturating_add(KEYS_REFETCH_SECS))
            {
                return Err(Refusal::Token("unknown signing key".into()));
            }
        }
        let body = self.http.get(&provider.keys).map_err(Refusal::Provider)?;
        let doc = json::parse(&body).map_err(|_| Refusal::Provider("keys are not JSON".into()))?;
        let keys: Vec<Key> = match doc.get("keys") {
            Some(Value::Array(items)) => items.iter().filter_map(read_key).collect(),
            _ => Vec::new(),
        };
        let mut set = locked(&self.keys);
        *set = KeySet {
            keys,
            fetched: Some(now),
        };
        find(&set).ok_or_else(|| Refusal::Token("unknown signing key".into()))
    }
}

/// The ID token's claims against this client: issuer, audience, authorized
/// party, times, nonce and subject.
#[mvl::total]
fn check_claims(config: &Config, claims: &Value, nonce: &str, now: i64) -> Result<(), Refusal> {
    let bad = |why: &str| Refusal::Token(why.to_string());
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    let issuer = config.issuer.trim_end_matches('/');
    if text("iss").map(|v| v.trim_end_matches('/')) != Some(issuer) {
        return Err(bad("wrong issuer"));
    }
    check_audience(claims, config.client_id.as_str())?;
    check_times(claims, now)?;
    if text("nonce") != Some(nonce) {
        return Err(bad("wrong nonce"));
    }
    if text("sub").is_none_or(str::is_empty) {
        return Err(bad("no sub"));
    }
    Ok(())
}

/// `aud` names the client; with several audiences `azp` must be there and be
/// the client too.
#[mvl::total]
fn check_audience(claims: &Value, client: &str) -> Result<(), Refusal> {
    let bad = |why: &str| Refusal::Token(why.to_string());
    let azp = claims.get("azp").and_then(Value::as_str);
    let audience = match claims.get("aud") {
        Some(Value::String(one)) => one.as_str() == client,
        Some(Value::Array(many)) => many.iter().any(|v| v.as_str() == Some(client)),
        _ => false,
    };
    if !audience {
        return Err(bad("wrong audience"));
    }
    if let Some(Value::Array(many)) = claims.get("aud") {
        if many.len() > 1 {
            if azp.is_none() {
                return Err(bad("several audiences and no azp"));
            }
        }
    }
    if azp.is_some_and(|azp| azp != client) {
        return Err(bad("wrong authorized party"));
    }
    Ok(())
}

/// `exp` is there and in the future; `nbf`, when there, is not (beyond a
/// minute of skew) in the future.
#[mvl::total]
fn check_times(claims: &Value, now: i64) -> Result<(), Refusal> {
    let bad = |why: &str| Refusal::Token(why.to_string());
    // `as` from f64: a huge or negative exp saturates, and fails the next test.
    let expires = match claims.get("exp") {
        Some(Value::Number(n)) => *n as i64,
        _ => return Err(bad("no exp")),
    };
    if expires <= now {
        return Err(bad("expired"));
    }
    if let Some(Value::Number(n)) = claims.get("nbf") {
        if *n as i64 > now.saturating_add(60) {
            return Err(bad("not yet valid"));
        }
    }
    Ok(())
}

/// One RSA signing key from a key set; anything else is left out.
#[mvl::total]
fn read_key(item: &Value) -> Option<Key> {
    let text = |name: &str| item.get(name).and_then(Value::as_str);
    if text("kty") != Some("RSA") {
        return None;
    }
    if let Some(usage) = text("use") {
        if usage != "sig" {
            return None;
        }
    }
    let kid = text("kid")?;
    if kid.is_empty() {
        return None;
    }
    Some(Key {
        kid: kid.to_string(),
        n: unb64url(text("n")?)?,
        e: unb64url(text("e")?)?,
    })
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
    use std::sync::Arc;

    const ISSUER: &str = "https://idp.test/oauth2/default";
    const CLIENT: &str = "client-1";
    const NOW: i64 = 1_800_000_000;

    #[mvl::partial]
    fn key_pair() -> RsaKeyPair {
        let dir = std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir");
        let der =
            std::fs::read(format!("{dir}/../../tests/fixtures/sso-test-key.pk8")).expect("fixture");
        RsaKeyPair::from_pkcs8(&der).expect("fixture key")
    }

    #[mvl::partial]
    fn jwt(claims: &str, alg: &str, kid: &str) -> String {
        let head = b64url(format!("{{\"alg\":\"{alg}\",\"kid\":\"{kid}\"}}").as_bytes());
        let body = b64url(claims.as_bytes());
        let pair = key_pair();
        let mut sig = vec![0u8; pair.public().modulus_len()];
        pair.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            format!("{head}.{body}").as_bytes(),
            &mut sig,
        )
        .expect("sign");
        format!("{head}.{body}.{}", b64url(&sig))
    }

    #[mvl::partial]
    fn claims(extra: &str) -> String {
        format!(
            "{{\"iss\":\"{ISSUER}\",\"aud\":\"{CLIENT}\",\"exp\":{},\"nonce\":\"NONCE\",\"sub\":\"u1\"{extra}}}",
            NOW + 300
        )
    }

    /// A provider that answers with one fixed ID token.
    struct Idp {
        id_token: Mutex<String>,
        gets: Arc<Mutex<Vec<String>>>,
        posts: Arc<Mutex<Vec<(String, String, String)>>>,
    }

    impl Http for Idp {
        #[mvl::partial]
        fn get(&self, url: &str) -> Result<Vec<u8>, String> {
            self.gets.lock().unwrap().push(url.to_string());
            let pair = key_pair();
            let public: ring::rsa::PublicKeyComponents<Vec<u8>> = pair.public().into();
            let jwks = format!(
                "{{\"keys\":[{{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"k1\",\"n\":\"{}\",\"e\":\"{}\"}}]}}",
                b64url(&public.n),
                b64url(&public.e)
            );
            if url.ends_with("/jwks") {
                return Ok(jwks.into_bytes());
            }
            Ok(format!(
                "{{\"issuer\":\"{ISSUER}\",\"authorization_endpoint\":\"https://idp.test/authorize\",\"token_endpoint\":\"https://idp.test/token\",\"jwks_uri\":\"https://idp.test/jwks\"}}"
            )
            .into_bytes())
        }

        #[mvl::partial]
        fn post_form(&self, url: &str, basic: &str, body: &str) -> Result<Vec<u8>, String> {
            self.posts
                .lock()
                .unwrap()
                .push((url.to_string(), basic.to_string(), body.to_string()));
            Ok(format!("{{\"id_token\":\"{}\"}}", self.id_token.lock().unwrap()).into_bytes())
        }
    }

    type Gets = Arc<Mutex<Vec<String>>>;
    type Posts = Arc<Mutex<Vec<(String, String, String)>>>;

    #[mvl::partial]
    fn sso_with(id_token: &str) -> (Sso<Idp>, Gets, Posts) {
        let gets = Arc::new(Mutex::new(Vec::new()));
        let posts = Arc::new(Mutex::new(Vec::new()));
        let idp = Idp {
            id_token: Mutex::new(id_token.to_string()),
            gets: Arc::clone(&gets),
            posts: Arc::clone(&posts),
        };
        let config = Config {
            issuer: ISSUER.to_string(),
            client_id: CLIENT.to_string(),
            client_secret: Credential::new("s3cret"),
            redirect_url: "https://sluis.test/sso/callback".to_string(),
            admin_group: "sluis-admins".to_string(),
        };
        (Sso::new(config, idp), gets, posts)
    }

    /// A signed-in flow in one go: begin, learn the nonce, sign a token with it.
    #[mvl::partial]
    fn flow(
        extra: &str,
        alg: &str,
        kid: &str,
        tweak: impl Fn(String) -> String,
    ) -> (Sso<Idp>, Result<String, Refusal>) {
        let (sso, _, _) = sso_with("");
        let (url, state) = sso.begin(NOW).expect("begin");
        let nonce = url
            .split("nonce=")
            .nth(1)
            .and_then(|r| r.split('&').next())
            .unwrap()
            .to_string();
        let token = jwt(&tweak(claims(extra)).replace("NONCE", &nonce), alg, kid);
        // Swap the stand-in's token by rebuilding it around the same logins.
        let rebuilt = Sso {
            http: Idp {
                id_token: Mutex::new(token),
                gets: Arc::new(Mutex::new(Vec::new())),
                posts: Arc::new(Mutex::new(Vec::new())),
            },
            config: sso.config.clone(),
            provider: Mutex::new(None),
            keys: Mutex::new(KeySet::default()),
            logins: Mutex::new(std::mem::take(&mut *locked(&sso.logins))),
            sessions: Mutex::new(HashMap::new()),
        };
        let result = rebuilt.finish(&state, "code", NOW);
        (rebuilt, result)
    }

    type Case = (
        &'static str,
        &'static str,
        &'static str,
        fn(String) -> String,
    );

    const MEMBER: &str = ",\"groups\":[\"sluis-admins\"]";

    #[test]
    #[mvl::partial]
    fn a_member_gets_a_session_that_ends() {
        let (sso, result) = flow(MEMBER, "RS256", "k1", |c| c);
        let token = result.expect("signed in");
        assert!(sso.allows(&token, NOW));
        assert!(!sso.allows(&token, NOW + SESSION_SECS + 1));
        sso.end(&token);
        assert!(!sso.allows(&token, NOW));
        assert!(!sso.allows("made-up", NOW));
    }

    #[test]
    #[mvl::partial]
    fn someone_outside_the_group_is_refused() {
        for extra in [
            "",
            ",\"groups\":[\"frank-admins\"]",
            ",\"groups\":\"sluis-admins\"",
            ",\"groups\":[]",
        ] {
            let (_, result) = flow(extra, "RS256", "k1", |c| c);
            assert_eq!(result, Err(Refusal::NotInGroup), "{extra}");
        }
    }

    #[test]
    #[mvl::partial]
    fn email_never_grants_access() {
        let (_, result) = flow(
            ",\"email\":\"a@b.c\",\"email_verified\":true",
            "RS256",
            "k1",
            |c| c,
        );
        assert_eq!(result, Err(Refusal::NotInGroup));
    }

    #[test]
    #[mvl::partial]
    fn a_bad_token_is_refused() {
        let cases: [Case; 9] = [
            (MEMBER, "HS256", "k1", |c| c),
            (MEMBER, "none", "k1", |c| c),
            (MEMBER, "RS256", "other", |c| c),
            (MEMBER, "RS256", "k1", |c| {
                c.replace(ISSUER, "https://evil.test")
            }),
            (MEMBER, "RS256", "k1", |c| c.replace(CLIENT, "someone-else")),
            (MEMBER, "RS256", "k1", |c| {
                c.replace("\"sub\":\"u1\"", "\"sub\":\"\"")
            }),
            (MEMBER, "RS256", "k1", |c| {
                c.replace("\"nonce\":\"NONCE\"", "\"nonce\":\"other\"")
            }),
            (MEMBER, "RS256", "k1", |c| {
                c.replace(
                    &format!("\"exp\":{}", NOW + 300),
                    &format!("\"exp\":{}", NOW - 1),
                )
            }),
            (MEMBER, "RS256", "k1", |c| {
                c.replace("\"sub\"", "\"azp\":\"other\",\"sub\"")
            }),
        ];
        for (i, (extra, alg, kid, tweak)) in cases.iter().enumerate() {
            let (_, result) = flow(extra, alg, kid, tweak);
            assert!(
                matches!(result, Err(Refusal::Token(_))),
                "case {i}: {result:?}"
            );
        }
    }

    #[test]
    #[mvl::partial]
    fn a_tampered_token_is_refused() {
        let (sso, _, _) = sso_with("");
        let provider = sso.provider().expect("provider");
        let good = jwt(&claims(MEMBER).replace("NONCE", "n"), "RS256", "k1");
        assert!(sso.verify(&good, "n", NOW, &provider).is_ok());
        let mut parts: Vec<String> = good.split('.').map(str::to_string).collect();
        parts[1] = b64url(
            claims(",\"groups\":[\"sluis-admins\",\"x\"]")
                .replace("NONCE", "n")
                .as_bytes(),
        );
        assert!(sso.verify(&parts.join("."), "n", NOW, &provider).is_err());
        assert!(sso.verify("a.b", "n", NOW, &provider).is_err());
        assert!(sso.verify("a.b.c.d", "n", NOW, &provider).is_err());
    }

    #[test]
    #[mvl::partial]
    fn a_state_is_used_once_and_expires() {
        let (sso, _, _) = sso_with("");
        let (_, state) = sso.begin(NOW).expect("begin");
        assert_eq!(sso.finish("unknown", "c", NOW), Err(Refusal::State));
        assert_eq!(
            sso.finish(&state, "c", NOW + LOGIN_SECS + 1),
            Err(Refusal::State)
        );
        assert_eq!(
            sso.finish(&state, "c", NOW),
            Err(Refusal::State),
            "already used"
        );
    }

    #[test]
    #[mvl::partial]
    fn the_secret_goes_in_basic_auth_never_the_form_and_never_prints() {
        let (sso, _, posts) = sso_with("x.y.z");
        let (_, state) = sso.begin(NOW).expect("begin");
        assert!(sso.finish(&state, "the-code", NOW).is_err());
        let sent = posts.lock().unwrap();
        let (url, basic, body) = sent.first().expect("posted");
        assert_eq!(url, "https://idp.test/token");
        assert!(body.contains("code_verifier=") && body.contains("code=the-code"));
        assert!(!body.contains("s3cret"));
        assert_eq!(
            unb64url(basic).as_deref(),
            Some(b"client-1:s3cret".as_slice())
        );
        assert!(!format!("{:?}", sso.config()).contains("s3cret"));
    }

    #[test]
    #[mvl::partial]
    fn keys_refetch_for_an_unknown_id_at_most_once_a_minute() {
        let (sso, gets, _) = sso_with("");
        let provider = sso.provider().expect("provider");
        let token = jwt(&claims(MEMBER).replace("NONCE", "n"), "RS256", "rotated");
        for _ in 0..3 {
            assert!(sso.verify(&token, "n", NOW, &provider).is_err());
        }
        let fetched = gets
            .lock()
            .unwrap()
            .iter()
            .filter(|u| u.ends_with("/jwks"))
            .count();
        assert_eq!(fetched, 1);
        assert!(
            sso.verify(&token, "n", NOW + KEYS_REFETCH_SECS + 1, &provider)
                .is_err()
        );
        let fetched = gets
            .lock()
            .unwrap()
            .iter()
            .filter(|u| u.ends_with("/jwks"))
            .count();
        assert_eq!(fetched, 2);
    }

    #[test]
    #[mvl::partial]
    fn settings_that_cannot_work_are_refused() {
        let (sso, _, _) = sso_with("");
        let good = sso.config().clone();
        assert!(good.check().is_ok());
        let cases: [fn(&mut Config); 6] = [
            |c| c.issuer = "http://idp.test".into(),
            |c| c.redirect_url = "http://sluis.test/sso/callback".into(),
            |c| c.redirect_url = "https://sluis.test/other".into(),
            |c| c.client_id = " ".into(),
            |c| c.client_secret = Credential::new(""),
            |c| c.admin_group = String::new(),
        ];
        for (i, change) in cases.iter().enumerate() {
            let mut bad = good.clone();
            change(&mut bad);
            assert!(bad.check().is_err(), "case {i}");
        }
        assert_eq!(good.origin(), "https://sluis.test");
        assert!(good.secure());
    }

    #[test]
    #[mvl::partial]
    fn urls_split_and_values_encode() {
        assert_eq!(
            split_url("https://a.example/x/y?z=1"),
            Some((false, "a.example".into(), 443, "/x/y?z=1".into()))
        );
        assert_eq!(
            split_url("http://127.0.0.1:8080"),
            Some((true, "127.0.0.1".into(), 8080, "/".into()))
        );
        assert_eq!(split_url("ftp://x"), None);
        assert_eq!(form_encode("a b&c/é"), "a%20b%26c%2F%C3%A9");
        let bytes = [0u8, 1, 250, 251, 252, 253, 254, 255];
        assert_eq!(unb64url(&b64url(&bytes)), Some(bytes.to_vec()));
    }

    #[test]
    #[mvl::partial]
    fn a_loopback_lookalike_host_is_not_loopback() {
        assert!(secure_url("http://127.0.0.1:9/x"));
        assert!(secure_url("http://localhost/x"));
        assert!(!secure_url("http://localhost.evil.com/x"));
        assert!(!secure_url("http://127.0.0.1.evil.com"));
        assert!(!secure_url("https://idp.test/a\r\nSet-Cookie: x"));
        assert!(!secure_url("ftp://idp.test"));
    }

    #[test]
    #[mvl::partial]
    fn origins_compare_scheme_host_and_port() {
        assert_eq!(origin_of("https://a.test:8443/x/y"), "https://a.test:8443");
        assert_ne!(origin_of("https://a.test/x"), origin_of("https://b.test/x"));
    }
}
