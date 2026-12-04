//! The enrollment screens of the admin area (#305, #304, #303): the
//! invitations on record with a form to mint one and a button to withdraw an
//! unused one, and the enrolled clients with a button to revoke. They sit
//! behind the same sign-in, session token, `Origin` check and reason as the
//! policy forms (ADR-0027), and every change goes to `decisions` with the
//! person's `sub`.
//!
//! A minted invitation's secret exists only in the answer to the POST that
//! made it (`Cache-Control: no-store`); no page can show it again.

use super::admin::{Admin, html};
use super::admin_write::{form_token, redirect, refuse};
use super::{escape, query::param};
use crate::enroll::{DEFAULT_TTL_SECONDS, Enrollments, Invitation, InviteState, MAX_TTL_SECONDS};
use crate::enroller::{load_signer, revoke_and_publish};
use crate::hash::{Sha256, from_hex_bytes};
use crate::http::response::Response;
use crate::serverconfig::EnrollFiles;
use crate::time::format_rfc3339;
use std::path::PathBuf;

/// What the enrollment screens need: the records, and what revoking a client
/// takes (the signing CA's files and the two CRL paths).
#[derive(Debug, Clone)]
pub struct EnrollAdmin {
    pub records: Enrollments,
    pub files: EnrollFiles,
    /// The CRL the configuration names, and the combined one the listeners read.
    pub crl: (PathBuf, PathBuf),
    /// The fingerprint of the root CA, which an invitation carries.
    pub fingerprint: String,
    /// What the mint form starts with as the control URL; empty when the
    /// server cannot tell its public name (no sign-in).
    pub control_url: String,
}

/// The control URL a client redeems an invitation at: the host of the
/// sign-in redirect URL (the server's public name) and the control port.
/// Empty when there is no such host.
#[mvl::total]
pub fn default_control_url(redirect_url: &str, port: u16) -> String {
    let authority = redirect_url
        .split_once("://")
        .and_then(|(_, rest)| rest.split('/').next())
        .unwrap_or("");
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().map(|h| format!("[{h}]")),
        None => authority.split(':').next().map(str::to_string),
    }
    .unwrap_or_default();
    match host.is_empty() {
        true => String::new(),
        false => format!("https://{host}:{port}"),
    }
}

/// What the enrollment screens say where the server has enrollment off. It is
/// an answer, not a missing page: 200, so a browser does not offer the web
/// archive.
#[mvl::total]
fn off() -> Response {
    html(
        200,
        "sluis: enrollment is off",
        "<h1>enrollment is off</h1>\
<p>This server has no enrollment CA, so it cannot hand out invitations. To turn it on:</p>\
<ol>\
<li>Where the root CA's key is kept, run \
<code>sluis server init-enroll --root-ca ca.pem --root-key ca.key --dir ./tls</code> \
(the root key is only read).</li>\
<li>Add the two lines it prints to <code>server.toml</code>: \
<code>enroll-ca</code> and <code>enroll-ca-key</code>.</li>\
<li>Restart the server. This page then shows the invitations and the clients \
(see docs/mtls.md).</li></ol>\
<p>The steps for a machine, and for cleaning up: <a href=\"/help\">help</a>.</p>",
    )
}

/// An instant as `2026-12-02 11:00Z`: the minute is enough on these screens.
#[mvl::total]
fn short(t: i64) -> String {
    format_rfc3339(t).replacen('T', " ", 1).replace(":00Z", "Z")
}

#[mvl::total]
fn field(k: &str, v: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"{k}\" value=\"{}\">",
        escape(v)
    )
}

/// A one-button form that changes one thing, with the reason typed beside it.
#[mvl::total]
fn button_form(session: &str, action: &str, fields: &[(&str, &str)], label: &str) -> String {
    let hidden: String = fields.iter().map(|(k, v)| field(k, v)).collect();
    format!(
        "<form method=\"post\" action=\"{action}\">{}{hidden}\
<input name=\"reason\" placeholder=\"reason\" size=\"10\" required><button>{label}</button></form>",
        field("form", &form_token(session))
    )
}

#[mvl::total]
fn note(done: &str) -> String {
    match done.is_empty() {
        true => String::new(),
        false => format!("<p><b>Done: {}.</b></p>", escape(done)),
    }
}

/// The answer to a `GET` of an enrollment screen.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn answer(
    a: &Admin,
    path: &str,
    query: &str,
    now: i64,
    session: Option<&str>,
) -> Option<Response> {
    let screen = matches!(path, "/admin/invitations" | "/admin/clients");
    let Some(e) = a.enrollment.as_ref() else {
        return screen.then(off);
    };
    let done = note(&param(query, "done").unwrap_or_default());
    match path {
        "/admin/invitations" => Some(html(
            200,
            "sluis: invitations",
            &invitations_html(e, now, session, &done),
        )),
        "/admin/clients" => Some(html(
            200,
            "sluis: clients",
            &clients_html(e, now, session, &done),
        )),
        _ => None,
    }
}

/// The form that mints an invitation; nothing without a session.
#[mvl::total]
fn mint_form(session: Option<&str>, control_url: &str) -> String {
    match session {
        Some(session) => format!(
            "<h2>Mint an invitation</h2>\
<form method=\"post\" action=\"/admin/invite\">{}<div class=\"mint\">\
<label>client name<input name=\"name\" required></label>\
<label>control URL<input name=\"url\" value=\"{}\" placeholder=\"https://HOST:7273\" required></label>\
<label>valid for (hours)<input name=\"hours\" value=\"{}\"></label>\
<label class=\"wide\">reason (recorded)<input name=\"reason\" required></label>\
<label><span><input type=\"checkbox\" name=\"reenroll\" value=\"1\">re-enroll a revoked name</span></label>\
<label><button>Mint</button></label></div></form>",
            field("form", &form_token(session)),
            escape(control_url),
            DEFAULT_TTL_SECONDS / 3600
        ),
        None => String::new(),
    }
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn invitations_html(e: &EnrollAdmin, now: i64, session: Option<&str>, done: &str) -> String {
    let mut out = format!(
        "<h1>invitations</h1><p class=\"asof\"><a href=\"/admin\">admin</a> · \
<a href=\"/admin/clients\">clients</a> · \
<a href=\"/help#cleanup-server\">how to enroll and clean up</a></p>{done}"
    );
    out.push_str(&mint_form(session, &e.control_url));
    out.push_str("<h2>On record</h2><table><tr><td>id</td><td>for</td><td>state</td><td>minted by</td><td>expires</td><td></td></tr>");
    for row in e.records.invitations(now) {
        let action = match (row.state, session) {
            (InviteState::Pending, Some(s)) => {
                button_form(s, "/admin/invite/withdraw", &[("id", &row.id)], "Withdraw")
            }
            _ => String::new(),
        };
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{action}</td></tr>",
            escape(&row.id),
            escape(&row.name),
            row.state.label(),
            escape(&row.minter),
            format_rfc3339(row.expires)
        ));
    }
    out.push_str("</table>");
    out
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn clients_html(e: &EnrollAdmin, now: i64, session: Option<&str>, done: &str) -> String {
    let mut out = format!(
        "<h1>clients</h1><p class=\"asof\"><a href=\"/admin\">admin</a> · \
<a href=\"/admin/invitations\">all invitations</a> · \
<a href=\"/help#cleanup-server\">how to enroll and clean up</a></p>{done}{}",
        mint_form(session, &e.control_url)
    );
    // Who holds a token that is not yet redeemed: Expire withdraws it now.
    out.push_str(
        "<h2>invited: token not used yet</h2><table>\
<tr class=\"head\"><td>name</td><td>expires</td><td>minted by</td><td></td></tr>",
    );
    let pending: Vec<_> = e
        .records
        .invitations(now)
        .into_iter()
        .filter(|r| r.state == InviteState::Pending)
        .collect();
    for row in &pending {
        let action = session
            .map(|s| {
                button_form(
                    s,
                    "/admin/invite/withdraw",
                    &[("id", &row.id), ("from", "clients")],
                    "Expire",
                )
            })
            .unwrap_or_default();
        out.push_str(&format!(
            "<tr><td>{}</td><td class=\"nw\">{}</td><td>{}</td><td class=\"act\">{action}</td></tr>",
            escape(&row.name),
            short(row.expires),
            escape(&row.minter),
        ));
    }
    if pending.is_empty() {
        out.push_str("<tr><td colspan=\"4\">no open tokens</td></tr>");
    }
    out.push_str(
        "</table><h2>enrolled</h2>\
<p class=\"note\">The server sees a client when it renews (about every half life of its \
certificate), so <i>renewed</i> is the last time it was seen, not its last request.</p>\
<table><tr class=\"head\"><td>name</td><td>state</td><td>cert expires</td><td>renewed</td><td>enrolled by</td><td></td></tr>",
    );
    let clients = e.records.clients();
    for row in &clients {
        let c = &row.client;
        let action = match (c.live, session) {
            (true, Some(s)) => {
                button_form(s, "/admin/client/revoke", &[("name", &c.name)], "Revoke")
            }
            _ => String::new(),
        };
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td class=\"nw\">{}</td><td class=\"nw\">{}</td><td>{}</td><td class=\"act\">{action}</td></tr>",
            escape(&c.name),
            if c.live { "live" } else { "revoked" },
            short(c.expires()),
            short(c.renewed),
            escape(row.minter.as_deref().unwrap_or("unknown")),
        ));
    }
    if clients.is_empty() {
        out.push_str("<tr><td colspan=\"6\">no clients enrolled yet</td></tr>");
    }
    out.push_str("</table>");
    out
}

/// The invitation id of a secret in hex: the first 16 digits of its hash.
#[mvl::total]
fn id_of(secret: &str) -> String {
    from_hex_bytes(secret)
        .map(|bytes| Sha256::of(&bytes).hex().chars().take(16).collect())
        .unwrap_or_default()
}

/// A `POST` to an enrollment route: `form` is its body, `record` writes the
/// `decisions` entry (action, subject, extra fields) before the change is
/// made, and fails if it cannot.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn write(
    a: &Admin,
    path: &str,
    body: &str,
    (who, now): (&str, i64),
    record: &impl Fn(&str, &str, Vec<(&str, String)>) -> std::io::Result<()>,
) -> Option<Response> {
    let e = a.enrollment.as_ref()?;
    let arg = |k: &str| param(body, k).unwrap_or_default().trim().to_string();
    Some(match path {
        "/admin/invite" => mint(e, body, (who, now), record),
        "/admin/invite/withdraw" => {
            let id = arg("id");
            if record("withdraw-invitation", &id, Vec::new()).is_err() {
                return Some(refuse(500, "cannot record the change; nothing was changed"));
            }
            let back = match arg("from").as_str() {
                "clients" => "/admin/clients",
                _ => "/admin/invitations",
            };
            match e.records.revoke_invite(&id) {
                Ok(name) => redirect(&format!(
                    "{back}?done={}",
                    super::detail::enc(&format!("withdrew the invitation for {name}"))
                )),
                Err(why) => refuse(409, &why),
            }
        }
        "/admin/client/revoke" => {
            let name = arg("name");
            if record("revoke-client", &name, Vec::new()).is_err() {
                return Some(refuse(500, "cannot record the change; nothing was changed"));
            }
            let revoked = load_signer(&e.files).and_then(|(ca, _)| {
                revoke_and_publish(&e.records, &ca, (&e.crl.0, &e.crl.1), (&name, now))
            });
            match revoked {
                Ok(n) => redirect(&format!(
                    "/admin/clients?done={}",
                    super::detail::enc(&format!("revoked {name}: {n} certificate(s) on the CRL"))
                )),
                Err(why) => refuse(409, &why),
            }
        }
        _ => return None,
    })
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn mint(
    e: &EnrollAdmin,
    body: &str,
    (who, now): (&str, i64),
    record: &impl Fn(&str, &str, Vec<(&str, String)>) -> std::io::Result<()>,
) -> Response {
    let arg = |k: &str| param(body, k).unwrap_or_default().trim().to_string();
    let url = arg("url").trim_end_matches('/').to_string();
    let Some(hours) = arg("hours")
        .parse::<i64>()
        .ok()
        .filter(|h| (1..=MAX_TTL_SECONDS / 3600).contains(h))
    else {
        return refuse(400, "the lifetime is 1 to 24 hours");
    };
    let name = arg("name");
    let secret = match e.records.mint(
        &name,
        who,
        (now, hours.saturating_mul(3600)),
        arg("reenroll") == "1",
    ) {
        Ok(secret) => secret,
        Err(why) => return refuse(400, &why),
    };
    let invitation = Invitation {
        url,
        fingerprint: e.fingerprint.clone(),
        secret: secret.clone(),
    };
    // A change that cannot be recorded is not made: take the invitation back.
    let id = id_of(&secret);
    let extra = vec![("invitation", id.clone()), ("hours", hours.to_string())];
    if record("mint-invitation", &name, extra).is_err() {
        e.records.revoke_invite(&id).ok();
        return refuse(500, "cannot record the change; nothing was changed");
    }
    let rendered = invitation.render();
    if Invitation::parse(&rendered).is_none() {
        e.records.revoke_invite(&id).ok();
        return refuse(400, "that is not a server URL an invitation can name");
    }
    html(
        200,
        "sluis: invitation",
        &format!(
            "<h1>invitation for {}</h1>\
<p>Good once, for {hours} hour(s). <b>This is the only time it is shown</b>: copy it now.</p>\
<pre>{}</pre>\
<p><a download=\"{}.invite\" href=\"data:text/plain;charset=utf-8,{}\">Download it as a file</a> \
(<code>sluis login --code - &lt; {}.invite</code>)</p>\
<p>On the machine: <code>sluis login --code '&lt;the line above&gt;'</code>, \
or <code>sluis proxy --enroll-token -</code>.</p>\
<p><a href=\"/admin/invitations\">back to the invitations</a></p>",
            escape(&name),
            escape(&rendered),
            name,
            super::detail::enc(&format!("{rendered}\n")),
            name
        ),
    )
}
