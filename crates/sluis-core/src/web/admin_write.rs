//! The admin write routes (#309, ADR-0027): `POST /admin/policy` edits the
//! policy file through `policy::edit`, the code `sluis admin` uses, and
//! `POST /admin/state` releases, recalls or blocks one version.
//!
//! A write needs, on top of the sign-in guard's session and Origin check:
//! a form token derived from the session, the hash of the policy file as the
//! page read it (a change made meanwhile refuses this one), and a reason. The
//! change is recorded in `decisions` with the person's `sub` *before* it is
//! made; a change that cannot be recorded is not made.

use super::admin::{Admin, rules_response};
use super::detail::enc;
use super::{escape, query::param, signin};
use crate::hash::Sha256;
use crate::http::response::Response;
use crate::http::server::{Request, text};
use crate::identity::{Human, Identity};
use crate::json::Value;
use crate::policy::edit;
use crate::policy::git::{AllowedGit, DeniedGit};
use crate::policy::{AllowedName, AllowedSource, Cut, CutOff, Exclusion};
use crate::record::State;
use crate::registry::Registry;
use crate::time::format_rfc3339;
use std::path::Path;

/// A form body is a few short fields.
const MAX_BODY: usize = 8 * 1024;
/// A reason is a sentence, not a document.
const MAX_REASON: usize = 500;

/// What a form needs to be accepted: the token for this session and the hash
/// of the file it was drawn from.
pub struct Controls {
    pub token: String,
    pub hash: String,
}

/// The form token of a session: unguessable without the cookie, which no
/// other site can read.
#[mvl::total]
pub fn form_token(session: &str) -> String {
    Sha256::of(format!("sluis-admin-form:{session}").as_bytes())
        .hex()
        .to_string()
}

/// The hash a form carries for the file it was drawn from.
#[mvl::total]
pub fn file_hash(text: &str) -> String {
    Sha256::of(text.as_bytes()).hex().to_string()
}

/// The file's text; a missing file is an empty policy.
#[mvl::partial]
#[mvl::effect(Fs)]
fn read_text(path: &Path) -> Result<String, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

/// Whether the server can write the file. The write is a temp file next to it
/// and a rename, so the directory must take a new file (mode bits lie on a
/// `:ro` bind mount: only trying says), and the file itself must not be
/// read-only.
#[mvl::partial]
#[mvl::effect(Fs)]
fn writable(path: &Path) -> bool {
    let file_ok = std::fs::metadata(path).map_or(true, |m| !m.permissions().readonly());
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    file_ok && dir_takes_files(dir)
}

/// Whether a new file can be made in `dir`: make a throwaway one and remove it.
#[mvl::partial]
#[mvl::effect(Fs)]
fn dir_takes_files(dir: &Path) -> bool {
    let probe = dir.join(format!(".sluis-write-probe-{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&probe)
    {
        Ok(_) => {
            // Best effort: a leftover probe is empty and hidden.
            match std::fs::remove_file(&probe) {
                Ok(()) | Err(_) => {}
            }
            true
        }
        Err(_) => false,
    }
}

/// The controls for the rules page, or `None` (the page is read-only) with no
/// session, no file to change, or a file the server cannot write.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn controls(a: &Admin, session: Option<&str>) -> Option<Controls> {
    let session = session?;
    let path = a.policy.path()?;
    if !writable(path) {
        return None;
    }
    let text = read_text(path).ok()?;
    Some(Controls {
        token: form_token(session),
        hash: file_hash(&text),
    })
}

#[mvl::total]
fn hidden(c: &Controls, action: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"form\" value=\"{}\">\
<input type=\"hidden\" name=\"hash\" value=\"{}\">\
<input type=\"hidden\" name=\"do\" value=\"{}\">",
        c.token, c.hash, action
    )
}

#[mvl::total]
fn registries(eco: &str) -> String {
    let options: String = Registry::ALL
        .iter()
        .map(|r| {
            let on = if r.name() == eco { " selected" } else { "" };
            format!("<option{on}>{}</option>", escape(r.name()))
        })
        .collect();
    format!("<select name=\"eco\">{options}</select>")
}

/// The three "add" forms of the rules page: an exclusion, an allowed
/// look-alike name, an allowed source.
#[mvl::total]
pub fn add_forms(c: &Controls) -> (String, String, String) {
    let reason = "<input name=\"reason\" placeholder=\"reason (required)\" required>";
    let post = |action: &str, fields: String| {
        format!(
            "<form method=\"post\" action=\"/admin/policy\"><p>{}{fields} {reason} \
<button>Add</button></p></form>",
            hidden(c, action)
        )
    };
    (
        post(
            "exclude",
            format!(
                "{} <input name=\"name\" placeholder=\"package\" required> \
<input name=\"versions\" placeholder=\"versions (blank: all)\">",
                registries("")
            ),
        ),
        post(
            "allow-name",
            format!(
                "{} <input name=\"name\" placeholder=\"package\" required>",
                registries("")
            ),
        ),
        post(
            "allow-source",
            "<input name=\"name\" placeholder=\"package\" required> \
<input name=\"source\" placeholder=\"source\" required>"
                .to_string(),
        ),
    )
}

/// The two "add" forms of the git sources: an allowed owner, a denied owner
/// or repository.
#[mvl::total]
pub fn git_forms(c: &Controls) -> (String, String) {
    let reason = "<input name=\"reason\" placeholder=\"reason (required)\" required>";
    let host = "<input name=\"host\" placeholder=\"host (blank: github.com)\">";
    let post = |action: &str, fields: &str| {
        format!(
            "<form method=\"post\" action=\"/admin/policy\"><p>{}{fields} {reason} \
<button>Add</button></p></form>",
            hidden(c, action)
        )
    };
    (
        post(
            "allow-git",
            &format!(
                "{host} <input name=\"owner\" placeholder=\"owner\" required> \
<input name=\"repo\" placeholder=\"repo (blank: whole owner)\">"
            ),
        ),
        post(
            "deny-git",
            &format!(
                "{host} <input name=\"owner\" placeholder=\"owner\" required> \
<input name=\"repo\" placeholder=\"repo (blank: all)\">"
            ),
        ),
    )
}

/// The Release button of one quarantined git repository: the reason typed,
/// the repository's names hidden.
#[mvl::total]
pub fn release_git_form(c: &Controls, fields: &[(&str, &str)]) -> String {
    row_form(c, "allow-git", fields, "Release", "")
}

/// The remove button of one row: its fields are hidden, the reason typed.
#[mvl::total]
pub fn remove_form(c: &Controls, action: &str, fields: &[(&str, &str)]) -> String {
    row_form(c, action, fields, "Remove", "")
}

/// The Lift button of one kill switch row: the reason typed, and a
/// confirmation the server insists on.
#[mvl::total]
pub fn lift_form(c: &Controls, fields: &[(&str, &str)]) -> String {
    row_form(
        c,
        "uncut",
        fields,
        "Lift",
        "<label><input type=\"checkbox\" name=\"confirm\" value=\"yes\" required>confirm</label> ",
    )
}

/// The form that cuts an upstream: what to cut, the reason, and the
/// confirmation the server insists on.
#[mvl::total]
pub fn cut_form(c: &Controls) -> String {
    format!(
        "<form method=\"post\" action=\"/admin/policy\"><p>{}\
<select name=\"kind\"><option>registry</option><option>host</option><option>jurisdiction</option></select> \
<input name=\"value\" placeholder=\"cargo, a host name or US\" required> \
<input name=\"reason\" placeholder=\"reason (required)\" required> \
<label><input type=\"checkbox\" name=\"confirm\" value=\"yes\" required>\
new versions from it are refused until it is lifted</label> \
<button>Cut</button></p></form>",
        hidden(c, "cut")
    )
}

#[mvl::total]
fn row_form(
    c: &Controls,
    action: &str,
    fields: &[(&str, &str)],
    button: &str,
    extra: &str,
) -> String {
    let fields: String = fields
        .iter()
        .map(|(k, v)| {
            format!(
                "<input type=\"hidden\" name=\"{k}\" value=\"{}\">",
                escape(v)
            )
        })
        .collect();
    format!(
        "<form method=\"post\" action=\"/admin/policy\">{}{fields}\
<input name=\"reason\" placeholder=\"reason\" required> {extra}<button>{button}</button></form>",
        hidden(c, action)
    )
}

/// The release, recall and block buttons of one version, with the state the
/// page saw.
#[mvl::total]
pub fn state_form(session: &str, eco: &str, package: &str, version: &str, was: &str) -> String {
    let field = |k: &str, v: &str| {
        format!(
            "<input type=\"hidden\" name=\"{k}\" value=\"{}\">",
            escape(v)
        )
    };
    format!(
        "<form method=\"post\" action=\"/admin/state\"><p>{}{}{}{}{} \
<input name=\"reason\" placeholder=\"reason (required)\" required> \
<button name=\"do\" value=\"release\">Release</button> \
<button name=\"do\" value=\"recall\">Recall</button> \
<button name=\"do\" value=\"block\">Block</button></p></form>",
        field("form", &form_token(session)),
        field("eco", eco),
        field("package", package),
        field("version", version),
        field("was", was),
    )
}

/// The one-row Release form of the quarantine list (#427): the same POST as
/// the explain page's, with the state it saw fixed at `quarantined`.
#[mvl::total]
pub fn release_form(session: &str, eco: &str, package: &str, version: &str) -> String {
    let field = |k: &str, v: &str| {
        format!(
            "<input type=\"hidden\" name=\"{k}\" value=\"{}\">",
            escape(v)
        )
    };
    format!(
        "<form method=\"post\" action=\"/admin/state\">{}{}{}{}{}{} \
<input name=\"reason\" placeholder=\"reason (required)\" required> \
<button>Release</button></form>",
        field("form", &form_token(session)),
        field("eco", eco),
        field("package", package),
        field("version", version),
        field("was", "quarantined"),
        field("do", "release"),
    )
}

/// The button that fetches a version the server has no record of, and vets
/// it as any first fetch is (#387).
#[mvl::total]
pub fn fetch_form(session: &str, eco: &str, package: &str, version: &str) -> String {
    let field = |k: &str, v: &str| {
        format!(
            "<input type=\"hidden\" name=\"{k}\" value=\"{}\">",
            escape(v)
        )
    };
    format!(
        "<form method=\"post\" action=\"/admin/fetch\"><p>{}{}{}{} \
<input name=\"reason\" placeholder=\"reason (required)\" required> \
<button>Fetch and vet</button></p></form>",
        field("form", &form_token(session)),
        field("eco", eco),
        field("package", package),
        field("version", version),
    )
}

/// The data-plane path that downloads one version, for the registries whose
/// artifact path follows from name and version (cargo, npm); `None` for the
/// others, and for a name or version that isn't plain.
#[mvl::total]
pub fn fetch_path(registry: Registry, package: &str, version: &str) -> Option<String> {
    let plain = |s: &str, extra: &[char]| {
        !s.is_empty()
            && s.chars().all(|c| {
                c.is_ascii_alphanumeric() || ['.', '-', '_'].contains(&c) || extra.contains(&c)
            })
            && !s.starts_with('.')
    };
    let (scope, name) = match package.split_once('/') {
        Some((scope, name)) if registry == Registry::Npm => (Some(scope), name),
        _ => (None, package),
    };
    let scoped = scope.is_none_or(|s| s.strip_prefix('@').is_some_and(|s| plain(s, &[])));
    if ![plain(name, &[]), plain(version, &['+']), scoped]
        .iter()
        .all(|ok| *ok)
    {
        return None;
    }
    match registry {
        Registry::Cargo => Some(format!("/cargo/dl/{package}/{version}/download")),
        Registry::Npm => Some(format!("/npm/{package}/-/{name}-{version}.tgz")),
        Registry::Pypi | Registry::Go => None,
    }
}

#[mvl::total]
pub(super) fn refuse(status: u16, why: &str) -> Response {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    super::with_headers(text(status, reason, &format!("sluis: {why}\n")))
}

#[mvl::total]
pub(super) fn redirect(to: &str) -> Response {
    let mut r = text(303, "See Other", "");
    r.headers = vec![("Location".to_string(), to.to_string())];
    super::with_headers(r)
}

/// The answer to a `POST` under `/admin`, from a signed-in session whose
/// `sub` is `who`.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn write(a: &Admin, request: &Request, who: &str, now: i64) -> Response {
    let head = &request.head;
    let path = head
        .path
        .split_once('?')
        .map_or(head.path.as_str(), |p| p.0);
    if request.body.len() > MAX_BODY {
        return refuse(413, "the form is too large");
    }
    let Ok(body) = std::str::from_utf8(&request.body) else {
        return refuse(400, "the form is not text");
    };
    let Some(session) = signin::cookie(head, signin::session_name(a.secure)) else {
        return refuse(403, "no session");
    };
    if param(body, "form").as_deref() != Some(form_token(&session).as_str()) {
        return refuse(
            403,
            "the form is not from this session; load the page again",
        );
    }
    let reason = param(body, "reason").unwrap_or_default().trim().to_string();
    if reason.is_empty() || reason.chars().count() > MAX_REASON {
        return refuse(400, "a reason of 1 to 500 characters is required");
    }
    let human = Human {
        sub: who.to_string(),
        session_id: crate::sso::session_id(&session),
    };
    match path {
        "/admin/policy" => policy_change(a, body, &session, &reason, &human, now),
        "/admin/state" => state_change(a, body, &reason, &human, now),
        "/admin/fetch" => fetch_change(a, body, &reason, &human, now),
        _ => super::enrolling::write(a, path, body, (who, now), &|action, subject, extra| {
            audit(a, now, &human, action, subject, &reason, extra)
        })
        .unwrap_or_else(|| refuse(404, "not found")),
    }
}

/// One `decisions` record of an admin change.
#[mvl::partial]
#[mvl::effect(Fs)]
fn audit(
    a: &Admin,
    now: i64,
    who: &Human,
    action: &str,
    subject: &str,
    reason: &str,
    extra: Vec<(&str, String)>,
) -> std::io::Result<()> {
    let text = |s: &str| Value::String(s.to_string());
    let mut fields = vec![("event".to_string(), text("admin"))];
    fields.extend(Identity::Human(who.clone()).fields());
    fields.extend([
        ("action".to_string(), text(action)),
        ("subject".to_string(), text(subject)),
        ("reason".to_string(), text(reason)),
    ]);
    fields.extend(extra.into_iter().map(|(k, v)| (k.to_string(), text(&v))));
    a.decisions.append_at(now, fields)
}

/// The policy-file edit named by `do`, as text, and what it did in words.
#[mvl::partial]
fn edited(
    action: &str,
    body: &str,
    text: &str,
    reason: &str,
    now: i64,
) -> Result<(String, String), String> {
    let arg = |k: &str| param(body, k).unwrap_or_default().trim().to_string();
    let registry = || {
        Registry::from_name(&arg("eco"))
            .ok_or_else(|| format!("unknown registry; one of {}", Registry::names()))
    };
    if matches!(action, "cut" | "uncut") {
        return cut_edit(action, body, text, reason);
    }
    if matches!(
        action,
        "allow-git" | "unallow-git" | "deny-git" | "undeny-git"
    ) {
        return git_edit(action, body, text, reason);
    }
    let name = arg("name");
    if name.is_empty() {
        return Err("a package name is required".to_string());
    }
    let versions = Some(arg("versions")).filter(|v| !v.is_empty());
    let source = arg("source");
    let date = format_rfc3339(now).get(..10).unwrap_or("").to_string();
    match action {
        "exclude" => {
            let registry = registry()?;
            let exclusion = Exclusion {
                registry,
                name: name.clone(),
                versions: versions.clone(),
                reason: reason.to_string(),
                date,
            };
            edit::add_exclusion(text, &exclusion).map(|t| {
                (
                    t,
                    format!(
                        "exclude {} {name} {}",
                        registry.name(),
                        versions.unwrap_or_default()
                    ),
                )
            })
        }
        "unexclude" => {
            let registry = registry()?;
            edit::remove_exclusion(text, registry, &name, versions.as_deref()).map(|t| {
                (
                    t,
                    format!(
                        "unexclude {} {name} {}",
                        registry.name(),
                        versions.unwrap_or_default()
                    ),
                )
            })
        }
        "allow-name" => {
            let registry = registry()?;
            let allowed = AllowedName {
                registry,
                name: name.clone(),
                reason: reason.to_string(),
            };
            edit::add_allowed_name(text, &allowed)
                .map(|t| (t, format!("allow-name {} {name}", registry.name())))
        }
        "unallow-name" => {
            let registry = registry()?;
            edit::remove_allowed_name(text, registry, &name)
                .map(|t| (t, format!("unallow-name {} {name}", registry.name())))
        }
        "allow-source" => {
            if source.is_empty() {
                return Err("a source is required".to_string());
            }
            let allowed = AllowedSource {
                name: name.clone(),
                source: source.clone(),
                reason: reason.to_string(),
            };
            edit::add_allowed_source(text, &allowed)
                .map(|t| (t, format!("allow-source {name} {source}")))
        }
        "unallow-source" => edit::remove_allowed_source(text, &name, &source)
            .map(|t| (t, format!("unallow-source {name} {source}"))),
        _ => Err("unknown action".to_string()),
    }
}

/// The git source actions: an owner allowed, or an owner or repository
/// denied, and the same taken off again.
#[mvl::partial]
fn git_edit(
    action: &str,
    body: &str,
    text: &str,
    reason: &str,
) -> Result<(String, String), String> {
    let arg = |k: &str| {
        param(body, k)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
    };
    let owner = arg("owner");
    if owner.is_empty() {
        return Err("an owner is required".to_string());
    }
    let host = Some(arg("host"))
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "github.com".to_string());
    let repo = Some(arg("repo")).filter(|r| !r.is_empty());
    let words = edit::git_words(&host, &owner, repo.as_deref());
    match action {
        "allow-git" => {
            let allowed = AllowedGit {
                host,
                owner,
                repo,
                reason: reason.to_string(),
            };
            edit::add_allowed_git(text, &allowed).map(|t| (t, format!("allow-git {words}")))
        }
        "unallow-git" => edit::remove_allowed_git(text, &host, &owner, repo.as_deref())
            .map(|t| (t, format!("unallow-git {words}"))),
        "deny-git" => {
            let denied = DeniedGit {
                host,
                owner,
                repo,
                reason: reason.to_string(),
            };
            edit::add_denied_git(text, &denied).map(|t| (t, format!("deny-git {words}")))
        }
        _ => edit::remove_denied_git(text, &host, &owner, repo.as_deref())
            .map(|t| (t, format!("undeny-git {words}"))),
    }
}

/// The `cut` and `uncut` actions: the kill switch. Both need the
/// confirmation, which the browser asks for and this insists on.
#[mvl::total]
fn cut_edit(
    action: &str,
    body: &str,
    text: &str,
    reason: &str,
) -> Result<(String, String), String> {
    if param(body, "confirm").as_deref() != Some("yes") {
        return Err("confirm that you mean to change the kill switch".to_string());
    }
    let what = cut_target(
        param(body, "kind").unwrap_or_default().trim(),
        param(body, "value").unwrap_or_default().trim(),
    )?;
    let words = edit::cut_words(&what);
    if action == "uncut" {
        return edit::remove_cut(text, &what).map(|t| (t, format!("uncut {words}")));
    }
    let cut = Cut {
        what,
        reason: reason.to_string(),
    };
    edit::add_cut(text, &cut).map(|t| (t, format!("cut {words}")))
}

/// What a form names to cut: a registry, a plain host name, or a
/// jurisdiction such as `US`.
#[mvl::total]
fn cut_target(kind: &str, value: &str) -> Result<CutOff, String> {
    if value.is_empty() {
        return Err("say what to cut".to_string());
    }
    let word = |extra: &[char]| {
        value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(&c))
    };
    match kind {
        "registry" => Registry::from_name(value)
            .map(CutOff::Registry)
            .ok_or_else(|| format!("unknown registry; one of {}", Registry::names())),
        "host" if word(&['.', '-']) => Ok(CutOff::Host(value.to_ascii_lowercase())),
        "host" => Err("a host is a plain name such as registry.example.com".to_string()),
        "jurisdiction" if word(&['-', '_']) && value.chars().count() <= 16 => {
            Ok(CutOff::Jurisdiction(value.to_ascii_uppercase()))
        }
        "jurisdiction" => Err("a jurisdiction is a short code such as US or EU".to_string()),
        _ => Err("cut a registry, a host or a jurisdiction".to_string()),
    }
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn policy_change(
    a: &Admin,
    body: &str,
    session: &str,
    reason: &str,
    who: &Human,
    now: i64,
) -> Response {
    let Some(file) = a.policy.path() else {
        return refuse(403, "the policy has no file; the admin pages are read-only");
    };
    if !writable(file) {
        return refuse(
            403,
            "the policy file is not writable by the server; the admin pages are read-only",
        );
    }
    let text = match read_text(file) {
        Ok(t) => t,
        Err(e) => return refuse(500, &e),
    };
    let before = file_hash(&text);
    if param(body, "hash").as_deref() != Some(before.as_str()) {
        return rules_response(
            a,
            Some(session),
            Some(
                "The policy file changed since this page was loaded. Nothing was changed; check what is there now and try again.",
            ),
            409,
        );
    }
    let action = param(body, "do").unwrap_or_default();
    let (new_text, subject) = match edited(&action, body, &text, reason, now) {
        Ok(done) => done,
        Err(why) => {
            return rules_response(
                a,
                Some(session),
                Some(&format!("Nothing was changed: {why}")),
                400,
            );
        }
    };
    let after = file_hash(&new_text);
    let recorded = audit(
        a,
        now,
        who,
        &action,
        &subject,
        reason,
        vec![("before", before), ("after", after)],
    );
    if let Err(e) = recorded {
        return refuse(
            500,
            &format!("the change cannot be recorded, so it was not made: {e}"),
        );
    }
    if let Err(e) = crate::fsutil::write_atomic(file, new_text.as_bytes()) {
        audit(
            a,
            now,
            who,
            "failed",
            &subject,
            &format!("could not write: {e}"),
            Vec::new(),
        )
        .ok();
        return refuse(500, &format!("cannot write {}: {e}", file.display()));
    }
    // The page the redirect lands on shows the policy in force: bring the
    // new file into force now rather than at the gate's next request.
    let _ = a.policy.current();
    redirect(&format!("/admin?done={}", enc(&action)))
}

/// Fetch a version the server has no record of, through the gate, so it is
/// verified, scanned, judged by the policy and recorded like any first
/// fetch. The change is recorded first (#387, ADR-0027).
#[mvl::partial]
#[mvl::effect(Fs)]
fn fetch_change(a: &Admin, body: &str, reason: &str, who: &Human, now: i64) -> Response {
    let arg = |k: &str| param(body, k).unwrap_or_default();
    let (eco, package, version) = (arg("eco"), arg("package"), arg("version"));
    let Some(registry) = Registry::from_name(&eco) else {
        return refuse(400, "unknown registry");
    };
    let Some(fetch) = &a.fetcher else {
        return refuse(404, "this server cannot fetch from the web");
    };
    let Some(path) = fetch_path(registry, &package, &version) else {
        return refuse(
            400,
            "only cargo and npm versions with plain names are fetched here",
        );
    };
    let id = (registry, package.clone(), version.clone(), None);
    if !a.book.artifacts_of(&id).is_empty() {
        return refuse(
            409,
            "it has a record now, not what the page saw; nothing was fetched",
        );
    }
    let subject = format!("pkg:{}/{package}@{version}", registry.purl_type());
    if let Err(e) = audit(a, now, who, "fetch", &subject, reason, Vec::new()) {
        return refuse(
            500,
            &format!("the fetch cannot be recorded, so it was not made: {e}"),
        );
    }
    let status = fetch.get(&path);
    if a.book.artifacts_of(&id).is_empty() {
        let why = format!("the gate answered {status} and kept no record");
        audit(a, now, who, "failed", &subject, &why, Vec::new()).ok();
        return refuse(502, &why);
    }
    redirect(&format!(
        "/admin/explain?eco={}&package={}&version={}&done=fetched",
        enc(&eco),
        enc(&package),
        enc(&version)
    ))
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn state_change(a: &Admin, body: &str, reason: &str, who: &Human, now: i64) -> Response {
    let arg = |k: &str| param(body, k).unwrap_or_default();
    let (eco, package, version) = (arg("eco"), arg("package"), arg("version"));
    let Some(registry) = Registry::from_name(&eco) else {
        return refuse(400, "unknown registry");
    };
    let action = arg("do");
    let target = match action.as_str() {
        "release" => State::Released,
        "recall" => State::Recalled,
        "block" => State::Blocked,
        _ => return refuse(400, "unknown action"),
    };
    let ids = a
        .book
        .artifacts_of(&(registry, package.clone(), version.clone(), None));
    let Some(first) = ids.first().and_then(|id| a.book.record(id)) else {
        return refuse(404, "the server has no record of that version");
    };
    if first.state.name() != arg("was") {
        return refuse(
            409,
            &format!(
                "it is {} now, not what the page saw; nothing was changed",
                first.state.name()
            ),
        );
    }
    let purl = first.purl();
    if let Err(e) = audit(
        a,
        now,
        who,
        &action,
        &purl,
        reason,
        vec![
            ("before", first.state.name().to_string()),
            ("after", target.name().to_string()),
        ],
    ) {
        return refuse(
            500,
            &format!("the change cannot be recorded, so it was not made: {e}"),
        );
    }
    let by = format!("{reason} (by {} on the web)", who.sub);
    for id in &ids {
        // Only a block that never lifts needs the exception path, as in
        // `sluis server release`; the baseline's own block is lifted plainly.
        let blocked = a.book.record(id).is_some_and(|r| r.permanent());
        let changed = if target == State::Released && blocked {
            a.book
                .release_exception(id, &who.sub, reason, &a.advisories, &a.policy.in_force())
        } else {
            a.book.set_state(id, target, &by)
        };
        if let Err(e) = changed {
            let why = why_refused(e);
            audit(a, now, who, "failed", &purl, &why, Vec::new()).ok();
            return refuse(
                409,
                &format!("{why}; the rest of its artifacts were not changed"),
            );
        }
    }
    redirect(&format!(
        "/admin/explain?eco={}&package={}&version={}&done={}",
        enc(&eco),
        enc(&package),
        enc(&version),
        enc(&action)
    ))
}

/// Why the book refused a change, as the admin page says it.
#[mvl::total]
fn why_refused(e: crate::book::ChangeError) -> String {
    use crate::book::ChangeError;
    match e {
        ChangeError::Unknown => "no record".to_string(),
        ChangeError::NoBytes => {
            "no bytes were kept; it is released by being fetched again".to_string()
        }
        ChangeError::Permanent => {
            "a block is lifted only by releasing it with a reason".to_string()
        }
        ChangeError::Integrity(e) | ChangeError::Advisories(e) | ChangeError::Excluded(e) => {
            format!("the exception does not release it: {e}")
        }
        ChangeError::Io(e) => e.to_string(),
    }
}
