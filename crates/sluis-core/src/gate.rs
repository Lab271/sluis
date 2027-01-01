//! Layer 2, the gate (ADR-0003). Every artifact enters quarantine on first
//! fetch and is released once it matches the hash its registry publishes
//! (ADR-0004, spec 002, Req 1; E2-S3, E3-S5). Bytes from layer 1 are
//! `Tainted`; only [`verify`] makes them `Verified`; only [`release`], with a
//! [`crate::verified::ReleasePermit`] from the book of records, makes them
//! `Released`; and the response writer takes nothing else. A mismatch, or an
//! artifact without a published hash, is refused with an explanation, dropped
//! from the mirror, recorded as an integrity incident and held in quarantine.
//!
//! Metadata served downward is built from the released set only: a version
//! that is held, recalled or blocked doesn't appear in the index file or
//! packument, and the ETag changes with the set.
//!
//! Integrity is the first release condition; the security baseline
//! ([`crate::policy::baseline`], E4) is the second, applied both to an
//! artifact about to be released and to every version the metadata lists.

use crate::book::{Book, Draft, Id, Standing};
use crate::clock::now_unix;
use crate::facts::{self, FactsMap};
use crate::filter::{etag_for, served};
use crate::guard::with_authorization;
use crate::hash::Sha256;
use crate::http::Limits;
use crate::http::client::fetch_plain;
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::model::{InstallCode, NativeHash};
use crate::osv::db::Advisories as AdvisoryData;
use crate::osv::{self, Advisory};
use crate::policy::Policy;
use crate::policy::baseline::{self, Advisories, Candidate, Verdict};
use crate::policy::watch::Watched;
use crate::protocol::{
    ADVISORIES_PATH, LayerAddr, NATIVE_HEADER, PROTOCOL_VERSION, check_version_as,
    forward_headers_as, harden_data_plane, pass_back, require_read,
};
use crate::record::{BY_POLICY, State};
use crate::references::{ArtifactKey, References, artifact_id, artifact_key, describe};
use crate::refusal::{Reason, Refusal};
use crate::registry::{Registry, cargo, go, npm, pypi};
use crate::review::{self, Assessment, Now, Target};
use crate::upstream::{MIRROR_HEADER, UPSTREAM_URL_HEADER};
use crate::verified::{VerifiedBytes, into_response_body, release, verify_artifact};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

/// The start of the reason of a block the malware scan made. Not
/// [`BY_POLICY`]: such a block stays until an administrator releases it.
pub const MALWARE: &str = "malware: ";

/// The header on a response the gate refused for integrity, so `sluis dev`
/// can log the incident. Never forwarded to a package manager.
pub const INCIDENT_HEADER: &str = "Sluis-Incident";

/// Who was served each artifact, by package URL.
pub type ServedUsers = HashMap<String, std::collections::HashSet<String>>;

/// When the `downloads` table was last read, and what it said.
pub type ServedRead = Option<(i64, Arc<ServedUsers>)>;

/// How long a read of the `downloads` table serves reviews.
pub const SERVED_TTL_SECS: i64 = 10;

/// The most reviews answered at once: more get a `503`. A review looks up
/// many packages, so it costs more than a fetch (#268).
const MAX_REVIEWS: usize = 4;

/// Holds one of the [`MAX_REVIEWS`] places until dropped.
struct ReviewPlace(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for ReviewPlace {
    #[mvl::total]
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The users per package: the cached one while it is younger than
/// [`SERVED_TTL_SECS`], else `load`'s. A poisoned lock still holds a whole
/// entry, so it is read, not a panic.
#[mvl::partial]
#[mvl::effect(Fs)]
pub fn cached_users(
    served: &std::sync::Mutex<ServedRead>,
    now: i64,
    load: impl FnOnce() -> Arc<ServedUsers>,
) -> Arc<ServedUsers> {
    let held = served
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((at, users)) = held.as_ref()
        && now.saturating_sub(*at) < SERVED_TTL_SECS
    {
        return Arc::clone(users);
    }
    drop(held);
    let users = load();
    *served
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((now, Arc::clone(&users)));
    users
}

/// Layer 2.
#[derive(Debug, Clone)]
pub struct Gate {
    upstream: LayerAddr,
    limits: Limits,
    references: References,
    facts: FactsMap,
    /// The per-user token, presented to layer 1 (spec 001, Req 5).
    token: Option<String>,
    /// The protocol version this layer speaks (see [`Gate::with_protocol_version`]).
    protocol: u32,
    /// The signed records: what is released, held, recalled or blocked.
    book: Arc<Book>,
    /// The security baseline (spec 002, Req 3), read again when its file
    /// changes.
    policy: Arc<Watched>,
    clock: fn() -> i64,
    /// When the gate first saw a version the registry gives no publish time
    /// for and that has no record yet: the delay's fallback (spec 002,
    /// Req 4). In memory only; a restart starts it again, which is stricter.
    seen: Arc<Mutex<HashMap<Id, i64>>>,
    /// OSV's data, checked for every artifact before it is released (spec
    /// 002, Req 4); `None` in a gate built without it.
    advisories: Option<Arc<AdvisoryData>>,
    /// The `downloads` table: who was served what, for the review (#268).
    downloads: Option<Arc<crate::logs::Log>>,
    /// Who was served what, read from `downloads` at most every
    /// [`SERVED_TTL_SECS`] (a review must not read the whole table each time).
    served: Arc<Mutex<ServedRead>>,
    /// How many reviews are being answered, at most [`MAX_REVIEWS`].
    reviewing: Arc<std::sync::atomic::AtomicUsize>,
    /// The snapshots every downstream polls for (ADR-0013).
    issuer: Arc<crate::snapshot::Issuer>,
    /// The metadata views built so far, one per package (#104). In memory
    /// only, and only ever a shortcut: a view that doesn't match what the
    /// request finds now is built again.
    views: Views,
    /// The `clamd` every fetched artifact is scanned by before it is judged
    /// (#373); `None` is no scan.
    scanner: Option<crate::clamd::Clamd>,
    /// The git mirror behind `/git/…` and where it fetches from (ADR-0032);
    /// `None` serves no git.
    git: Option<(crate::gitmirror::GitMirror, String)>,
}

/// The views, by registry and package.
type Views = Arc<Mutex<HashMap<(Registry, String), Arc<View>>>>;

/// The most bytes of served metadata the views may hold.
const MAX_VIEW_BYTES: usize = 128 * 1024 * 1024;

/// What a package's metadata was served as, and what it was built from. It
/// answers again only while all of that still holds.
#[derive(Debug)]
struct View {
    /// The ETag layer 1 gave the document this was built from.
    origin_etag: String,
    /// [`Book::generation`], the released set.
    generation: u64,
    /// [`Watched::epoch`], the policy in force.
    epoch: u64,
    /// [`AdvisoryData::stamp`], OSV's data.
    advisories: Option<SystemTime>,
    /// The first instant a version held for the delay is released.
    valid_until: Option<i64>,
    /// What the gate answered: the ETag, and the headers and body to go
    /// with it.
    etag: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl View {
    /// Whether this view is still what the gate would build under `now`.
    #[mvl::total]
    fn current(&self, now: &Inputs) -> bool {
        let same = [
            self.generation == now.generation,
            self.epoch == now.epoch,
            self.advisories == now.advisories,
            self.valid_until.is_none_or(|until| now.now < until),
        ];
        !same.contains(&false)
    }
}

/// What a view is checked against: the state a request finds now.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Inputs {
    generation: u64,
    epoch: u64,
    advisories: Option<SystemTime>,
    now: i64,
}

/// What the baseline lets through with an artifact it releases.
struct Judged {
    /// The advisories to record with it.
    advisories: Vec<String>,
    /// The informational kind of those that have one.
    informational: BTreeMap<String, String>,
    /// Why it was released before the delay, for its record (#190).
    early: Option<String>,
}

impl Gate {
    /// A gate in front of layer 1 at `upstream`, releasing and holding
    /// artifacts as `book` records.
    #[mvl::total]
    pub fn in_front_of(upstream: LayerAddr, limits: Limits, book: Arc<Book>) -> Gate {
        let issuer = Arc::new(crate::snapshot::Issuer::in_dir(
            book.root().join("snapshots"),
        ));
        Gate {
            upstream,
            limits,
            references: References::default(),
            facts: FactsMap::default(),
            token: None,
            protocol: PROTOCOL_VERSION,
            book,
            policy: Arc::new(Watched::fixed(Policy::default())),
            clock: now_unix,
            seen: Arc::default(),
            advisories: None,
            downloads: None,
            served: Arc::default(),
            reviewing: Arc::default(),
            issuer,
            views: Arc::default(),
            scanner: None,
            git: None,
        }
    }

    /// The same gate, serving git repositories from `mirror` (ADR-0032),
    /// fetched from `origin` followed by `host/owner/repo` (`https://`).
    #[mvl::total]
    pub fn with_git(self, mirror: crate::gitmirror::GitMirror, origin: &str) -> Gate {
        Gate {
            git: Some((mirror, origin.to_string())),
            ..self
        }
    }

    /// [`Gate::handle`] for a request with its body: git's fetch is a
    /// `POST` (ADR-0008's one exception on the data plane), everything else
    /// is as `handle` answers it.
    #[mvl::partial]
    pub fn handle_request(&self, request: crate::http::server::Request) -> Response {
        let git = self
            .git
            .as_ref()
            .filter(|_| request.head.path.starts_with(crate::gitmirror::GIT_PREFIX));
        let Some((mirror, origin)) = git else {
            return self.handle(request.head);
        };
        if let Err(refusal) = check_version_as(&request.head, self.protocol) {
            return harden_data_plane(refusal);
        }
        let policy = self.policy();
        let answer = mirror.answer(origin, &policy, &request.head, &request.body);
        harden_data_plane(answer.unwrap_or_else(|| {
            Refusal::not_found("sluis: not a git path this serves\n".to_string()).into_response()
        }))
    }

    /// The same gate, scanning every fetched artifact with `clamd` before it
    /// is judged: a detection blocks it for good, and a scan that gives no
    /// answer holds it back (#373).
    #[mvl::total]
    pub fn with_scanner(self, scanner: crate::clamd::Clamd) -> Gate {
        Gate {
            scanner: Some(scanner),
            ..self
        }
    }

    /// The same gate, enforcing `policy` as its baseline.
    #[mvl::total]
    pub fn with_policy(self, policy: Policy) -> Gate {
        self.with_watched_policy(Arc::new(Watched::fixed(policy)))
    }

    /// The same gate, enforcing the policy in a file it reads again when
    /// the file changes.
    #[mvl::total]
    pub fn with_watched_policy(self, policy: Arc<Watched>) -> Gate {
        Gate { policy, ..self }
    }

    /// The policy in force, noting in the `decisions` log when its file
    /// changed, and whether the change took.
    #[mvl::partial]
    fn policy(&self) -> Arc<Policy> {
        let (policy, reload) = self.policy.current();
        if let Some(reload) = &reload {
            self.book.note_reload(reload);
        }
        policy
    }

    /// The same gate, checking every artifact against OSV's data before it
    /// is released.
    #[mvl::total]
    pub fn with_advisories(self, advisories: Arc<AdvisoryData>) -> Gate {
        Gate {
            advisories: Some(advisories),
            ..self
        }
    }

    /// The same gate, counting from `downloads` the users each artifact
    /// was served to, for the SBOM review.
    #[mvl::total]
    pub fn with_downloads(self, downloads: Arc<crate::logs::Log>) -> Gate {
        Gate {
            downloads: Some(downloads),
            ..self
        }
    }

    /// Who was served each artifact: the `downloads` table, read again when
    /// the last read is over [`SERVED_TTL_SECS`] old.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn served_users(&self) -> Arc<ServedUsers> {
        cached_users(&self.served, (self.clock)(), || {
            Arc::new(review::served_users(self.downloads.as_deref()))
        })
    }

    /// What the gate knows of package URLs, for `sluis sbom check` (#268):
    /// `{"purls":{PURL:{"known","advisories_now","users"}}}`, per purl of
    /// `?purls=a,b` (each percent-encoded, at most [`review::MAX_PURLS`]).
    /// A purl of a package type the gate doesn't serve is left out.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn review_answer(&self, rest: &str) -> Response {
        let list = rest.strip_prefix("?purls=").unwrap_or("");
        let purls: Vec<String> = list
            .split(',')
            .filter(|p| !p.is_empty())
            .filter_map(review::decode)
            .collect();
        if purls.len() > review::MAX_PURLS {
            return crate::http::server::text(
                400,
                "Bad Request",
                &format!(
                    "sluis gate: at most {} package URLs per review request\n",
                    review::MAX_PURLS
                ),
            );
        }
        let taken = self
            .reviewing
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _place = ReviewPlace(Arc::clone(&self.reviewing));
        if taken >= MAX_REVIEWS {
            let mut busy = crate::http::server::text(
                503,
                "Service Unavailable",
                "sluis gate: too many reviews at once; retry shortly\n",
            );
            busy.headers
                .push(("Retry-After".to_string(), "2".to_string()));
            return busy;
        }
        self.book.notice_outside_changes();
        let users = self.served_users();
        let mut answers = Vec::new();
        let policy = self.policy();
        for purl in purls {
            let target = review::target(&purl);
            // The policy's say first (#413): a git component, or a package
            // an `[[allow_source]]` entry names, has no records to look at.
            if let Some(facts) = review::policy_facts(&target, &policy) {
                answers.push((purl, facts));
                continue;
            }
            let Target::Package {
                registry,
                name,
                version,
            } = target
            else {
                continue;
            };
            self.book.refresh_package(registry, &name);
            let records: Vec<crate::record::Record> = self
                .book
                .artifacts_of(&(registry, name.clone(), version.clone(), None))
                .iter()
                .filter_map(|id| self.book.record(id))
                .collect();
            let served: std::collections::HashSet<&String> = records
                .iter()
                .filter_map(|r| users.get(&r.purl()))
                .flatten()
                .collect();
            let now = match &self.advisories {
                None => Now::Unavailable("this gate has no advisory data".to_string()),
                Some(data) => match data.affecting(registry, &name, std::slice::from_ref(&version))
                {
                    Ok(mut found) => Now::Checked(found.pop().unwrap_or_default()),
                    Err(e) => Now::Unavailable(format!("{e:?}")),
                },
            };
            let assessment = Assessment {
                purl: purl.clone(),
                target: review::target(&purl),
                known: review::known(&records),
                now: Some(now),
                users: served.len(),
            };
            answers.push((purl, review::facts_json(&assessment)));
        }
        let body = crate::json::Value::Object(vec![(
            "purls".to_string(),
            crate::json::Value::Object(answers),
        )]);
        json_response(200, "OK", body.to_json().into_bytes(), "application/json")
    }

    /// What OSV's data says about `versions` of `package`, one answer per
    /// version: [`Advisories::Unavailable`] for each when the data can't be
    /// read, [`Advisories::NotChecked`] in a gate without data.
    #[mvl::partial]
    fn advisories_for(
        &self,
        registry: Registry,
        package: &str,
        versions: &[String],
    ) -> Vec<Advisories> {
        self.advisories_and_fixes_for(registry, package, versions)
            .into_iter()
            .map(|(advisories, _)| advisories)
            .collect()
    }

    /// [`Gate::advisories_for`], and for each version the advisories that
    /// name it as their fix (#190): none when the data can't be read, so a
    /// fix then waits the full delay.
    #[mvl::partial]
    fn advisories_and_fixes_for(
        &self,
        registry: Registry,
        package: &str,
        versions: &[String],
    ) -> Vec<(Advisories, Vec<Advisory>)> {
        let Some(data) = &self.advisories else {
            return vec![(Advisories::NotChecked, Vec::new()); versions.len()];
        };
        match data.bearing_on(registry, package, versions) {
            Ok(found) => found
                .into_iter()
                .map(|b| (Advisories::Checked(b.affecting), b.fixed))
                .collect(),
            Err(e) => {
                let why = match e {
                    crate::osv::OsvError::NoDatabase(why) | crate::osv::OsvError::Database(why) => {
                        why
                    }
                    other => format!("{other:?}"),
                };
                vec![(Advisories::Unavailable(why), Vec::new()); versions.len()]
            }
        }
    }

    /// The advisories that name `version` as their fix, when the policy has
    /// `[security_fixes]`; none otherwise, or when the data can't be read.
    #[mvl::partial]
    fn fixes_for(&self, registry: Registry, package: &str, version: &str) -> Vec<Advisory> {
        if self.policy().security_fixes.is_none() {
            return Vec::new();
        }
        self.advisories_and_fixes_for(registry, package, &[version.to_string()])
            .into_iter()
            .next()
            .map(|(_, fixes)| fixes)
            .unwrap_or_default()
    }

    /// The release state of versions of a package, as JSON (ADR-0013):
    /// `{"versions":{"1.0.0":{"state","native","reason"}}}`, `unknown` for a
    /// version the gate never saw.
    #[mvl::partial]
    fn state_answer(&self, rest: &str) -> Response {
        let (target, query) = rest.split_once('?').unwrap_or((rest, ""));
        let versions: Vec<String> = query
            .strip_prefix("versions=")
            .unwrap_or("")
            .split(',')
            .filter(|v| !v.is_empty())
            .map(str::to_string)
            .collect();
        let package = target.split_once('/').and_then(|(registry, name)| {
            let registry = Registry::from_name(registry)?;
            let package = match registry {
                Registry::Cargo => cargo::crate_name(name),
                Registry::Npm => npm::packument_name(&format!("/{name}")),
                Registry::Pypi => pypi::normalize(name),
                // The audit writes a module's slashes as `%2f`.
                Registry::Go => Some(name.replace("%2f", "/").replace("%2F", "/"))
                    .filter(|m| go::valid_module(m)),
            }?;
            Some((registry, package))
        });
        let Some((registry, package)) = package else {
            return Refusal::not_found(format!(
                "sluis gate: {}{target} names no package\n",
                crate::protocol::STATE_PATH
            ))
            .into_response();
        };
        self.book.notice_outside_changes();
        let text = |s: &str| crate::json::Value::String(s.to_string());
        let answers = versions
            .into_iter()
            .map(|version| {
                let id = (registry, package.clone(), version.clone(), None);
                // A version with a record per file: a PyPI wheel or sdist, a
                // Go module's zip and `go.mod`.
                if [Registry::Pypi, Registry::Go].contains(&registry) {
                    return (
                        version.clone(),
                        self.files_state(registry, &package, &version),
                    );
                }
                self.book.refresh(std::slice::from_ref(&id));
                let fields = match self.book.standing(&id) {
                    Some(Standing::Trusted(record)) => vec![
                        ("state".to_string(), text(record.state.name())),
                        ("native".to_string(), text(&record.native.describe())),
                        ("reason".to_string(), text(&record.reason)),
                    ],
                    Some(Standing::Untrusted(why)) => vec![
                        ("state".to_string(), text("quarantined")),
                        (
                            "reason".to_string(),
                            text(&format!("its record can't be trusted: {why}")),
                        ),
                    ],
                    None => vec![("state".to_string(), text("unknown"))],
                };
                (version, crate::json::Value::Object(fields))
            })
            .collect();
        let body = crate::json::Value::Object(vec![(
            "versions".to_string(),
            crate::json::Value::Object(answers),
        )]);
        json_response(200, "OK", body.to_json().into_bytes(), "application/json")
    }

    /// What the gate knows of one package: every version's state and the
    /// reason it stands there, for `sluis explain`.
    #[mvl::partial]
    /// The policy in force, as text: a server audit applies the org's list
    /// on the server to its local checks (allowed git owners and sources),
    /// so one list rules. 404 when the defaults are in force with no file
    /// behind them.
    fn policy_answer(&self) -> Response {
        let text = self
            .policy
            .path()
            .and_then(|path| std::fs::read_to_string(path).ok());
        match text {
            Some(text) => Response {
                status: 200,
                reason: "OK".to_string(),
                headers: vec![(
                    "Content-Type".to_string(),
                    "text/plain; charset=utf-8".to_string(),
                )],
                body: text.into_bytes(),
            },
            None => Refusal::not_found(
                "sluis: no policy file is in force here; the server runs the default policy\n"
                    .to_string(),
            )
            .into_response(),
        }
    }

    #[mvl::partial]
    fn explain_answer(&self, rest: &str) -> Response {
        use crate::explain;
        let Some((registry, package)) = rest
            .split_once('/')
            .and_then(|(registry, name)| Registry::from_name(registry).map(|r| (r, name)))
        else {
            return Refusal::not_found(format!(
                "sluis gate: {}{rest} names no package\n",
                crate::protocol::EXPLAIN_PATH
            ))
            .into_response();
        };
        let text = |s: &str| crate::json::Value::String(s.to_string());
        // A record the baseline holds is re-judged at every ask: report what
        // the gate would serve now, not what the record said last time.
        self.book.refresh_package(registry, package);
        let versions = explain::of_package(&self.book, registry, package)
            .into_iter()
            .map(|entry| {
                (
                    entry.version.clone(),
                    crate::json::Value::Object(vec![
                        ("state".to_string(), text(entry.state.name())),
                        ("reason".to_string(), text(&entry.reason)),
                        (
                            "since".to_string(),
                            crate::json::Value::Number(entry.since as f64),
                        ),
                    ]),
                )
            })
            .collect();
        let body = crate::json::Value::Object(vec![
            ("registry".to_string(), text(registry.name())),
            ("package".to_string(), text(package)),
            ("versions".to_string(), crate::json::Value::Object(versions)),
        ]);
        json_response(200, "OK", body.to_json().into_bytes(), "application/json")
    }

    /// What the server knows of a version that has several artifacts, per
    /// file: a PyPI version has a record for each wheel and sdist (and
    /// `.metadata` file) fetched, a Go version one for its zip and one for its
    /// `go.mod`. The answer lists them, `{"state":…,"files":[{"purl","native",
    /// "state","reason"}]}`, and the version's own state is the worst of them.
    #[mvl::partial]
    fn files_state(&self, registry: Registry, package: &str, version: &str) -> crate::json::Value {
        use crate::json::Value;
        let text = |s: &str| Value::String(s.to_string());
        self.book.refresh_package(registry, package);
        let ids =
            self.book
                .artifacts_of(&(registry, package.to_string(), version.to_string(), None));
        let mut files = Vec::new();
        let mut worst: Option<(u8, String, String)> = None;
        for id in &ids {
            let (state, reason, native, purl) = match self.book.standing(id) {
                Some(Standing::Trusted(record)) => (
                    record.state.name().to_string(),
                    record.reason.clone(),
                    record.native.describe(),
                    record.purl(),
                ),
                Some(Standing::Untrusted(why)) => (
                    "quarantined".to_string(),
                    format!("its record can't be trusted: {why}"),
                    String::new(),
                    crate::record::artifact_url(id.0, &id.1, &id.2, id.3.as_deref()),
                ),
                None => continue,
            };
            let rank = match state.as_str() {
                "blocked" => 4,
                "recalled" => 3,
                "quarantined" => 2,
                _ => 1,
            };
            if worst.as_ref().is_none_or(|(r, _, _)| rank > *r) {
                worst = Some((rank, state.clone(), reason.clone()));
            }
            files.push(Value::Object(vec![
                ("purl".to_string(), text(&purl)),
                ("native".to_string(), text(&native)),
                ("state".to_string(), text(&state)),
                ("reason".to_string(), text(&reason)),
            ]));
        }
        match worst {
            Some((_, state, reason)) => Value::Object(vec![
                ("state".to_string(), text(&state)),
                ("reason".to_string(), text(&reason)),
                ("files".to_string(), Value::Array(files)),
            ]),
            None => Value::Object(vec![("state".to_string(), text("unknown"))]),
        }
    }

    /// The current snapshot, or a `304` for a downstream that holds it.
    #[mvl::partial]
    fn snapshot(&self, request: &RequestHead) -> Response {
        let policy = self.policy();
        match self.issuer.current(&self.book, &policy, (self.clock)()) {
            Ok((sequence, text)) => {
                let etag = format!("\"sluis-snapshot-{sequence}\"");
                let held = request
                    .header("if-none-match")
                    .is_some_and(|offered| offered.split(',').any(|e| e.trim() == etag));
                let mut response = if held {
                    json_response(304, "Not Modified", Vec::new(), "application/json")
                } else {
                    json_response(200, "OK", text.into_bytes(), "application/json")
                };
                response.headers.push(("ETag".to_string(), etag));
                response
            }
            Err(e) => crate::http::server::text(
                503,
                "Service Unavailable",
                &format!("sluis gate: the snapshot can't be issued: {e}\n"),
            ),
        }
    }

    /// What OSV's data says about versions of a package, as JSON:
    /// `{"versions":{"2.1.3":[{"id","severity","summary"}]}}`. No data is a
    /// 503 that says so: never an empty answer for "couldn't check".
    #[mvl::partial]
    fn advisories_answer(&self, rest: &str) -> Response {
        let (target, query) = rest.split_once('?').unwrap_or((rest, ""));
        let versions: Vec<String> = query
            .strip_prefix("versions=")
            .unwrap_or("")
            .split(',')
            .filter(|v| !v.is_empty())
            .map(str::to_string)
            .collect();
        let package = match target.split_once('/') {
            Some(("npm", name)) => npm::packument_name(&format!("/{name}")),
            _ => None,
        };
        let Some(package) = package else {
            return Refusal::not_found(format!(
                "sluis gate: {ADVISORIES_PATH}{target} names no npm package\n"
            ))
            .into_response();
        };
        let mut found = Vec::new();
        for (version, advisories) in
            versions
                .iter()
                .zip(self.advisories_for(Registry::Npm, &package, &versions))
        {
            match advisories {
                Advisories::Checked(list) => found.push((version.clone(), list)),
                Advisories::Unavailable(why) => {
                    return crate::http::server::text(
                        503,
                        "Service Unavailable",
                        &format!(
                            "sluis gate: the advisories of {package} can't be checked: {why}\n"
                        ),
                    );
                }
                Advisories::NotChecked => {
                    return crate::http::server::text(
                        503,
                        "Service Unavailable",
                        "sluis gate: this gate has no advisory data\n",
                    );
                }
            }
        }
        let text = |s: &str| crate::json::Value::String(s.to_string());
        let versions = found
            .into_iter()
            .map(|(version, list)| {
                let entries = list
                    .iter()
                    .map(|a| {
                        crate::json::Value::Object(vec![
                            ("id".to_string(), text(&a.id)),
                            (
                                "severity".to_string(),
                                match a.severity {
                                    Some(s) => text(&format!("{s:?}").to_lowercase()),
                                    None => crate::json::Value::Null,
                                },
                            ),
                            ("summary".to_string(), text(&a.summary)),
                        ])
                    })
                    .collect();
                (version, crate::json::Value::Array(entries))
            })
            .collect();
        let body = crate::json::Value::Object(vec![(
            "versions".to_string(),
            crate::json::Value::Object(versions),
        )]);
        Response {
            status: 200,
            reason: "OK".to_string(),
            headers: vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Cache-Control".to_string(), "no-cache".to_string()),
            ],
            body: body.to_json().into_bytes(),
        }
    }

    /// The same gate with another clock, for tests.
    #[mvl::total]
    pub fn with_clock(self, clock: fn() -> i64) -> Gate {
        Gate { clock, ..self }
    }

    /// The same gate, presenting `token` to layer 1, which requires it.
    #[mvl::total]
    pub fn with_token(self, token: String) -> Gate {
        Gate {
            token: Some(token),
            ..self
        }
    }

    /// The same gate, speaking another protocol version: for testing how
    /// adjacent versions work together (E3-S2).
    #[mvl::total]
    pub fn with_protocol_version(self, protocol: u32) -> Gate {
        Gate { protocol, ..self }
    }

    /// Answer a request from layer 3: artifacts verified and released,
    /// metadata built from the released set. This is the server's proxy port
    /// (ADR-0008): `GET` and `HEAD` only, no cookies, never HTML.
    #[mvl::partial]
    pub fn handle(&self, request: RequestHead) -> Response {
        let registry = Registry::from_path(&request.path).map_or("other", |(r, _)| r.name());
        crate::metrics::inc(
            "sluis_requests_total",
            &[("layer", "2"), ("registry", registry)],
        );
        harden_data_plane(self.respond(request))
    }

    /// [`Gate::handle`] before the data plane's last step. A `HEAD` is
    /// answered as a `GET`; the server loop leaves out the body.
    #[mvl::partial]
    fn respond(&self, request: RequestHead) -> Response {
        if let Err(refusal) =
            require_read(&request).and_then(|()| check_version_as(&request, self.protocol))
        {
            return refusal;
        }
        // Read the policy file first if it changed: layer 1 routes this
        // request by the policy in force (its internal namespaces).
        let _ = self.policy();
        if let Some(rest) = request.path.strip_prefix(ADVISORIES_PATH) {
            return self.advisories_answer(rest);
        }
        if let Some(rest) = request.path.strip_prefix(crate::review::REVIEW_PATH) {
            return self.review_answer(rest);
        }
        if let Some(rest) = request.path.strip_prefix(crate::protocol::STATE_PATH) {
            return self.state_answer(rest);
        }
        if let Some(rest) = request.path.strip_prefix(crate::protocol::EXPLAIN_PATH) {
            return self.explain_answer(rest);
        }
        if request.path == crate::protocol::POLICY_PATH {
            return self.policy_answer();
        }
        if request.path == crate::snapshot::SNAPSHOT_PATH {
            return self.snapshot(&request);
        }
        if request.path == crate::snapshot::KEY_PATH {
            return json_response(
                200,
                "OK",
                self.book.public_hex().as_bytes().to_vec(),
                "text/plain",
            );
        }
        let Some((registry, rest)) = Registry::from_path(&request.path) else {
            return match self.fetch(&request.path, &self.forward(&request)) {
                Ok(response) => pass_back(response),
                Err(refusal) => refusal,
            };
        };
        match (artifact_key(registry, rest), registry == Registry::Go) {
            (Some(key), _) => self.artifact(registry, &key, &request),
            // Go's `list`, `.info` and `@latest` are judged by when the Go
            // index says each version was first served (ADR-0016).
            (None, true) => match go::route(rest) {
                Some(
                    route @ (go::Route::List(_) | go::Route::Info(_, _) | go::Route::Latest(_)),
                ) => self.go_metadata(&route, rest, &request),
                _ => self.metadata(registry, rest, &request),
            },
            (None, false) => self.metadata(registry, rest, &request),
        }
    }

    /// The headers a request layer 2 makes of its own to layer 1 carries.
    #[mvl::total]
    fn internal_headers(&self, path: &str) -> Vec<(String, String)> {
        forward_headers_as(&RequestHead::get(path), self.protocol)
    }

    /// When layer 1 says a Go version was first served, if it does.
    #[mvl::total]
    fn go_published(response: &Response) -> Option<i64> {
        response
            .header(crate::upstream::PUBLISHED_HEADER)
            .and_then(|at| at.parse().ok())
    }

    /// Note when a Go version was first served, as the facts the delay rule
    /// reads.
    #[mvl::total]
    fn go_note(&self, module: &str, version: &str, published_at: Option<i64>) {
        let rest = format!("/{}/@v/{}.info", go::escape(module), go::escape(version));
        let facts = facts::Facts {
            published_at,
            ..facts::Facts::default()
        };
        self.facts
            .observe_versions(Registry::Go, &rest, &[(version.to_string(), facts)]);
    }

    /// The refusal for a Go version that is held: in quarantine, recalled or
    /// blocked, or younger than the delay. `None` if it may be served.
    #[mvl::partial]
    fn go_withheld(
        &self,
        module: &str,
        version: &str,
        published_at: Option<i64>,
        origin: Option<&str>,
    ) -> Option<Response> {
        let id = (Registry::Go, module.to_string(), version.to_string(), None);
        let what = format!("{module} {version}");
        self.book.refresh(std::slice::from_ref(&id));
        if self
            .book
            .held(Registry::Go, module)
            .iter()
            .any(|v| v == version)
        {
            return Some(
                Refusal::withheld(
                    "sluis gate",
                    &what,
                    "held",
                    "its record says it is not released",
                )
                .into_response_for(Some(Registry::Go)),
            );
        }
        let now = (self.clock)();
        let candidate = Candidate {
            registry: Registry::Go,
            package: module.to_string(),
            version: version.to_string(),
            published_at,
            first_seen: self.first_seen(&id, published_at, now),
            origin: origin.map(str::to_string),
            advisories: Advisories::NotChecked,
            // Only looked up when a fix may wait less (#190): `.info` and
            // `@latest` don't wait for the advisory data otherwise.
            fixes: self.fixes_for(Registry::Go, module, version),
            lookalike: None,
            install_code: InstallCode::default(),
        };
        match baseline::judge(&self.policy(), &candidate, now) {
            Verdict::Release => None,
            Verdict::Hold(held) => Some(
                Refusal::withheld("sluis gate", &what, "quarantined", &held.reason)
                    .into_response_for(Some(Registry::Go)),
            ),
            Verdict::Block(held) => Some(
                Refusal::withheld("sluis gate", &what, "blocked", &held.reason)
                    .into_response_for(Some(Registry::Go)),
            ),
        }
    }

    /// Go's `list`, `.info` and `@latest` for one module. A `list` comes from
    /// layer 1 with the time each version was first served; the versions
    /// the delay (or a recall) holds are left out, and the times with them.
    /// An `.info` of a held version is refused, and a held `@latest` becomes
    /// the highest version that is not held, so go resolves the one before.
    #[mvl::partial]
    fn go_metadata(&self, route: &go::Route, rest: &str, request: &RequestHead) -> Response {
        let headers = self.forward(request);
        let response = match self.fetch(&request.path, &headers) {
            Ok(response) => response,
            Err(refusal) => return refusal,
        };
        let origin = response.header(UPSTREAM_URL_HEADER).map(str::to_string);
        let published_at = Self::go_published(&response);
        if response.status != 200 {
            return pass_back(response);
        }
        match route {
            go::Route::List(module) => {
                let versions: Vec<(String, facts::Facts)> = go::list_times(&response.body)
                    .into_iter()
                    .map(|(version, published_at)| {
                        let facts = facts::Facts {
                            published_at,
                            ..facts::Facts::default()
                        };
                        (version, facts)
                    })
                    .collect();
                self.facts.observe_versions(Registry::Go, rest, &versions);
                let held = self.go_held(module, versions, origin.as_deref());
                text_response(go::filter_list(&response.body, &held))
            }
            go::Route::Info(module, version) => {
                self.go_note(module, version, published_at);
                self.go_withheld(module, version, published_at, origin.as_deref())
                    .unwrap_or_else(|| pass_back(response))
            }
            go::Route::Latest(module) => {
                let version = crate::json::parse(&response.body).ok().and_then(|v| {
                    v.get("Version")
                        .and_then(|v| v.as_str().map(str::to_string))
                });
                let Some(version) = version else {
                    return pass_back(response);
                };
                self.go_note(module, &version, published_at);
                if self
                    .go_withheld(module, &version, published_at, origin.as_deref())
                    .is_none()
                {
                    return pass_back(response);
                }
                self.go_latest_not_held(module, request, origin.as_deref())
            }
            go::Route::Mod(_, _) | go::Route::Zip(_, _) | go::Route::Sumdb(_) => {
                pass_back(response)
            }
        }
    }

    /// The versions of a Go module the book, the baseline or the delay hold.
    #[mvl::partial]
    fn go_held(
        &self,
        module: &str,
        versions: Vec<(String, facts::Facts)>,
        origin: Option<&str>,
    ) -> Vec<String> {
        let mut held = self.book.held(Registry::Go, module);
        let (refused, _) = self.refused_by_baseline(Registry::Go, module, versions, origin);
        held.extend(refused);
        held.sort();
        held.dedup();
        held
    }

    /// `@latest` when the version layer 1 gave is held: the highest version
    /// of the module's `list` that isn't, with its `.info`. Not found if every
    /// version is held.
    #[mvl::partial]
    fn go_latest_not_held(
        &self,
        module: &str,
        request: &RequestHead,
        origin: Option<&str>,
    ) -> Response {
        let not_found = |held: &[String]| {
            // The newest held version and why, from the record #426 writes.
            let newest = go::latest_of(held).and_then(|version| {
                let id = (Registry::Go, module.to_string(), version.clone(), None);
                let record = self.book.record(&id)?;
                Some(format!(
                    "; {version} is {}: {}",
                    record.state.name(),
                    record.reason.trim_start_matches(BY_POLICY)
                ))
            });
            Refusal::not_found(format!(
                "sluis gate: every version of {module} is held, so there is no latest{}\n",
                newest.unwrap_or_default()
            ))
            .into_response_for(Some(Registry::Go))
        };
        let list_path = format!("/go/{}/@v/list", go::escape(module));
        let list = match self.fetch(&list_path, &self.forward(request)) {
            Ok(list) if list.status == 200 => list,
            Ok(list) => return pass_back(list),
            Err(refusal) => return refusal,
        };
        let versions: Vec<(String, facts::Facts)> = go::list_times(&list.body)
            .into_iter()
            .map(|(version, published_at)| {
                let facts = facts::Facts {
                    published_at,
                    ..facts::Facts::default()
                };
                (version, facts)
            })
            .collect();
        let held = self.go_held(module, versions.clone(), origin);
        let free: Vec<String> = versions
            .into_iter()
            .map(|(version, _)| version)
            .filter(|version| !held.contains(version))
            .collect();
        let Some(latest) = go::latest_of(&free) else {
            return not_found(&held);
        };
        let info_path = format!("/go/{}/@v/{}.info", go::escape(module), go::escape(&latest));
        match self.fetch(&info_path, &self.forward(request)) {
            Ok(info) => pass_back(info),
            Err(refusal) => refusal,
        }
    }

    /// Before a Go artifact is judged: when it was first served, which only
    /// layer 1's `.info` answer says, if nothing has noted it yet.
    #[mvl::partial]
    fn go_facts_for(&self, key: &ArtifactKey) {
        let Some(id) = artifact_id(key) else {
            return;
        };
        if self.facts.get(&id).published_at.is_some() {
            return;
        }
        let path = format!("/go/{}/@v/{}.info", go::escape(&id.1), go::escape(&id.2));
        if let Ok(info) = self.fetch(&path, &self.internal_headers(&path)) {
            if info.status == 200 {
                self.go_note(&id.1, &id.2, Self::go_published(&info));
            }
        }
    }

    #[mvl::total]
    fn forward(&self, request: &RequestHead) -> Vec<(String, String)> {
        forward_headers_as(request, self.protocol)
    }

    /// An artifact: refused if recalled or blocked, else fetched, verified
    /// and released.
    #[mvl::partial]
    fn artifact(&self, registry: Registry, key: &ArtifactKey, request: &RequestHead) -> Response {
        if registry == Registry::Go {
            self.go_facts_for(key);
        }
        let id = artifact_id(key);
        if let Some(id) = &id {
            self.book.refresh(std::slice::from_ref(id));
            if let Some(refusal) = self.withheld(registry, key, id) {
                return refusal;
            }
        }
        let response = match self.fetch(&request.path, &self.forward(request)) {
            Ok(response) => response,
            Err(refusal) => return refusal,
        };
        if response.status != 200 {
            return self.unfetchable(registry, key, id.as_ref(), response);
        }
        self.verified(registry, key, id, response)
    }

    /// Layer 1 has no such artifact (any more). For one held in quarantine
    /// that means it can't be verified again: say why it is held, rather than
    /// only that it's gone.
    #[mvl::partial]
    fn unfetchable(
        &self,
        registry: Registry,
        key: &ArtifactKey,
        id: Option<&Id>,
        response: Response,
    ) -> Response {
        let held = id.and_then(|id| self.book.record(id));
        match held {
            Some(record) if record.state == State::Quarantined => Refusal::withheld(
                "sluis gate",
                &describe(key),
                "held in quarantine",
                &format!(
                    "{}; and it can't be fetched again to check it (the registry answered {})",
                    record.reason, response.status
                ),
            )
            .into_response_for(Some(registry)),
            _ => pass_back(response),
        }
    }

    /// The refusal for an artifact the book won't release, if it is one.
    #[mvl::partial]
    fn withheld(&self, registry: Registry, key: &ArtifactKey, id: &Id) -> Option<Response> {
        match self.book.standing(id)? {
            Standing::Trusted(record) => match record.state {
                // A block the baseline made is judged again once the bytes
                // are verified: the policy may no longer hold it.
                State::Blocked if record.by_policy() => None,
                State::Recalled | State::Blocked => Some(
                    Refusal::withheld(
                        "sluis gate",
                        &describe(key),
                        record.state.name(),
                        &record.reason,
                    )
                    .into_response_for(Some(registry)),
                ),
                State::Quarantined | State::Released => None,
            },
            Standing::Untrusted(why) => Some(incident(
                Refusal::withheld(
                    "sluis gate",
                    &describe(key),
                    "held",
                    &format!("its record can't be trusted: {why}"),
                ),
                registry,
            )),
        }
    }

    /// An artifact from layer 1: released only if it matches the hash
    /// current metadata publishes for it, and only with a signed record that
    /// says so.
    #[mvl::partial]
    fn verified(
        &self,
        registry: Registry,
        key: &ArtifactKey,
        id: Option<Id>,
        response: Response,
    ) -> Response {
        let Some(id) = id else {
            return incident(
                Refusal::unverifiable("sluis gate", &describe(key)),
                registry,
            );
        };
        let published = self.references.expected(key, |path| {
            let body = self
                .fetch(
                    path,
                    &forward_headers_as(&RequestHead::get(path), self.protocol),
                )
                .ok()
                .filter(|r| r.status == 200)
                .map(|r| r.body)?;
            self.observe(registry, path, &body);
            Some(body)
        });
        let internal_go = published.is_none() && self.is_internal_go(key);
        let Some(native) = published.or_else(|| self.first_use_hash(key, &id, &response.body))
        else {
            return incident(
                Refusal::unverifiable("sluis gate", &describe(key)),
                registry,
            );
        };
        let url = response
            .header(UPSTREAM_URL_HEADER)
            .unwrap_or("unknown")
            .to_string();
        let Response {
            status,
            reason,
            headers,
            body,
        } = response;
        let sluis_hash = Sha256::of(&body);
        if self.book.blob_untrusted(&sluis_hash) {
            return incident(
                Refusal::withheld(
                    "sluis gate",
                    &describe(key),
                    "held",
                    "its record at the server can't be trusted",
                ),
                registry,
            );
        }
        // What it runs on install, read from its name and zip directory
        // before the bytes go into verification; they are released only if
        // they verify.
        let install = match registry {
            Registry::Pypi => pypi::install_code(&key.artifact, &body),
            // npm's lifecycle scripts and cargo's build.rs arrive with E10.
            Registry::Cargo | Registry::Npm | Registry::Go => InstallCode::default(),
        };
        // The bytes that match their published hash go to the malware scan
        // (#373); the labelled bytes can't be borrowed, so it reads them
        // here, and its verdict is applied below once they verify.
        let scan = match &self.scanner {
            Some(scanner) if native.verify(&body) => Some(scanner.scan(&body)),
            _ => None,
        };
        match verify_artifact("sluis gate", key, Some(&native), body) {
            Ok(bytes) => {
                if let Err(refusal) =
                    self.scanned(registry, key, &id, &native, &sluis_hash, &url, scan)
                {
                    return refusal;
                }
                let judged = self.judged(registry, key, &id, &native, &sluis_hash, &url, &install);
                let judged = match judged {
                    Ok(judged) => judged,
                    Err(refusal) => return refusal,
                };
                let headers = pass_back(Response {
                    status,
                    reason: reason.clone(),
                    headers,
                    body: Vec::new(),
                })
                .headers;
                match self.release(
                    registry,
                    key,
                    &id,
                    &native,
                    sluis_hash,
                    &url,
                    judged,
                    install.describe(),
                    bytes,
                ) {
                    Ok(body) => {
                        let mut headers = headers;
                        if internal_go {
                            // Layer 3 has no registry hash for it either.
                            headers.push((NATIVE_HEADER.to_string(), native.describe()));
                        }
                        Response {
                            status,
                            reason,
                            headers,
                            body,
                        }
                    }
                    Err(refusal) => refusal,
                }
            }
            Err(rejected) => {
                if let Some(mismatch) = &rejected.mismatch {
                    let expected = mismatch.expected.describe();
                    let actual = mismatch.actual.describe();
                    self.quarantine(&id, &native, &url, &expected, &actual, &sluis_hash);
                }
                incident(rejected.refusal, registry)
            }
        }
    }

    /// Whether `key` is a Go module of an internal namespace: fetched from
    /// its internal registry only, and in no checksum database.
    #[mvl::total]
    fn is_internal_go(&self, key: &ArtifactKey) -> bool {
        key.registry == Registry::Go
            && self
                .policy()
                .internal_for(Registry::Go, &key.package)
                .is_some()
    }

    /// The hash an internal Go module's artifact is held to, since no registry
    /// publishes one (ADR-0017): the one its record already has, so a later
    /// fetch that differs is refused; else the hash of these bytes, which
    /// the record then keeps (trust on first use).
    #[mvl::total]
    fn first_use_hash(&self, key: &ArtifactKey, id: &Id, body: &[u8]) -> Option<NativeHash> {
        if !self.is_internal_go(key) {
            return None;
        }
        match self.book.record(id) {
            Some(record) if matches!(record.native, NativeHash::Go(_)) => Some(record.native),
            _ => go::native_of(&key.artifact, body),
        }
    }

    /// Release verified bytes: write the record if this is the first time
    /// (or the artifact was held), check it against the record if not, and
    /// hand the bytes on only with the record's permit.
    #[mvl::partial]
    #[allow(clippy::too_many_arguments)]
    fn release(
        &self,
        registry: Registry,
        key: &ArtifactKey,
        id: &Id,
        native: &NativeHash,
        sluis_hash: Sha256,
        url: &str,
        judged: Judged,
        install_code: Option<String>,
        bytes: VerifiedBytes,
    ) -> Result<Vec<u8>, Response> {
        let what = describe(key);
        // A recall may have landed while these bytes were fetched.
        self.book.refresh(std::slice::from_ref(id));
        let released = match self.book.record(id) {
            // An administrator's release of a version never fetched (#426)
            // has no hash yet: these bytes are its first, and are kept below.
            Some(record)
                if matches!(
                    (record.state, record.sluis_sha256.is_some()),
                    (State::Released, true)
                ) =>
            {
                // What was released is what is being served again.
                if record.sluis_sha256.as_ref() != Some(&sluis_hash) {
                    self.book.note_incident(
                        &format!("{what}: the bytes differ from the released record"),
                        "refused",
                    );
                    return Err(incident(
                        Refusal::withheld(
                            "sluis gate",
                            &what,
                            "held",
                            "its bytes differ from what its record released",
                        ),
                        registry,
                    ));
                }
                true
            }
            _ => false,
        };
        if !released {
            let facts = self.facts.get(id);
            // The administrator's release, and its reason, outlast the first fetch.
            let admin_reason = self
                .book
                .record(id)
                .filter(crate::record::Record::released_by_admin)
                .map(|r| r.reason);
            let draft = Draft {
                sluis_sha256: Some(sluis_hash),
                native: native.clone(),
                upstream_url: url.to_string(),
                published_at: facts.published_at,
                licence: facts.licence,
                yanked: facts.yanked,
                install_code,
                advisories: judged.advisories,
                informational: judged.informational,
                state: State::Released,
                reason: match (admin_reason, judged.early) {
                    (Some(reason), _) => reason,
                    (None, early) => match early {
                        Some(early) => {
                            format!(
                                "integrity checked against the hash the registry publishes; {early}"
                            )
                        }
                        None => {
                            "integrity checked against the hash the registry publishes".to_string()
                        }
                    },
                },
            };
            if let Err(e) = self.book.write(id, draft) {
                // Recalled or blocked while these bytes were being fetched.
                if let Some(refusal) = self.withheld(registry, key, id) {
                    return Err(refusal);
                }
                return Err(Refusal::unreachable(
                    "sluis gate",
                    "the artifact record",
                    "locally",
                    &crate::http::client::FetchError::Io(e.to_string()),
                )
                .into_response_for(Some(registry)));
            }
        }
        match self.book.permit(id) {
            Some(permit) => Ok(into_response_body(release(bytes, &permit))),
            None => Err(Refusal::withheld(
                "sluis gate",
                &what,
                "held",
                "its record no longer says released",
            )
            .into_response_for(Some(registry))),
        }
    }

    /// The malware scan of verified bytes (#373): `Ok` if no scanner is set
    /// or it found nothing; else the refusal. A detection is written as a
    /// block that isn't by policy, so the baseline never re-judges it and an
    /// administrator must release it. A scan with no answer fails closed: the
    /// bytes are refused as an incident and nothing is recorded, so the next
    /// request scans again.
    #[mvl::partial]
    #[allow(clippy::too_many_arguments)]
    fn scanned(
        &self,
        registry: Registry,
        key: &ArtifactKey,
        id: &Id,
        native: &NativeHash,
        sluis_hash: &Sha256,
        url: &str,
        scan: Option<Result<crate::clamd::Scan, crate::clamd::ScanError>>,
    ) -> Result<(), Response> {
        // A scanner is set exactly when `scan` is `Some` for verified bytes.
        let Some(outcome) = scan else {
            return Ok(());
        };
        let what = describe(key);
        match outcome {
            Ok(crate::clamd::Scan::Clean) => Ok(()),
            Ok(crate::clamd::Scan::Found(signature)) => {
                let reason = format!("{MALWARE}ClamAV found {signature}");
                let facts = self.facts.get(id);
                let draft = Draft {
                    sluis_sha256: Some(sluis_hash.clone()),
                    native: native.clone(),
                    upstream_url: url.to_string(),
                    published_at: facts.published_at,
                    licence: facts.licence,
                    yanked: facts.yanked,
                    install_code: None,
                    advisories: Vec::new(),
                    informational: BTreeMap::new(),
                    state: State::Blocked,
                    reason: reason.clone(),
                };
                let action = match self.book.write(id, draft) {
                    Ok(_) => "blocked",
                    Err(_) => "refused (the record could not be written)",
                };
                self.book
                    .note_incident(&format!("{} {}: {reason}", id.1, id.2), action);
                Err(
                    Refusal::withheld("sluis gate", &what, State::Blocked.name(), &reason)
                        .into_response_for(Some(registry)),
                )
            }
            Err(why) => {
                self.book.note_incident(
                    &format!("{} {}: malware scan failed: {why}", id.1, id.2),
                    "refused, nothing released",
                );
                Err(incident(
                    Refusal::withheld(
                        "sluis gate",
                        &what,
                        "held",
                        &format!("the malware scan gave no answer ({why})"),
                    ),
                    registry,
                ))
            }
        }
    }

    /// The baseline's verdict on verified bytes about to be released: the
    /// advisories to record with them if they may be, else the refusal, with
    /// the record saying why they are held or blocked.
    #[mvl::partial]
    #[allow(clippy::too_many_arguments)]
    fn judged(
        &self,
        registry: Registry,
        key: &ArtifactKey,
        id: &Id,
        native: &NativeHash,
        sluis_hash: &Sha256,
        url: &str,
        install: &InstallCode,
    ) -> Result<Judged, Response> {
        let facts = self.facts.get(id);
        let now = (self.clock)();
        let (advisories, fixes) = self
            .advisories_and_fixes_for(registry, &id.1, std::slice::from_ref(&id.2))
            .pop()
            .unwrap_or((Advisories::NotChecked, Vec::new()));
        let ids: Vec<String> = match &advisories {
            Advisories::Checked(found) => found.iter().map(|a| a.id.clone()).collect(),
            Advisories::Unavailable(_) | Advisories::NotChecked => Vec::new(),
        };
        let kinds = match &advisories {
            Advisories::Checked(found) => osv::kinds(found),
            Advisories::Unavailable(_) | Advisories::NotChecked => BTreeMap::new(),
        };
        let candidate = Candidate {
            registry,
            package: id.1.clone(),
            version: id.2.clone(),
            published_at: facts.published_at,
            first_seen: self.first_seen(id, facts.published_at, now),
            origin: Some(url.to_string()),
            advisories,
            fixes,
            lookalike: crate::typosquat::lookalike(registry, &id.1),
            install_code: install.clone(),
        };
        // An administrator's release outranks the baseline's hold, as in the
        // index (#408): it is not judged again, nor overwritten (#430).
        // `withheld()` has already refused a recall or block.
        if self.book.record(id).is_some_and(|r| r.released_by_admin()) {
            return Ok(Judged {
                advisories: ids,
                informational: kinds,
                early: None,
            });
        }
        let policy = self.policy();
        let (state, held) = match baseline::judge(&policy, &candidate, now) {
            Verdict::Release => {
                return Ok(Judged {
                    advisories: ids,
                    informational: kinds,
                    early: baseline::released_early(&policy, &candidate, now),
                });
            }
            Verdict::Hold(held) => (State::Quarantined, held),
            Verdict::Block(held) => (State::Blocked, held),
        };
        let draft = Draft {
            sluis_sha256: Some(sluis_hash.clone()),
            native: native.clone(),
            upstream_url: url.to_string(),
            published_at: facts.published_at,
            licence: facts.licence,
            yanked: facts.yanked,
            install_code: install.describe(),
            advisories: ids,
            informational: kinds,
            state,
            reason: format!("{BY_POLICY}{}", held.reason),
        };
        // Written only on a change, so a held artifact asked for again
        // doesn't rewrite its record every time.
        let unchanged = self.book.record(id).is_some_and(|r| {
            r.sluis_sha256.is_some() && r.state == state && r.reason == draft.reason
        });
        if !unchanged {
            match self.book.write(id, draft) {
                Ok(_) | Err(_) => {}
            }
        }
        Err(
            Refusal::withheld("sluis gate", &describe(key), state.name(), &held.reason)
                .into_response_for(Some(registry)),
        )
    }

    /// When the gate first saw `id`: its record's first-seen time, else, for
    /// a version the registry gives no publish time for, the time it was
    /// first judged here.
    #[mvl::total]
    fn first_seen(&self, id: &Id, published_at: Option<i64>, now: i64) -> Option<i64> {
        if let Some(record) = self.book.record(id) {
            return Some(record.first_seen);
        }
        if published_at.is_some() {
            return None;
        }
        let mut seen = self.seen.lock().ok()?;
        Some(*seen.entry(id.clone()).or_insert(now))
    }

    /// Record a version the baseline hides from the index, so it shows as
    /// held without anyone asking for its file (#426). Written once per
    /// state and reason (true if it wrote), while `room` is left in the
    /// listing's budget; a record with bytes or from an administrator, a
    /// recall or a failed check is left as it is.
    #[mvl::partial]
    fn note_hidden(
        &self,
        id: &Id,
        facts: &facts::Facts,
        origin: Option<&str>,
        why: &str,
        advisories: &Advisories,
        room: bool,
    ) -> bool {
        if !room {
            return false;
        }
        let state = State::Quarantined;
        let reason = format!("{BY_POLICY}{why}");
        let current = self.book.record(id);
        let skip = current.as_ref().is_some_and(|r| {
            !r.by_policy() || r.sluis_sha256.is_some() || (r.state == state && r.reason == reason)
        });
        if skip {
            return false;
        }
        let draft = Draft {
            sluis_sha256: None,
            native: unfetched(id.0),
            upstream_url: origin.unwrap_or_default().to_string(),
            published_at: facts.published_at,
            licence: facts.licence.clone(),
            yanked: facts.yanked.clone(),
            install_code: None,
            advisories: match advisories {
                Advisories::Checked(found) => found.iter().map(|a| a.id.clone()).collect(),
                Advisories::Unavailable(_) | Advisories::NotChecked => Vec::new(),
            },
            informational: match advisories {
                Advisories::Checked(found) => osv::kinds(found),
                Advisories::Unavailable(_) | Advisories::NotChecked => BTreeMap::new(),
            },
            state,
            reason,
        };
        self.book.write(id, draft).is_ok()
    }

    /// The versions a metadata body lists (read with [`facts::versions`])
    /// that the baseline doesn't release, and the first instant one held
    /// only for the delay is released.
    #[mvl::partial]
    fn refused_by_baseline(
        &self,
        registry: Registry,
        package: &str,
        versions: Vec<(String, facts::Facts)>,
        origin: Option<&str>,
    ) -> (Vec<String>, Option<i64>) {
        let now = (self.clock)();
        let policy = self.policy();
        let names: Vec<String> = versions.iter().map(|(v, _)| v.clone()).collect();
        // Listing doesn't wait for data that isn't there: the artifact is
        // held when it is asked for.
        let advisories: Vec<(Advisories, Vec<Advisory>)> = self
            .advisories_and_fixes_for(registry, package, &names)
            .into_iter()
            .map(|(a, fixes)| match a {
                Advisories::Unavailable(_) => (Advisories::NotChecked, fixes),
                checked => (checked, fixes),
            })
            .collect();
        // An administrator's release outranks the baseline's hold, here as
        // at download (#408).
        let released = self.book.released(registry, package);
        let mut refused = Vec::new();
        let mut until: Option<i64> = None;
        let mut written = 0;
        for ((version, facts), (advisories, fixes)) in versions.into_iter().zip(advisories) {
            if released.contains(&version) {
                continue;
            }
            let id = (registry, package.to_string(), version.clone(), None);
            let candidate = Candidate {
                registry,
                package: package.to_string(),
                version: version.clone(),
                published_at: facts.published_at,
                first_seen: self.first_seen(&id, facts.published_at, now),
                origin: origin.map(str::to_string),
                advisories,
                fixes,
                // Checked when the artifact is asked for, which explains
                // the hold; listing a look-alike isn't refused.
                lookalike: None,
                // Per file, judged when the file is fetched.
                install_code: InstallCode::default(),
            };
            let held = match baseline::judge(&policy, &candidate, now) {
                Verdict::Release => {
                    match self.book.forget_hidden(&id) {
                        Ok(()) | Err(_) => {}
                    }
                    continue;
                }
                Verdict::Hold(held) | Verdict::Block(held) => held,
            };
            if held.is_delay() {
                let release = baseline::delay_until(&policy, &candidate, now);
                until = Some(until.map_or(release, |u| u.min(release)));
            }
            // Hidden, not yet fetched: quarantined, so an administrator finds
            // it there; the download records a block as blocked (#426).
            let noted = self.note_hidden(
                &id,
                &facts,
                origin,
                &held.reason,
                &candidate.advisories,
                written < HIDDEN_WRITES,
            );
            if noted {
                written = written.saturating_add(1);
            }
            refused.push(version);
        }
        (refused, until)
    }

    /// An artifact that failed verification: its bytes leave the mirror, and
    /// the book records it as held in quarantine, with the incident.
    #[mvl::partial]
    fn quarantine(
        &self,
        id: &Id,
        native: &NativeHash,
        url: &str,
        expected: &str,
        actual: &str,
        sluis_hash: &Sha256,
    ) {
        match self.book.discard(id.0, sluis_hash) {
            Ok(()) | Err(_) => {}
        }
        let reason = format!(
            "integrity mismatch: the registry publishes {expected}, the bytes hash to {actual}"
        );
        let facts = self.facts.get(id);
        let draft = Draft {
            sluis_sha256: None,
            native: native.clone(),
            upstream_url: url.to_string(),
            published_at: facts.published_at,
            licence: facts.licence,
            yanked: facts.yanked,
            // Its bytes didn't verify: nothing is known of what it runs.
            install_code: None,
            advisories: Vec::new(),
            informational: BTreeMap::new(),
            state: State::Quarantined,
            reason: reason.clone(),
        };
        let action = match self.book.write(id, draft) {
            Ok(_) => "quarantined, bytes dropped",
            Err(_) => "bytes dropped (the record could not be written)",
        };
        self.book
            .note_incident(&format!("{} {}: {reason}", id.1, id.2), action);
    }

    /// Recall every released artifact of a project its registry quarantined,
    /// so the signed snapshot takes the recall to every downstream, which
    /// then refuses what it cached too. Not by policy: a rescan leaves it,
    /// and an administrator releases it once the registry lifts the
    /// quarantine.
    #[mvl::partial]
    fn recall_quarantined(&self, registry: Registry, package: &str) {
        self.book.refresh_package(registry, package);
        for id in self.book.ids() {
            let mine = [id.0 == registry, id.1 == package];
            if mine.contains(&false) {
                continue;
            }
            if self.book.record(&id).map(|r| r.state) != Some(State::Released) {
                continue;
            }
            let reason = "quarantined by its registry (PyPI project status, PEP 792)";
            match self.book.set_state(&id, State::Recalled, reason) {
                Ok(record) => self
                    .book
                    .note_incident(&format!("{}: {reason}", record.purl()), "recalled"),
                Err(_) => self.book.note_incident(
                    &format!("{} {}: {reason}", id.1, id.2),
                    "could not be recalled",
                ),
            }
        }
    }

    /// What a view of `package`'s metadata is checked against now. The book
    /// is read again for the package first, so a recall made by another
    /// process shows in the generation.
    #[mvl::partial]
    fn inputs(&self, registry: Registry, package: &str) -> Inputs {
        self.book.refresh_package(registry, package);
        // The policy is read (again, if its file changed) before its epoch is.
        let _policy = self.policy();
        Inputs {
            generation: self.book.generation(),
            epoch: self.policy.epoch(),
            advisories: self
                .advisories
                .as_ref()
                .and_then(|data| data.stamp(registry)),
            now: (self.clock)(),
        }
    }

    /// What `view` answers `request` with: a `304` if the client has this
    /// very document, else the document.
    #[mvl::total]
    fn answer_from(view: &View, request: &RequestHead) -> Response {
        let not_modified = request
            .header("if-none-match")
            .is_some_and(|offered| offered.split(',').any(|e| e.trim() == view.etag));
        if not_modified {
            Response {
                status: 304,
                reason: "Not Modified".to_string(),
                headers: view.headers.clone(),
                body: Vec::new(),
            }
        } else {
            Response {
                status: 200,
                reason: "OK".to_string(),
                headers: view.headers.clone(),
                body: view.body.clone(),
            }
        }
    }

    /// `response` with layer 1's answer state on it, if it gave one.
    #[mvl::total]
    fn with_mirror(mut response: Response, mirror: Option<String>) -> Response {
        if let Some(mirror) = mirror {
            response.headers.push((MIRROR_HEADER.to_string(), mirror));
        }
        response
    }

    /// Keep `view` for `package`, unless it alone would fill the space.
    #[mvl::total]
    fn keep_view(&self, registry: Registry, package: &str, view: View) {
        if view.body.len() > MAX_VIEW_BYTES {
            return;
        }
        let Ok(mut views) = self.views.lock() else {
            return;
        };
        let held: usize = views.values().map(|v| v.body.len()).sum();
        if held.saturating_add(view.body.len()) > MAX_VIEW_BYTES {
            views.clear();
        }
        views.insert((registry, package.to_string()), Arc::new(view));
    }

    /// Metadata: passed on for its hashes and facts, without the versions
    /// the book holds, under an ETag of its own.
    ///
    /// The view is kept per package. The next request offers layer 1 the
    /// ETag the document had, and when layer 1 says it is unchanged and
    /// nothing the view was built from has changed (the released set, the
    /// policy, OSV's data, the delay running out), the view answers: no
    /// parse, no hash, and a `304` to a client that has it.
    #[mvl::partial]
    fn metadata(&self, registry: Registry, rest: &str, request: &RequestHead) -> Response {
        // The gate answers conditional requests itself, against the metadata
        // it serves; layer 1 gets a plain request, or one with the ETag of
        // the document the kept view was built from.
        let mut headers = self.forward(request);
        headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("if-none-match") && !k.eq_ignore_ascii_case("if-modified-since")
        });
        let package = package_of(registry, rest);
        let inputs = package.as_ref().map(|p| self.inputs(registry, p));
        let kept = match (&package, &inputs) {
            (Some(package), Some(inputs)) => self
                .views
                .lock()
                .ok()
                .and_then(|views| views.get(&(registry, package.clone())).cloned())
                .filter(|view| view.current(inputs)),
            _ => None,
        };
        if let Some(view) = &kept {
            headers.push(("If-None-Match".to_string(), view.origin_etag.clone()));
        }
        let (response, origin) = match self.fetch(&request.path, &headers) {
            Ok(response) => {
                let origin = response.header(UPSTREAM_URL_HEADER).map(str::to_string);
                (pass_back(response), origin)
            }
            Err(refusal) => return refusal,
        };
        // How layer 1 answered, for the `X-Cache` layer 3 sets. It describes
        // this request, not the document, so a kept view never holds it.
        let mirror = response.header(MIRROR_HEADER).map(str::to_string);
        if let (304, Some(view)) = (response.status, &kept) {
            // Unchanged at the origin, and nothing the view was built from
            // has changed: the view is what the gate would build again.
            return Self::with_mirror(Self::answer_from(view, request), mirror);
        }
        if response.status != 200 {
            return response;
        }
        // One parse of the versions, for the facts and for the baseline.
        let versions = facts::versions(registry, &response.body);
        self.references.observe(registry, rest, &response.body);
        self.facts.observe_versions(registry, rest, &versions);
        // PyPI quarantines a project it suspects (PEP 792, spike 004,
        // finding 8): the page lists no files, so what was cached of it lost
        // its references just above, and the page itself is refused.
        if let (Registry::Pypi, Some("quarantined")) =
            (registry, pypi::project_status(&response.body).as_deref())
        {
            let name = package.as_deref().unwrap_or(rest);
            self.recall_quarantined(registry, name);
            return Refusal::new(
                Reason::Withheld,
                format!(
                    "sluis gate: {name} is quarantined by PyPI (its project status), so nothing of it is served\n"
                ),
            )
            .into_response_for(Some(registry));
        }
        let (Some(package), Some(inputs)) = (package, inputs) else {
            return match registry {
                Registry::Cargo | Registry::Npm | Registry::Go => response,
                // A PyPI page names its project; anything else is never
                // passed on with its file URLs unrewritten.
                Registry::Pypi => {
                    Refusal::not_found(format!("sluis gate: {rest} is not a PyPI project page\n"))
                        .into_response_for(Some(registry))
                }
            };
        };
        let origin_etag = response.header("etag").map(str::to_string);
        let mut held = self.book.held(registry, &package);
        let (refused, valid_until) =
            self.refused_by_baseline(registry, &package, versions, origin.as_deref());
        held.extend(refused);
        held.sort();
        held.dedup();
        let body = match served(
            registry,
            &response.body,
            &held,
            &self.policy(),
            origin.as_deref(),
        ) {
            Ok(body) => body,
            Err(e) => {
                return Refusal::unreachable(
                    "sluis gate",
                    "the metadata filter",
                    &package,
                    &crate::http::client::FetchError::Io(format!("{e:?}")),
                )
                .into_response_for(Some(registry));
            }
        };
        let etag = etag_for(&body);
        let mut headers: Vec<(String, String)> = response
            .headers
            .into_iter()
            // The validators of the unfiltered document don't describe this
            // one, and its caching rules are the gate's to set.
            .filter(|(k, _)| {
                !["etag", "last-modified", "cache-control", MIRROR_HEADER]
                    .iter()
                    .any(|h| k.eq_ignore_ascii_case(h))
            })
            .collect();
        headers.push(("ETag".to_string(), etag.clone()));
        // What the gate lists changes with time (the delay) and with recalls:
        // a client must ask again every time, never list from its own cache.
        headers.push(("Cache-Control".to_string(), "no-cache".to_string()));
        let view = View {
            origin_etag: origin_etag.clone().unwrap_or_default(),
            generation: inputs.generation,
            epoch: inputs.epoch,
            advisories: inputs.advisories,
            valid_until,
            etag,
            headers,
            body,
        };
        let answer = Self::with_mirror(Self::answer_from(&view, request), mirror);
        // Without a validator from layer 1 there is nothing to ask it with.
        if origin_etag.is_some() {
            self.keep_view(registry, &package, view);
        }
        answer
    }

    /// Record the hashes and facts a metadata body gives.
    #[mvl::total]
    fn observe(&self, registry: Registry, path: &str, body: &[u8]) {
        let rest = path
            .strip_prefix(&format!("/{}", registry.name()))
            .unwrap_or(path);
        self.references.observe(registry, rest, body);
        self.facts.observe(registry, rest, body);
    }

    /// GET `path` from layer 1, or the refusal explaining why it failed.
    #[mvl::partial]
    fn fetch(&self, path: &str, headers: &[(String, String)]) -> Result<Response, Response> {
        let headers = with_authorization(headers, self.token.as_deref());
        fetch_plain(
            &self.upstream.host,
            self.upstream.port,
            path,
            &headers,
            &self.limits,
        )
        .map_err(|e| {
            Refusal::unreachable(
                "sluis gate",
                "the upstream layer",
                &format!("{}:{}", self.upstream.host, self.upstream.port),
                &e,
            )
            .into_response()
        })
    }
}

/// The package a metadata path (after `/cargo` or `/npm`) is about.
#[mvl::total]
fn package_of(registry: Registry, rest: &str) -> Option<String> {
    match registry {
        Registry::Cargo => match cargo::route(rest)? {
            cargo::Route::Index(path) => Some(cargo::index_name(&path).to_string()),
            cargo::Route::Config | cargo::Route::Download(_) => None,
        },
        Registry::Npm => npm::packument_name(rest),
        Registry::Pypi => pypi::page_name(rest),
        Registry::Go => go::module_name(rest),
    }
}

/// A response with `body`, never cached by a client.
#[mvl::total]
fn json_response(status: u16, reason: &str, body: Vec<u8>, content_type: &str) -> Response {
    Response {
        status,
        reason: reason.to_string(),
        headers: vec![
            ("Content-Type".to_string(), content_type.to_string()),
            ("Cache-Control".to_string(), "no-cache".to_string()),
        ],
        body,
    }
}

/// A refusal flagged as an integrity incident for the log.
#[mvl::total]
fn incident(refusal: Refusal, registry: Registry) -> Response {
    let message = refusal.message.trim_end().to_string();
    let mut response = refusal.into_response_for(Some(registry));
    response
        .headers
        .push((INCIDENT_HEADER.to_string(), message));
    response
}

/// A plain-text answer that a client never keeps (a Go `list`, which changes
/// with time and with recalls).
#[mvl::total]
fn text_response(body: Vec<u8>) -> Response {
    let etag = etag_for(&body);
    Response {
        status: 200,
        reason: "OK".to_string(),
        headers: vec![
            (
                "Content-Type".to_string(),
                "text/plain; charset=utf-8".to_string(),
            ),
            ("ETag".to_string(), etag),
            ("Cache-Control".to_string(), "no-cache".to_string()),
        ],
        body,
    }
}

/// The most records one listing writes for the versions it hides (#426): a
/// module of hundreds of versions is recorded over a few requests, not in
/// one slow one.
const HIDDEN_WRITES: usize = 25;

/// The native hash of a file that was never fetched: the registry's hash
/// type over no bytes. A record of a hidden version (#426) has no file to
/// hash, and nothing verifies against it: the gate judges the version again
/// when its file is asked for.
#[mvl::total]
fn unfetched(registry: Registry) -> NativeHash {
    match registry {
        Registry::Npm => NativeHash::Npm(crate::hash::Sha512::of(b"")),
        Registry::Cargo => NativeHash::Cargo(Sha256::of(b"")),
        Registry::Pypi => NativeHash::Pypi(Sha256::of(b"")),
        Registry::Go => NativeHash::Go(crate::model::GoSum {
            document: crate::model::GoDocument::Zip,
            digest: Sha256::of(b""),
        }),
    }
}
