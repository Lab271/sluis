//! Publish age and hash cross-check against the registries (E2b-S4): for each
//! locked registry entry, what the registry itself says about that version,
//! compared with the lockfile.
//!
//! The audit fails when a version is younger than the policy's delay (the
//! dependency-bot case: a lockfile bumped to something published an hour ago)
//! or when the locked hash differs from the registry's (a tampered lockfile,
//! or a registry that diverged). A version gone from the registry (yanked or
//! unpublished) fails only if the policy says so. Anything that can't be
//! checked is reported, never silently passed; a request that fails fails the
//! whole audit.
//!
//! The rules ([`evaluate`]) are pure, with "now" passed in (ADR-0004).

use std::collections::BTreeMap;

use crate::audit::ranges;
use crate::http::Limits;
use crate::http::client::{self, FetchError};
use crate::http::tls::TlsClient;
use crate::json::{self, Value};
use crate::model::{GoDocument, GoSum, NativeHash};
use crate::model::{LockSource, LockfileEntry, RegistryFacts};
use crate::osv::version::Version;
use crate::osv::{Advisory, Endpoint};
use crate::policy::{OnYanked, Policy};
use crate::registry::go::sumdb::{self, Record, Verifier};
use crate::registry::pypi::version as pep440;
use crate::registry::{Registry, cargo, go, npm, pypi};

/// The seconds in a day, for the delay rule.
const DAY: i64 = 86_400;

/// Where to ask for registry metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// The registries themselves (`--standalone`).
    Direct {
        cargo: Endpoint,
        npm: Endpoint,
        pypi: Endpoint,
        /// Go's checksum database, and the key it signs with in place of
        /// Go's (a test server).
        go: Endpoint,
        sumdb_key: Option<String>,
    },
    /// Through a running `sluis dev` or `sluis proxy`, which serves both
    /// registries under `/cargo` and `/npm` and wants the sluis token.
    Via { endpoint: Endpoint, token: String },
}

impl Origin {
    /// `index.crates.io` and `registry.npmjs.org`.
    #[mvl::total]
    pub fn registries() -> Origin {
        let tls = |host: &str| Endpoint {
            host: host.to_string(),
            port: 443,
            tls: true,
        };
        Origin::Direct {
            cargo: tls("index.crates.io"),
            npm: tls("registry.npmjs.org"),
            pypi: tls("pypi.org"),
            go: tls("sum.golang.org"),
            sumdb_key: None,
        }
    }
}

/// Why metadata couldn't be fetched or understood.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetaError {
    /// The request failed before an answer: resolve, connect, TLS, timeout, I/O.
    /// `package` names what was being asked about (`npm:vitest`), when
    /// anything was.
    Network {
        package: Option<String>,
        error: String,
    },
    /// The registry answered with a status other than 200 or 404.
    Status { path: String, status: u16 },
    /// The answer isn't a sparse index file or a packument.
    Malformed(String),
}

/// What is wrong with, or worth knowing about, a locked version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Issue {
    /// Published less than the delay ago (or in the future). Fails.
    TooYoung {
        published_at: i64,
        age_seconds: i64,
        delay_days: u32,
        /// It fixes this advisory, so it waits these hours instead
        /// (`[security_fixes]`, #190).
        fix: Option<(String, u32)>,
    },
    /// Younger than the delay, but it fixes this advisory and is older than
    /// the hours `[security_fixes]` makes it wait (#190). Passes, reported.
    ReleasedEarly { advisory: String, hours: u32 },
    /// The locked hash isn't the registry's. Fails.
    HashMismatch { locked: String, registry: String },
    /// The registry no longer lists the version, or has yanked it. Fails only
    /// if the policy's `on_yanked` is `fail`.
    GoneUpstream { yanked: bool },
    /// The registry has no package by this name at all. Fails.
    PackageMissing,
    /// The lockfile records no hash for a registry entry, so nothing can be
    /// cross-checked (a stripped `checksum` or `integrity`). Fails.
    NoLockHash,
    /// The lockfile's format records no registry hash (yarn berry): why.
    UnhashedFormat(String),
    /// The registry gives no publish time, so the delay can't be applied.
    NoPublishTime,
    /// The registry gives no hash to compare the lockfile's with.
    NoRegistryHash,
    /// The entry comes from a registry this audit doesn't know how to ask
    /// (a private mirror): not checked.
    NotChecked { source: String },
    /// The registry lists a version above the locked one. Never a failure:
    /// the audit keeps these apart, in its own section.
    Newer { available: String },
}

/// One thing found about a locked version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaFinding {
    pub registry: Registry,
    pub name: String,
    pub version: String,
    pub issue: Issue,
    /// Whether it fails the audit under the policy.
    pub fails: bool,
}

/// The advisories that name a locked version as their fix, by registry
/// name, package and version (#190).
pub type Fixes = BTreeMap<(&'static str, String, String), Vec<Advisory>>;

/// Judge one locked entry against what its registry says (`None`: the
/// registry doesn't list the version), with the advisories that name it as
/// their fix. Pure: `now` is Unix seconds.
#[mvl::total]
pub fn evaluate(
    entry: &LockfileEntry,
    facts: Option<&RegistryFacts>,
    policy: &Policy,
    fixes: &[Advisory],
    now: i64,
) -> Vec<(Issue, bool)> {
    let Some(facts) = facts else {
        return vec![(
            Issue::GoneUpstream { yanked: false },
            policy.on_yanked == OnYanked::Fail,
        )];
    };
    let mut issues = Vec::new();
    if facts.yanked {
        issues.push((
            Issue::GoneUpstream { yanked: true },
            policy.on_yanked == OnYanked::Fail,
        ));
    }
    match facts.published_at {
        Some(published_at) => {
            let age_seconds = now.saturating_sub(published_at);
            let full = i64::from(policy.delay_days).saturating_mul(DAY);
            // The gate's own choice of advisory and wait, so the two agree.
            let fix =
                crate::policy::baseline::shortening_fix(policy, fixes).map(|(hours, advisory)| {
                    (advisory.id, hours, i64::from(hours).saturating_mul(3_600))
                });
            let wait = fix.as_ref().map_or(full, |(_, _, seconds)| *seconds);
            match (age_seconds < wait, age_seconds < full, fix) {
                (true, _, fix) => issues.push((
                    Issue::TooYoung {
                        published_at,
                        age_seconds,
                        delay_days: policy.delay_days,
                        fix: fix.map(|(id, hours, _)| (id, hours)),
                    },
                    true,
                )),
                (false, true, Some((advisory, hours, _))) => {
                    issues.push((Issue::ReleasedEarly { advisory, hours }, false));
                }
                (false, _, _) => {}
            }
        }
        None => issues.push((Issue::NoPublishTime, false)),
    }
    match &entry.native_hash {
        None if !entry.hashes.is_empty() => {
            // One hash per file the lock pins: each must be one the index
            // publishes for the version.
            if facts.hashes.is_empty() {
                issues.push((Issue::NoRegistryHash, false));
            }
            for locked in &entry.hashes {
                if ![!facts.hashes.is_empty(), !facts.hashes.contains(locked)].contains(&false) {
                    issues.push((
                        Issue::HashMismatch {
                            locked: locked.describe(),
                            registry: format!(
                                "no file with that hash among the {} it publishes for this version",
                                facts.hashes.len()
                            ),
                        },
                        true,
                    ));
                }
            }
        }
        None => match &entry.checksum_note {
            Some(note) => issues.push((Issue::UnhashedFormat(note.clone()), false)),
            None => issues.push((Issue::NoLockHash, true)),
        },
        Some(locked) => match &facts.native_hash {
            Some(registry) if registry == locked => {}
            Some(registry) => issues.push((
                Issue::HashMismatch {
                    locked: locked.describe(),
                    registry: registry.describe(),
                },
                true,
            )),
            None => issues.push((Issue::NoRegistryHash, false)),
        },
    }
    issues
}

/// Whether this audit can ask the public registry about an entry's source.
#[mvl::total]
fn asks_public_registry(registry: Registry, url: &str) -> bool {
    match registry {
        Registry::Cargo => matches!(
            url,
            "registry+https://github.com/rust-lang/crates.io-index"
                | "sparse+https://index.crates.io/"
        ),
        // The npm reader only makes a `resolved` on the public registry a
        // registry source.
        Registry::Npm => true,
        Registry::Pypi => crate::registry::pypi::lock::is_public_index(url),
        // `go.sum` records no URL: the checksum database is asked.
        Registry::Go => url == go::lock::SOURCE,
    }
}

/// Whether `name` is safe to put in a request path: the characters cargo and
/// npm names use, and no `..`. A lockfile is untrusted input.
#[mvl::total]
fn is_package_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._@/-".contains(c))
}

/// What was fetched for one package.
enum Metadata {
    /// The registry has no such package (404).
    Missing,
    /// A cargo sparse index file.
    Index(Vec<u8>),
    /// An npm full packument.
    Packument(Vec<u8>, Value),
    /// A PyPI project page (PEP 691 JSON).
    Page(Vec<u8>, Value),
}

impl Metadata {
    /// The document as the registry gave it; `None` for a package it no
    /// longer lists.
    #[mvl::total]
    fn body(&self) -> Option<&[u8]> {
        match self {
            Metadata::Index(body) | Metadata::Packument(body, _) | Metadata::Page(body, _) => {
                Some(body)
            }
            Metadata::Missing => None,
        }
    }
}

/// Every version the registry lists, each with why it yanked or deprecated
/// it (`Some("")` when it gives no reason): the reading the dashboard's
/// version list makes too, without its cap, so the newest is never cut off.
#[mvl::total]
fn listed(registry: Registry, body: &[u8]) -> Vec<(String, Option<String>)> {
    match registry {
        Registry::Cargo => {
            let yanked = cargo::yanked_versions(body);
            cargo::index_facts(body)
                .into_iter()
                .map(|(version, _)| {
                    let flag = yanked.contains(&version).then(String::new);
                    (version, flag)
                })
                .collect()
        }
        Registry::Npm => {
            let deprecated = npm::deprecated_versions(body);
            npm::packument_facts(body)
                .into_iter()
                .map(|(version, _)| {
                    let flag = deprecated
                        .iter()
                        .find(|(v, _)| *v == version)
                        .map(|(_, reason)| reason.clone());
                    (version, flag)
                })
                .collect()
        }
        Registry::Pypi => pypi::page_facts(body)
            .into_iter()
            .map(|(version, facts)| (version, facts.yanked))
            .collect(),
        Registry::Go => Vec::new(),
    }
}

/// The newer version the listing names for `locked`, as an issue; `None`
/// when it names none, or there is no listing.
#[mvl::total]
fn newer_issue(registry: Registry, metadata: Option<&Metadata>, locked: &str) -> Option<Issue> {
    let body = metadata?.body()?;
    newer(registry, body, locked).map(|available| Issue::Newer { available })
}

/// Whether to pass over `version` on the way to the newest: a pre-release, or
/// one the version reader can't read (which [`ranges::matches`] would let
/// through as matching anything).
#[mvl::total]
fn passed_over(registry: Registry, version: &str) -> bool {
    match registry {
        Registry::Pypi => pep440::Version::parse(version).is_none_or(|v| v.is_prerelease()),
        _ => {
            let release = version.split('+').next().unwrap_or(version);
            if Version::parse(version).is_none() {
                return true;
            }
            release.contains('-')
        }
    }
}

/// The newest version the registry lists above `locked`, passing over what it
/// yanked or deprecated, pre-releases and versions that can't be read;
/// `None` when it lists none above it.
#[mvl::total]
pub fn newer(registry: Registry, body: &[u8], locked: &str) -> Option<String> {
    let mut best = locked.to_string();
    for (version, flag) in listed(registry, body) {
        if flag.is_some() {
            continue;
        }
        if passed_over(registry, &version) {
            continue;
        }
        if ranges::matches(registry, &format!("> {best}"), &version) {
            best = version;
        }
    }
    (best != locked).then_some(best)
}

/// Check every registry entry in `locked` against the registries' metadata:
/// one request per package, however many versions are locked. Findings come
/// in lockfile order. Non-registry entries are left to the source check.
#[mvl::partial]
pub fn check(
    origin: &Origin,
    locked: &[(Registry, LockfileEntry)],
    policy: &Policy,
    fixes: &Fixes,
    now: i64,
) -> Result<Vec<MetaFinding>, MetaError> {
    let fetcher = Fetcher::new(origin)?;
    let verifier = fetcher.verifier()?;
    let mut metadata: BTreeMap<(&'static str, String), Metadata> = BTreeMap::new();
    let mut findings = Vec::new();
    for (registry, entry) in locked {
        let LockSource::Registry { url } = &entry.source else {
            continue;
        };
        let mut push = |issue: Issue, fails: bool| {
            findings.push(MetaFinding {
                registry: *registry,
                name: entry.name.clone(),
                version: entry.version.clone(),
                issue,
                fails,
            });
        };
        if !asks_public_registry(*registry, url) {
            push(
                Issue::NotChecked {
                    source: url.clone(),
                },
                false,
            );
            continue;
        }
        // A module version is judged by the checksum database's record of
        // it, not by a page of metadata about the module.
        if *registry == Registry::Go {
            for (issue, fails) in go_issues(&fetcher, verifier.as_ref(), entry)? {
                push(issue, fails);
            }
            continue;
        }
        let key = (registry.name(), entry.name.clone());
        if !metadata.contains_key(&key) {
            metadata.insert(key.clone(), fetcher.metadata(*registry, &entry.name)?);
        }
        if let Some(Metadata::Missing) = metadata.get(&key) {
            push(Issue::PackageMissing, true);
            continue;
        }
        let facts = match metadata.get(&key) {
            Some(Metadata::Index(file)) => cargo::version_facts(file, &entry.version)
                .map_err(|e| MetaError::Malformed(format!("{}: {e:?}", entry.name)))?,
            Some(Metadata::Packument(_, doc)) => npm::version_facts(doc, &entry.version)
                .map_err(|e| MetaError::Malformed(format!("{}: {e:?}", entry.name)))?,
            Some(Metadata::Page(_, doc)) => pypi::version_facts(doc, &entry.version)
                .map_err(|e| MetaError::Malformed(format!("{}: {e:?}", entry.name)))?,
            _ => None,
        };
        let fixed = fixes
            .get(&(registry.name(), entry.name.clone(), entry.version.clone()))
            .map_or(&[][..], Vec::as_slice);
        // Said also when the listing no longer has the locked version: then
        // it is the one to move to.
        let newer = newer_issue(*registry, metadata.get(&key), &entry.version);
        let checked = evaluate(entry, facts.as_ref(), policy, fixed, now);
        for (issue, fails) in newer.map(|issue| (issue, false)).into_iter().chain(checked) {
            push(issue, fails);
        }
    }
    Ok(findings)
}

/// Asks the registries (or a sluis in front of them) for metadata.
struct Fetcher {
    origin: Origin,
    tls: Option<TlsClient>,
    limits: Limits,
}

impl Fetcher {
    #[mvl::partial]
    fn new(origin: &Origin) -> Result<Fetcher, MetaError> {
        let needs_tls = match origin {
            Origin::Direct {
                cargo,
                npm,
                pypi,
                go,
                ..
            } => [cargo.tls, npm.tls, pypi.tls, go.tls].contains(&true),
            Origin::Via { endpoint, .. } => endpoint.tls,
        };
        let tls = if needs_tls {
            Some(
                TlsClient::with_mozilla_roots().map_err(|error| MetaError::Network {
                    package: None,
                    error,
                })?,
            )
        } else {
            None
        };
        // A sluis in front of the registries fetches and filters a cold
        // package before its first byte: wait on it as a client of its
        // outermost layer does (as `sluis prefetch` does).
        let limits = match origin {
            Origin::Direct { .. } => Limits::standard(),
            Origin::Via { .. } => Limits::standard().in_front().in_front().in_front(),
        };
        Ok(Fetcher {
            origin: origin.clone(),
            tls,
            limits,
        })
    }

    /// GET `path` from `endpoint`, over TLS where the endpoint says so, once
    /// more if the first try times out.
    #[mvl::partial]
    fn get(
        &self,
        endpoint: &Endpoint,
        path: &str,
        headers: &[(String, String)],
    ) -> Result<crate::http::response::Response, FetchError> {
        once_more_on_timeout(|| match &self.tls {
            Some(tls) if endpoint.tls => client::fetch(
                tls,
                &endpoint.host,
                endpoint.port,
                path,
                headers,
                &self.limits,
            ),
            _ => client::fetch_plain(&endpoint.host, endpoint.port, path, headers, &self.limits),
        })
    }

    /// The checksum database's verifier, when this audit reads it directly:
    /// Go's key, or the one the origin names.
    #[mvl::partial]
    fn verifier(&self) -> Result<Option<Verifier>, MetaError> {
        let Origin::Direct { sumdb_key, .. } = &self.origin else {
            return Ok(None);
        };
        let key = sumdb_key.as_deref().unwrap_or(sumdb::KEY);
        Verifier::new(key)
            .map(Some)
            .ok_or_else(|| MetaError::Malformed(format!("not a checksum database key: {key}")))
    }

    /// The checksum database's record for a module version: proven, when read
    /// directly (signature, inclusion in the signed tree, consistency with the
    /// last head), or read from the sluis that already proved it. `None` if
    /// the database has no record.
    #[mvl::partial]
    fn sumdb_record(
        &self,
        verifier: Option<&Verifier>,
        module: &str,
        version: &str,
    ) -> Result<Option<Record>, MetaError> {
        let lookup = format!("/lookup/{}@{}", go::escape(module), go::escape(version));
        let (endpoint, path, headers) = match &self.origin {
            Origin::Direct { go, .. } => (go, lookup, Vec::new()),
            Origin::Via { endpoint, token } => (
                endpoint,
                format!("/go/sumdb/{}{lookup}", sumdb::NAME),
                vec![("Authorization".to_string(), token.clone())],
            ),
        };
        let response = self
            .get(endpoint, &path, &headers)
            .map_err(|e| network(format!("go:{module}@{version}"), e))?;
        match (response.status, verifier) {
            (404 | 410, _) => Ok(None),
            (200, Some(verifier)) => {
                let tiles = |tile: &sumdb::Tile| {
                    let path = format!("/{}", tile.path());
                    match self.get(endpoint, &path, &headers) {
                        Ok(tile) if tile.status == 200 => Ok(tile.body),
                        Ok(tile) => Err(format!("status {}", tile.status)),
                        Err(e) => Err(format!("{e:?}")),
                    }
                };
                verifier
                    .verify_lookup(module, version, &response.body, tiles)
                    .map(Some)
                    .map_err(|e| {
                        MetaError::Malformed(format!("{module} {version}: {}", e.describe()))
                    })
            }
            (200, None) => sumdb::parse_lookup(&response.body, module, version)
                .map(Some)
                .ok_or_else(|| {
                    MetaError::Malformed(format!(
                        "{module} {version}: not a checksum database record"
                    ))
                }),
            (status, _) => Err(MetaError::Status { path, status }),
        }
    }

    /// A package's metadata: the sparse index file, or the full packument.
    #[mvl::partial]
    fn metadata(&self, registry: Registry, name: &str) -> Result<Metadata, MetaError> {
        if !is_package_name(name) {
            return Err(MetaError::Malformed(format!(
                "{name:?} is not a package name"
            )));
        }
        let (endpoint, path, headers) = match (&self.origin, registry) {
            // A Go module's versions come from `go.sum`, not a metadata page
            // (E6-S6).
            (_, Registry::Go) => {
                return Err(MetaError::Malformed(
                    "Go modules aren't audited by metadata yet".to_string(),
                ));
            }
            (Origin::Direct { pypi, .. }, Registry::Pypi) => (
                pypi,
                pypi::page_path(name),
                vec![("Accept".to_string(), pypi::PAGE_TYPE.to_string())],
            ),
            (Origin::Via { endpoint, token }, Registry::Pypi) => (
                endpoint,
                format!("/pypi{}", pypi::page_path(name)),
                vec![
                    ("Authorization".to_string(), token.clone()),
                    ("Accept".to_string(), pypi::PAGE_TYPE.to_string()),
                ],
            ),
            (Origin::Direct { cargo, .. }, Registry::Cargo) => {
                (cargo, cargo::index_path(name), Vec::new())
            }
            (Origin::Direct { npm, .. }, Registry::Npm) => (
                npm,
                npm::packument_path(name),
                vec![("Accept".to_string(), "application/json".to_string())],
            ),
            (Origin::Via { endpoint, token }, Registry::Cargo) => (
                endpoint,
                format!("/cargo/index{}", cargo::index_path(name)),
                vec![("Authorization".to_string(), token.clone())],
            ),
            (Origin::Via { endpoint, token }, Registry::Npm) => (
                endpoint,
                format!("/npm{}", npm::packument_path(name)),
                vec![
                    ("Authorization".to_string(), token.clone()),
                    ("Accept".to_string(), "application/json".to_string()),
                ],
            ),
        };
        let response = self
            .get(endpoint, &path, &headers)
            .map_err(|e| network(format!("{}:{name}", registry.name()), e))?;
        match response.status {
            200 => match registry {
                Registry::Pypi => json::parse(&response.body)
                    .map(|page| Metadata::Page(response.body.clone(), page))
                    .map_err(|e| MetaError::Malformed(format!("{name}: {e:?}"))),
                Registry::Cargo => Ok(Metadata::Index(response.body)),
                Registry::Npm => json::parse(&response.body)
                    .map(|doc| Metadata::Packument(response.body.clone(), doc))
                    .map_err(|e| MetaError::Malformed(format!("{name}: {e:?}"))),
                Registry::Go => Err(MetaError::Malformed(format!("{name}: not a Go page"))),
            },
            // crates.io answers 404 for an unknown crate, and 410 for a purged one.
            404 | 410 => Ok(Metadata::Missing),
            status => Err(MetaError::Status { path, status }),
        }
    }
}

/// Run `fetch`, and once more if it timed out: a cold upstream can stall one
/// request that the next one, a moment later, gets through.
#[mvl::partial]
fn once_more_on_timeout<T>(
    mut fetch: impl FnMut() -> Result<T, FetchError>,
) -> Result<T, FetchError> {
    match fetch() {
        Err(FetchError::Timeout) => fetch(),
        other => other,
    }
}

/// A failed request about `package`, as the audit reports it.
#[mvl::total]
fn network(package: String, error: FetchError) -> MetaError {
    MetaError::Network {
        package: Some(package),
        error: format!("{error:?}"),
    }
}

/// What the checksum database says of a locked Go module version: each hash
/// `go.sum` pins, the zip's and the `go.mod`'s, must be the database's. A
/// version it has no record of fails too: nobody can have published it.
#[mvl::partial]
fn go_issues(
    fetcher: &Fetcher,
    verifier: Option<&Verifier>,
    entry: &LockfileEntry,
) -> Result<Vec<(Issue, bool)>, MetaError> {
    let Some(record) = fetcher.sumdb_record(verifier, &entry.name, &entry.version)? else {
        let locked = entry
            .hashes
            .first()
            .map(NativeHash::describe)
            .unwrap_or_default();
        return Ok(vec![(
            Issue::HashMismatch {
                locked,
                registry: "no record: the checksum database has never seen this version"
                    .to_string(),
            },
            true,
        )]);
    };
    let mut issues = Vec::new();
    for locked in &entry.hashes {
        let NativeHash::Go(sum) = locked else {
            continue;
        };
        let published = match sum.document {
            GoDocument::Zip => &record.zip,
            GoDocument::Mod => &record.gomod,
        };
        if sum.digest != *published {
            let registry = NativeHash::Go(GoSum {
                document: sum.document,
                digest: published.clone(),
            });
            issues.push((
                Issue::HashMismatch {
                    locked: locked.describe(),
                    registry: registry.describe(),
                },
                true,
            ));
        }
    }
    Ok(issues)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[mvl::partial]
    fn a_timeout_is_tried_once_more_and_other_failures_are_not() {
        let mut tries = 0;
        let result = once_more_on_timeout(|| {
            tries += 1;
            if tries == 1 {
                Err(FetchError::Timeout)
            } else {
                Ok(tries)
            }
        });
        assert_eq!(result, Ok(2));

        let mut tries = 0;
        let result: Result<(), FetchError> = once_more_on_timeout(|| {
            tries += 1;
            Err(FetchError::Timeout)
        });
        assert_eq!((result, tries), (Err(FetchError::Timeout), 2));

        let mut tries = 0;
        let result: Result<(), FetchError> = once_more_on_timeout(|| {
            tries += 1;
            Err(FetchError::Connect("refused".to_string()))
        });
        assert!(matches!(result, Err(FetchError::Connect(_))));
        assert_eq!(tries, 1);
    }
}
