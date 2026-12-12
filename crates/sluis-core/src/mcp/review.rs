//! The facts `sluis mcp` takes from the server (ADR-0030): each locked
//! package's review, asked through the local proxy, which relays it from the
//! server. A package the answer lacks, or a proxy that cannot be reached, is
//! unknown. It is never risk 0.

use super::graph::{Component, Graph};
use crate::review::{self, Assessment};
use std::collections::BTreeMap;

/// A GET of `path` on the local proxy, with this user's credential: the body
/// of the answer, or why there is none. The binary supplies it.
pub type Fetch = fn(&str) -> Result<Vec<u8>, String>;

/// What the server said of one component, or why it could not be asked.
#[derive(Debug, Clone, PartialEq)]
pub enum Found {
    Answer(Assessment),
    Unknown(String),
}

/// The purl of a component, as the server knows it: `pkg:<type>/<name>@<version>`.
#[mvl::total]
pub fn purl(c: &Component) -> String {
    format!(
        "pkg:{}/{}@{}",
        c.registry.purl_type(),
        review::encode(&c.name),
        review::encode(&c.version)
    )
}

/// The reviews of `purls`, asked in batches of at most `review::MAX_PURLS`.
/// A batch that fails fails each of its purls, with the reason.
#[mvl::partial]
pub fn assess(purls: &[String], fetch: Fetch) -> BTreeMap<String, Result<Assessment, String>> {
    let mut out = BTreeMap::new();
    for batch in purls.chunks(review::MAX_PURLS) {
        let query: Vec<String> = batch.iter().map(|p| review::encode(p)).collect();
        let path = format!("{}?purls={}", review::REVIEW_PATH, query.join(","));
        match fetch(&path).and_then(|body| answers(&body)) {
            Ok(map) => {
                for purl in batch {
                    let found = map
                        .get(purl)
                        .map(|facts| review::assessment(purl, facts))
                        .ok_or_else(|| format!("the server gave no review of {purl}"));
                    out.insert(purl.clone(), found);
                }
            }
            Err(why) => {
                for purl in batch {
                    out.insert(purl.clone(), Err(why.clone()));
                }
            }
        }
    }
    out
}

/// The `purls` object of a review answer.
#[mvl::partial]
fn answers(body: &[u8]) -> Result<crate::json::Value, String> {
    let doc = crate::json::parse(body).map_err(|_| "the proxy's answer is not JSON".to_string())?;
    doc.get("purls")
        .cloned()
        .ok_or_else(|| "the proxy's answer has no purls".to_string())
}

/// What the server says of each component of `graph`, by component index.
/// Packages not from a public registry are not sent: the server has no
/// review of them, so they are unknown here.
#[mvl::partial]
pub fn found_for(graph: &Graph, fetch: Fetch) -> Vec<Found> {
    let mut purls: Vec<String> = graph
        .components
        .iter()
        .filter(|c| !c.non_registry)
        .map(purl)
        .collect();
    purls.sort();
    purls.dedup();
    let answered = assess(&purls, fetch);
    graph
        .components
        .iter()
        .map(|c| {
            if c.non_registry {
                return Found::Unknown(
                    "not from a public registry: the server has no review of it".to_string(),
                );
            }
            match answered.get(&purl(c)) {
                Some(Ok(a)) => Found::Answer(a.clone()),
                Some(Err(why)) => Found::Unknown(why.clone()),
                None => Found::Unknown("the proxy gave no answer".to_string()),
            }
        })
        .collect()
}
