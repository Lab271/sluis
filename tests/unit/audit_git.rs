//! Git sources in a lockfile: judged by the repository's owner and commit pin (#402).

use sluis_core::audit::{is_commit, non_registry};
use sluis_core::policy::parse;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn policy() -> sluis_core::policy::Policy {
    match parse(
        "[[allow_git]]\nowner = \"good\"\nreason = \"ours\"\n\
         [[deny_git]]\nowner = \"bad\"\nreason = \"burned\"\n",
    ) {
        Ok(policy) => policy,
        Err(e) => unreachable!("{e:?}"),
    }
}

fn rule(source: &str) -> &'static str {
    non_registry(source, &policy()).0
}

#[test]
fn allowed_owner_with_a_commit_is_clean() {
    assert_eq!(rule(&format!("git+https://github.com/good/lib#{SHA}")), "");
}

#[test]
fn allowed_owner_with_a_ref_query_and_commit_is_clean() {
    assert_eq!(
        rule(&format!("git+https://github.com/good/lib?rev=abc#{SHA}")),
        ""
    );
}

#[test]
fn allowed_owner_without_a_commit_is_unpinned() {
    assert_eq!(rule("git+https://github.com/good/lib"), "git-unpinned");
    assert_eq!(
        rule("git+https://github.com/good/lib?branch=main#main"),
        "git-unpinned"
    );
}

#[test]
fn denied_owner_names_repo_and_commit() {
    let (rule, detail, _) =
        non_registry(&format!("git+https://github.com/bad/lib#{SHA}"), &policy());
    assert_eq!(rule, "git-denied");
    assert!(detail.contains("github.com/bad/lib"), "{detail}");
    assert!(detail.contains(SHA), "{detail}");
    assert!(detail.contains("burned"), "{detail}");
}

#[test]
fn unlisted_owner_gets_the_allow_git_advice() {
    let (rule, _, advice) =
        non_registry(&format!("git+https://github.com/who/lib#{SHA}"), &policy());
    assert_eq!(rule, "git-unlisted");
    assert!(advice.contains("sluis admin allow-git"), "{advice}");
}

#[test]
fn other_non_registry_sources_keep_the_source_rule() {
    assert_eq!(rule("path+file:///x"), "source");
    assert_eq!(rule("https://example.com/pkg.tgz"), "source");
}

#[test]
fn commit_length_and_digits() {
    assert!(is_commit(SHA));
    assert!(is_commit(&"a".repeat(64)));
    assert!(!is_commit(&SHA[..39]));
    assert!(!is_commit(&SHA.replace('0', "g")));
    assert!(!is_commit(""));
}
