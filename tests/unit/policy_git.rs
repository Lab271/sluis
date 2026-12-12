//! Git sources (ADR-0032): URL normalisation, the owner allow-list and the
//! deny-list.

use sluis_core::policy::git::{GitVerdict, normalize};
use sluis_core::policy::{self, Policy};

const POLICY: &str = r#"
[[allow_git]]
owner = "mvl-lang"
reason = "our language"

[[allow_git]]
host = "GitLab.com"
owner = "Team"
reason = "mirror host"

[[deny_git]]
owner = "mvl-lang"
repo = "Bad.git"
reason = "withdrawn"

[[deny_git]]
owner = "evil"
reason = "known bad"
"#;

fn parsed() -> Policy {
    match policy::parse(POLICY) {
        Ok(p) => p,
        Err(e) => unreachable!("{e:?}"),
    }
}

fn allow(reason: &str) -> GitVerdict {
    GitVerdict::Allow {
        reason: reason.to_string(),
    }
}

#[test]
fn spellings_of_one_repository_normalise_alike() {
    let want = normalize("https://github.com/mvl-lang/mvl-rust");
    assert!(want.is_some());
    for spelling in [
        "git+https://github.com/mvl-lang/mvl-rust",
        "https://GitHub.com/MVL-Lang/MVL-Rust.git",
        "git+https://github.com/mvl-lang/mvl-rust/",
        "git+https://github.com/mvl-lang/mvl-rust.git?rev=abc",
        "git+https://github.com/mvl-lang/mvl-rust#0123abcd",
        "https://github.com//mvl-lang//mvl-rust",
    ] {
        assert_eq!(normalize(spelling), want, "{spelling}");
    }
}

#[test]
fn what_is_not_a_plain_repository_url_is_refused() {
    for url in [
        "",
        "http://github.com/a/b",
        "ssh://git@github.com/a/b",
        "git@github.com:a/b.git",
        "https://github.com/a",
        "https://github.com/a/b/c",
        "https://github.com@evil.example/a/b",
        "https://github.com:8443/a/b",
        "https://github.com/../b",
        "https://github.com/a/.git",
    ] {
        assert_eq!(normalize(url), None, "{url}");
    }
}

#[test]
fn an_allowed_owner_is_served_in_any_spelling() {
    let p = parsed();
    for url in [
        "git+https://github.com/mvl-lang/mvl-rust",
        "https://GITHUB.com/MVL-LANG/other.git",
    ] {
        assert_eq!(p.git_verdict(url), allow("our language"), "{url}");
    }
    assert_eq!(
        p.git_verdict("git+https://gitlab.com/team/x"),
        allow("mirror host")
    );
}

#[test]
fn an_unknown_owner_or_host_is_quarantined() {
    let p = parsed();
    assert_eq!(
        p.git_verdict("git+https://github.com/someone/else"),
        GitVerdict::Quarantine
    );
    // The same owner on another host is not the allowed one.
    assert_eq!(
        p.git_verdict("git+https://gitlab.com/mvl-lang/x"),
        GitVerdict::Quarantine
    );
}

#[test]
fn a_deny_wins_over_an_allow() {
    let p = parsed();
    assert_eq!(
        p.git_verdict("git+https://github.com/mvl-lang/BAD"),
        GitVerdict::Deny {
            reason: "withdrawn".to_string()
        }
    );
    assert_eq!(
        p.git_verdict("git+https://github.com/evil/anything"),
        GitVerdict::Deny {
            reason: "known bad".to_string()
        }
    );
    // The deny names one repository: its siblings are still allowed.
    assert_eq!(
        p.git_verdict("git+https://github.com/mvl-lang/good"),
        allow("our language")
    );
}

#[test]
fn a_url_that_is_no_repository_is_denied_not_quarantined() {
    assert!(matches!(
        parsed().git_verdict("git+ssh://git@github.com/mvl-lang/x"),
        GitVerdict::Deny { .. }
    ));
}

#[test]
fn no_policy_quarantines_every_git_source() {
    assert_eq!(
        Policy::default().git_verdict("git+https://github.com/mvl-lang/x"),
        GitVerdict::Quarantine
    );
}

#[test]
fn the_git_tables_reject_mistakes_with_their_line() {
    for text in [
        "[[allow_git]]\nowner = \"a/b\"\nreason = \"x\"\n",
        "[[allow_git]]\nreason = \"x\"\n",
        "[[allow_git]]\nowner = \"a\"\nhost = \"https://github.com\"\nreason = \"x\"\n",
        "[[deny_git]]\nowner = \"a\"\nrepo = \"b/c\"\nreason = \"x\"\n",
        "[allow_git]\nowner = \"a\"\nreason = \"x\"\n",
        "[[deny_git]]\nowner = \"a\"\nreason = \"x\"\nbogus = 1\n",
    ] {
        assert!(policy::parse(text).is_err(), "{text}");
    }
}

#[test]
fn a_released_repository_is_served_alone_and_a_deny_still_wins() {
    let p = match policy::parse(
        "[[allow_git]]\nowner = \"Stranger\"\nrepo = \"Tool.git\"\nreason = \"checked\"\n\
         [[allow_git]]\nowner = \"both\"\nrepo = \"x\"\nreason = \"checked\"\n\
         [[deny_git]]\nowner = \"both\"\nrepo = \"x\"\nreason = \"bad\"\n",
    ) {
        Ok(p) => p,
        Err(e) => unreachable!("{e:?}"),
    };
    for url in [
        "https://github.com/stranger/tool",
        "git+https://GitHub.com/STRANGER/Tool.git?rev=1#abc",
    ] {
        assert_eq!(p.git_verdict(url), allow("checked"), "{url}");
    }
    assert_eq!(
        p.git_verdict("https://github.com/stranger/other"),
        GitVerdict::Quarantine
    );
    assert_eq!(
        p.git_verdict("https://github.com/both/x"),
        GitVerdict::Deny {
            reason: "bad".to_string()
        }
    );
}
