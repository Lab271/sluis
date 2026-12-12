//! Edits `sluis admin` makes to the policy file (E4-S3): an `[[exclude]]`
//! table added or removed as text, everything else kept byte for byte.

use sluis_core::policy::edit::{
    add_allowed_name, add_allowed_source, add_cut, add_exclusion, remove_allowed_name,
    remove_allowed_source, remove_cut, remove_exclusion,
};
use sluis_core::policy::{self, AllowedName, AllowedSource, Cut, CutOff, Exclusion};
use sluis_core::registry::Registry;

const EXAMPLE: &str = include_str!("../fixtures/policy/sluis-policy.toml");

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn err<T: std::fmt::Debug, E>(r: Result<T, E>) -> E {
    match r {
        Ok(v) => unreachable!("expected an error, got {v:?}"),
        Err(e) => e,
    }
}

fn exclusion(name: &str, versions: Option<&str>) -> Exclusion {
    Exclusion {
        registry: Registry::Npm,
        name: name.to_string(),
        versions: versions.map(str::to_string),
        reason: "a \"quoted\" reason \\ with a backslash".to_string(),
        date: "2026-09-30".to_string(),
    }
}

#[test]
fn an_exclusion_is_added_to_an_empty_file() {
    let text = ok(add_exclusion("", &exclusion("evil", None)));
    let policy = ok(policy::parse(&text));
    assert_eq!(policy.exclusions, vec![exclusion("evil", None)]);
    assert!(text.starts_with("[[exclude]]\n"), "{text}");
}

#[test]
fn adding_keeps_the_rest_of_the_file_as_it_was() {
    let text = ok(add_exclusion(
        EXAMPLE,
        &exclusion("evil", Some(">=1.0.0 <2.0.0")),
    ));
    assert!(text.starts_with(EXAMPLE), "{text}");
    let policy = ok(policy::parse(&text));
    assert_eq!(policy.exclusions.len(), 4);
    assert_eq!(policy.delay_days, 7);
}

#[test]
fn the_same_exclusion_twice_is_refused() {
    let once = ok(add_exclusion("", &exclusion("evil", None)));
    let why = err(add_exclusion(&once, &exclusion("evil", None)));
    assert!(why.contains("already excluded"), "{why}");
    // Another range of the same package is another exclusion.
    ok(add_exclusion(&once, &exclusion("evil", Some("1.x"))));
}

#[test]
fn a_range_the_registry_cannot_read_is_refused() {
    let why = err(add_exclusion("", &exclusion("evil", Some("not a range"))));
    assert!(why.contains("not a npm version range"), "{why}");
}

#[test]
fn removing_takes_only_that_table() {
    let text = ok(remove_exclusion(
        EXAMPLE,
        Registry::Cargo,
        "evil-crate",
        None,
    ));
    let policy = ok(policy::parse(&text));
    let names: Vec<&str> = policy.exclusions.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["left-pad", "old-parser"]);
    assert_eq!(policy.allowed_sources.len(), 1);
    // Every other line is still there, comments included.
    let removed: Vec<&str> = EXAMPLE
        .lines()
        .filter(|l| !text.lines().any(|k| k == *l))
        .collect();
    assert_eq!(
        removed,
        [
            "name = \"evil-crate\"",
            "reason = \"typosquat of a popular crate\"  # every version",
            "date = 2026-08-15",
        ],
        "{text}"
    );
    assert!(!text.contains("\n\n\n"), "{text}");
}

#[test]
fn removing_the_last_table_leaves_one_newline_at_the_end() {
    let added = ok(add_exclusion(EXAMPLE, &exclusion("evil", None)));
    let text = ok(remove_exclusion(&added, Registry::Npm, "evil", None));
    assert_eq!(text, EXAMPLE);
}

#[test]
fn removing_needs_the_range_exactly_as_excluded() {
    let why = err(remove_exclusion(EXAMPLE, Registry::Npm, "left-pad", None));
    assert!(why.contains("not on the exclusion list"), "{why}");
    let text = ok(remove_exclusion(
        EXAMPLE,
        Registry::Npm,
        "left-pad",
        Some(">=1.3.0 <1.4.0 || 2.x"),
    ));
    assert_eq!(ok(policy::parse(&text)).exclusions.len(), 2);
}

#[test]
fn a_cargo_name_matches_as_cargo_does() {
    let text = ok(remove_exclusion(
        EXAMPLE,
        Registry::Cargo,
        "Evil_Crate",
        None,
    ));
    assert_eq!(ok(policy::parse(&text)).exclusions.len(), 2);
}

fn allowed_name(name: &str) -> AllowedName {
    AllowedName {
        registry: Registry::Npm,
        name: name.to_string(),
        reason: "it is \"ours\"".to_string(),
    }
}

fn allowed_source(name: &str, source: &str) -> AllowedSource {
    AllowedSource {
        name: name.to_string(),
        source: source.to_string(),
        reason: "pinned, reviewed".to_string(),
    }
}

#[test]
fn an_allowed_name_is_added_and_removed_keeping_the_rest() {
    let text = ok(add_allowed_name(EXAMPLE, &allowed_name("crossenv")));
    assert!(text.starts_with(EXAMPLE), "{text}");
    let policy = ok(policy::parse(&text));
    assert!(policy.name_allowed(Registry::Npm, "crossenv"));
    let back = ok(remove_allowed_name(&text, Registry::Npm, "crossenv"));
    assert_eq!(back, EXAMPLE);
}

#[test]
fn an_allowed_name_twice_or_unknown_is_refused() {
    let once = ok(add_allowed_name("", &allowed_name("crossenv")));
    let why = err(add_allowed_name(&once, &allowed_name("crossenv")));
    assert!(why.contains("already allowed"), "{why}");
    let why = err(remove_allowed_name(&once, Registry::Npm, "other"));
    assert!(why.contains("is not allowed"), "{why}");
    // The same name in another registry is another entry.
    let other = AllowedName {
        registry: Registry::Cargo,
        ..allowed_name("crossenv")
    };
    ok(add_allowed_name(&once, &other));
}

#[test]
fn removing_one_allowed_name_leaves_the_others() {
    let mut text = String::new();
    for name in ["aaaaaa", "bbbbbb", "cccccc"] {
        text = ok(add_allowed_name(&text, &allowed_name(name)));
    }
    let text = ok(remove_allowed_name(&text, Registry::Npm, "bbbbbb"));
    let policy = ok(policy::parse(&text));
    let names: Vec<&str> = policy
        .allowed_names
        .iter()
        .map(|a| a.name.as_str())
        .collect();
    assert_eq!(names, ["aaaaaa", "cccccc"]);
}

#[test]
fn an_allowed_source_is_added_and_removed_keeping_the_rest() {
    let source = "git+https://github.com/acme/tool?rev=abc#abc";
    let text = ok(add_allowed_source("", &allowed_source("tool", source)));
    let policy = ok(policy::parse(&text));
    assert_eq!(policy.allowed_sources, vec![allowed_source("tool", source)]);
    let why = err(add_allowed_source(&text, &allowed_source("tool", source)));
    assert!(why.contains("already allowed"), "{why}");
    // Another source of the same package is another entry; removal is exact.
    let two = ok(add_allowed_source(&text, &allowed_source("tool", "path")));
    let why = err(remove_allowed_source(&two, "tool", "git+other"));
    assert!(why.contains("not an allowed source"), "{why}");
    let one = ok(remove_allowed_source(&two, "tool", source));
    assert_eq!(ok(policy::parse(&one)).allowed_sources.len(), 1);
    assert_eq!(ok(remove_allowed_source(&one, "tool", "path")), "");
}

fn cut(what: CutOff) -> Cut {
    Cut {
        what,
        reason: "incident".to_string(),
    }
}

#[test]
fn a_cut_is_added_and_read_back_and_the_rest_of_the_file_is_kept() {
    let pypi = cut(CutOff::Registry(Registry::Pypi));
    let text = ok(add_cut(EXAMPLE, &pypi));
    assert!(text.starts_with(EXAMPLE), "{text}");
    let policy = ok(policy::parse(&text));
    assert!(policy.cuts.contains(&pypi), "{text}");
    let host = cut(CutOff::Host("registry.example.com".to_string()));
    let both = ok(add_cut(&text, &host));
    assert_eq!(ok(policy::parse(&both)).cuts.len(), policy.cuts.len() + 1);
}

#[test]
fn the_same_cut_twice_is_refused_whatever_the_case() {
    let once = ok(add_cut("", &cut(CutOff::Host("Example.COM".to_string()))));
    let why = err(add_cut(
        &once,
        &cut(CutOff::Host("example.com".to_string())),
    ));
    assert!(why.contains("already cut"), "{why}");
    let us = ok(add_cut("", &cut(CutOff::Jurisdiction("US".to_string()))));
    let why = err(add_cut(&us, &cut(CutOff::Jurisdiction("us".to_string()))));
    assert!(why.contains("already cut"), "{why}");
}

#[test]
fn a_cut_is_lifted_and_only_its_table_goes() {
    let text = ok(add_cut(
        "delay_days = 3\n",
        &cut(CutOff::Registry(Registry::Npm)),
    ));
    let both = ok(add_cut(&text, &cut(CutOff::Registry(Registry::Pypi))));
    let lifted = ok(remove_cut(&both, &CutOff::Registry(Registry::Npm)));
    let policy = ok(policy::parse(&lifted));
    assert_eq!(policy.cuts, vec![cut(CutOff::Registry(Registry::Pypi))]);
    assert!(lifted.starts_with("delay_days = 3\n"), "{lifted}");
    let none = ok(remove_cut(&lifted, &CutOff::Registry(Registry::Pypi)));
    assert!(!none.contains("[[cut]]"), "{none}");
}

#[test]
fn lifting_a_cut_that_is_not_there_is_refused() {
    let why = err(remove_cut("", &CutOff::Registry(Registry::Go)));
    assert!(why.contains("is not cut"), "{why}");
}

#[test]
fn git_owners_are_added_and_removed_keeping_the_rest() {
    use sluis_core::policy::edit::{
        add_allowed_git, add_denied_git, remove_allowed_git, remove_denied_git,
    };
    use sluis_core::policy::git::{AllowedGit, DeniedGit};
    let allowed = AllowedGit {
        host: "github.com".to_string(),
        owner: "mvl-lang".to_string(),
        repo: None,
        reason: "ours".to_string(),
    };
    let text = ok(add_allowed_git("# kept\ndelay_days = 5\n", &allowed));
    assert!(text.starts_with("# kept\ndelay_days = 5\n"), "{text}");
    assert_eq!(ok(policy::parse(&text)).allowed_git, vec![allowed.clone()]);
    assert!(err(add_allowed_git(&text, &allowed)).contains("already allowed"));
    assert!(err(remove_allowed_git(&text, "github.com", "other", None)).contains("not allowed"));

    let whole = DeniedGit {
        host: "github.com".to_string(),
        owner: "evil".to_string(),
        repo: None,
        reason: "bad".to_string(),
    };
    let one = DeniedGit {
        repo: Some("repo".to_string()),
        ..whole.clone()
    };
    let text = ok(add_denied_git(&text, &whole));
    let text = ok(add_denied_git(&text, &one));
    assert_eq!(ok(policy::parse(&text)).denied_git.len(), 2);
    assert!(err(add_denied_git(&text, &one)).contains("already denied"));
    // The owner-wide deny and the repository deny are separate entries.
    let text = ok(remove_denied_git(&text, "github.com", "evil", Some("repo")));
    assert_eq!(ok(policy::parse(&text)).denied_git, vec![whole]);
    let text = ok(remove_denied_git(&text, "github.com", "evil", None));
    let text = ok(remove_allowed_git(&text, "github.com", "mvl-lang", None));
    assert_eq!(text, "# kept\ndelay_days = 5\n");
}
