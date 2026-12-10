//! The policy file (E2b-S2): the example fixture, the defaults, and that
//! every kind of mistake is an error with its line.

use sluis_core::policy::{self, AllowedSource, Policy, PolicyError, Severity};
use sluis_core::registry::Registry;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn refused(text: &str) -> PolicyError {
    match policy::parse(text) {
        Ok(p) => unreachable!("expected an error, got {p:?}"),
        Err(e) => e,
    }
}

#[test]
fn the_example_policy_parses() {
    let p = ok(policy::parse(include_str!(
        "../fixtures/policy/sluis-policy.toml"
    )));
    assert_eq!(p.delay_days, 7);
    assert_eq!(p.cve_threshold, Some(Severity::High));
    assert_eq!(p.exclusions.len(), 3);
    let Some(first) = p.exclusions.first() else {
        unreachable!("three exclusions");
    };
    assert_eq!(first.registry, Registry::Npm);
    assert_eq!(first.name, "left-pad");
    assert_eq!(first.versions.as_deref(), Some(">=1.3.0 <1.4.0 || 2.x"));
    assert_eq!(first.date, "2026-09-01");
    assert_eq!(p.exclusions.get(1).map(|e| e.versions.clone()), Some(None));
    assert_eq!(
        p.allowed_sources,
        [AllowedSource {
            name: "mvl".to_string(),
            source: "git+https://github.com/mvl-lang/mvl-rust".to_string(),
            reason: "the build gate; a git dependency because it isn't on crates.io (#25)"
                .to_string(),
        }]
    );
}

#[test]
fn no_file_means_a_three_day_delay_and_warn_only_cves() {
    let p = Policy::default();
    assert_eq!(p.delay_days, 3);
    assert_eq!(p.cve_threshold, None);
    assert!(p.exclusions.is_empty() && p.allowed_sources.is_empty());
    assert_eq!(ok(policy::parse("# nothing set\n")), p);
}

#[test]
fn unknown_keys_and_tables_are_errors_with_their_line() {
    assert_eq!(refused("delay_day = 3\n").line, 1);
    assert_eq!(refused("delay_days = 3\n\n[[exlude]]\n").line, 3);
    let typo = "[[exclude]]\nregistry = \"npm\"\nname = \"x\"\nreason = \"r\"\ndate = 2026-01-01\nversion = \"1\"\n";
    let e = refused(typo);
    assert_eq!(e.line, 6);
    assert!(e.what.contains("version"), "{}", e.what);
}

#[test]
fn bad_values_are_errors() {
    assert_eq!(refused("delay_days = \"3\"\n").line, 1);
    assert_eq!(refused("delay_days = -1\n").line, 1);
    assert_eq!(refused("delay_days = 99999\n").line, 1);
    assert_eq!(refused("cve_threshold = \"severe\"\n").line, 1);
    assert_eq!(refused("delay_days = 3 4\n").line, 1);
    assert_eq!(refused("reason = \"open\n").line, 1);
    assert_eq!(refused("reason = \"a\" b\n").line, 1);
    assert_eq!(refused("reason = \"a\\n\"\n").line, 1);
    assert_eq!(refused("delay_days = 3\ndelay_days = 4\n").line, 2);
    assert_eq!(refused("[exclude]\n").line, 1);
}

fn exclude(body: &str) -> String {
    format!("[[exclude]]\nname = \"x\"\nreason = \"r\"\ndate = 2026-01-01\n{body}")
}

#[test]
fn an_exclusion_needs_its_fields_and_a_valid_range() {
    for missing in ["name", "reason", "date", "registry"] {
        let text: String = exclude("registry = \"cargo\"\n")
            .lines()
            .filter(|l| !l.starts_with(missing))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(refused(&text).what.contains(missing), "{missing}");
    }
    assert!(policy::parse(&exclude("registry = \"rubygems\"\n")).is_err());
    assert!(policy::parse(&exclude("registry = \"cargo\"\ndate = 2026-13-01\n")).is_err());
    for (registry, range, valid) in [
        ("cargo", ">=1.2, <2", true),
        ("cargo", "^0.4.1", true),
        ("cargo", "=1.0.0-rc.1", true),
        ("cargo", "*", true),
        ("cargo", ">= 1.2", true),
        ("npm", ">= 1.2.3", true),
        ("cargo", ">=1.2 <2", false),
        ("cargo", "1.2,", false),
        ("cargo", "latest", false),
        ("cargo", "1.x || 2", false),
        ("npm", ">=1.2 <2", true),
        ("npm", "^1.2.3 || 2.x", true),
        ("npm", "1.2.3 - 2.3.4", true),
        ("npm", "v1.0.0", true),
        ("npm", ">>>1.0", false),
        ("npm", "latest", false),
        ("npm", "1.0; drop", false),
        ("pypi", ">=1.0, <2.0", true),
        ("pypi", "~=1.4.2", true),
        ("pypi", "==1.0.*", true),
        ("pypi", "!=1.3, >=1.0rc1", true),
        ("pypi", "^1.2", false),
        ("pypi", "1.0", false),
    ] {
        let body = format!("registry = \"{registry}\"\nversions = \"{range}\"\n");
        let text = exclude(&body)
            .replace("date = 2026-01-01\n", "")
            .replace("name = \"x\"", "name = \"x\"\ndate = 2026-01-01");
        assert_eq!(
            policy::parse(&text).is_ok(),
            valid,
            "{registry} range `{range}`"
        );
    }
}

#[test]
fn a_hostile_policy_is_an_error_not_a_panic() {
    for text in [
        "[[",
        "[[]]",
        "=",
        "= 3",
        "a = ",
        "a = \"",
        "a = \"\\",
        "a = 99999999999999999999",
        "\u{0}",
        "[[exclude]]\ndate = 2026-02-",
        "[[exclude]]\ndate = \u{e9}026-02-03",
    ] {
        assert!(policy::parse(text).is_err(), "{text:?}");
    }
}

#[test]
fn the_kill_switch_cuts_by_registry_host_or_jurisdiction() {
    use sluis_core::policy::CutOff;
    let p = ok(policy::parse(
        "[[cut]]\nregistry = \"npm\"\nreason = \"exit drill\"\n\n[[cut]]\nhost = \"static.crates.io\"\nreason = \"host\"\n\n[[internal]]\nregistry = \"cargo\"\nnamespace = \"acme-\"\norigin = \"https://crates.acme.example\"\njurisdiction = \"NL\"\n",
    ));
    assert_eq!(p.cuts.len(), 2);
    assert_eq!(
        p.cuts.first().map(|c| &c.what),
        Some(&CutOff::Registry(Registry::Npm))
    );
    let reason =
        |registry, url: &str, public| p.cut_for(registry, url, public).map(|c| c.reason.as_str());
    assert_eq!(
        reason(Registry::Npm, "https://registry.npmjs.org/ms", true),
        Some("exit drill")
    );
    // A registry cut is its public upstream only.
    assert_eq!(
        reason(Registry::Npm, "https://npm.acme.example/x", false),
        None
    );
    assert_eq!(
        reason(
            Registry::Cargo,
            "https://static.crates.io:443/crates/x",
            true
        ),
        Some("host")
    );
    assert_eq!(
        reason(
            Registry::Cargo,
            "https://index.crates.io/cf/g-/cfg-if",
            true
        ),
        None
    );

    let us = ok(policy::parse(
        "[[cut]]\njurisdiction = \"us\"\nreason = \"sanctions\"\n",
    ));
    for url in ["https://index.crates.io/x", "https://registry.npmjs.org/x"] {
        assert!(us.cut_for(Registry::Cargo, url, true).is_some(), "{url}");
    }
    let nl = ok(policy::parse(
        "[[cut]]\njurisdiction = \"NL\"\nreason = \"r\"\n\n[[internal]]\nregistry = \"cargo\"\nnamespace = \"acme-\"\norigin = \"https://crates.acme.example\"\njurisdiction = \"NL\"\n",
    ));
    assert!(
        nl.cut_for(Registry::Cargo, "https://crates.acme.example/x", false)
            .is_some()
    );
    assert!(
        nl.cut_for(Registry::Cargo, "https://index.crates.io/x", true)
            .is_none()
    );
}

#[test]
fn a_cut_names_exactly_one_thing_and_why() {
    for (text, why) in [
        ("[[cut]]\nreason = \"r\"\n", "names one of"),
        (
            "[[cut]]\nhost = \"a\"\nregistry = \"npm\"\nreason = \"r\"\n",
            "names one of",
        ),
        ("[[cut]]\nhost = \"a\"\n", "missing `reason`"),
        (
            "[[cut]]\nregistry = \"rubygems\"\nreason = \"r\"\n",
            "registry must be",
        ),
    ] {
        assert!(
            refused(text).what.contains(why),
            "{text:?}: {}",
            refused(text).what
        );
    }
}

mod reload {
    use super::ok;
    use sluis_core::policy::watch::{Reload, Watched, line_diff};
    use std::fs;

    #[test]
    fn line_diff_shows_only_what_changed() {
        assert_eq!(line_diff("a\nb\n", "a\nb\n"), "");
        assert_eq!(line_diff("", "a\n"), "+a\n");
        assert_eq!(line_diff("a\nb\nc\n", "a\nc\n"), "-b\n");
        assert_eq!(line_diff("a\nb\nc\n", "a\nB\nc\n"), "-b\n+B\n");
        assert_eq!(line_diff("a\n", "a\na\n"), "+a\n");
    }

    #[test]
    fn reload_reads_an_edit_the_stamp_missed() {
        let dir = crate::tmp::TempDir::new("policy-reload");
        let file = dir.path().join("sluis-policy.toml");
        ok(fs::write(&file, "delay_days = 1\n"));
        let mtime = ok(ok(fs::metadata(&file)).modified());
        let watched = ok(Watched::open(&file, true));

        // Same size, same modification time: the stamp can't tell.
        ok(fs::write(&file, "delay_days = 2\n"));
        ok(ok(fs::File::options().write(true).open(&file)).set_modified(mtime));
        assert_eq!(watched.current().1, None);
        assert_eq!(watched.in_force().delay_days, 1);

        assert_eq!(
            watched.reload(),
            Some(Reload::Loaded {
                from: file.display().to_string(),
                diff: "-delay_days = 1\n+delay_days = 2\n".to_string(),
            })
        );
        assert_eq!(watched.in_force().delay_days, 2);
        assert_eq!(watched.epoch(), 1);

        // Again: nothing to change, and nothing comes into force.
        assert_eq!(
            watched.reload(),
            Some(Reload::Unchanged(file.display().to_string()))
        );
        assert_eq!(watched.epoch(), 1);

        // A broken file: refused with its line, the policy in force stays.
        ok(fs::write(&file, "delay_dayz = 3\n"));
        let Some(Reload::Refused(why)) = watched.reload() else {
            unreachable!("a broken file was not refused")
        };
        assert!(why.contains("sluis-policy.toml:1:"), "{why}");
        assert_eq!(watched.in_force().delay_days, 2);
        assert_eq!(watched.epoch(), 1);
    }

    #[test]
    fn a_fixed_policy_has_nothing_to_reload() {
        let watched = Watched::fixed(sluis_core::policy::Policy::default());
        assert_eq!(watched.reload(), None);
    }
}

/// `[security_fixes]` (#190): off without the table, defaults with it, and
/// every mistake an error with its line.
#[test]
fn security_fixes_is_one_table_with_checked_values() {
    use sluis_core::policy::SecurityFixes;
    assert_eq!(Policy::default().security_fixes, None);
    assert_eq!(
        ok(policy::parse("[security_fixes]\n")).security_fixes,
        Some(SecurityFixes {
            delay_hours: 24,
            min_severity: Severity::High,
        })
    );
    let set = ok(policy::parse(
        "delay_days = 7\n\n[security_fixes]\ndelay_hours = 6\nmin_severity = \"critical\"\n",
    ));
    assert_eq!(set.delay_days, 7);
    assert_eq!(
        set.security_fixes,
        Some(SecurityFixes {
            delay_hours: 6,
            min_severity: Severity::Critical,
        })
    );
    assert_eq!(
        refused("[security_fixes]\nmin_severity = \"severe\"\n").line,
        2
    );
    assert_eq!(refused("[security_fixes]\ndelay_hours = -1\n").line, 2);
    assert_eq!(refused("[security_fixes]\ndelay_hours = 9000\n").line, 2);
    assert_eq!(refused("[security_fixes]\ndelay_hours = \"6\"\n").line, 2);
    assert_eq!(refused("[security_fixes]\ndelay_days = 1\n").line, 2);
    assert_eq!(refused("[[security_fixes]]\n").line, 1);
    assert_eq!(refused("[security_fixes]\n[security_fixes]\n").line, 2);
    assert_eq!(refused("[security_fix]\n").line, 1);
}

#[test]
fn informational_is_warn_or_block_and_warns_by_default() {
    use sluis_core::policy::Informational;
    assert_eq!(ok(policy::parse("")).informational, Informational::Warn);
    assert_eq!(
        ok(policy::parse("informational = \"warn\"\n")).informational,
        Informational::Warn
    );
    assert_eq!(
        ok(policy::parse("informational = \"block\"\n")).informational,
        Informational::Block
    );
    // `hold` is left out on purpose: a notice never stops holding.
    assert_eq!(refused("informational = \"hold\"\n").line, 1);
    assert_eq!(refused("informational = 1\n").line, 1);
}
