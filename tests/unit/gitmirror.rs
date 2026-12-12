//! The git mirror (ADR-0032): mirror a local repository, advertise its refs
//! and answer a fetch with a pack, all through the `git` binary.

use sluis_core::gitmirror::{GitError, GitMirror, purl, wanted_commits};
use sluis_core::policy::git::{GitRepo, normalize};
use std::path::Path;
use std::process::Command;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = ok(Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .output());
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// A scratch directory holding an origin repository with one commit; the
/// commit's id is returned.
fn origin(tag: &str) -> (std::path::PathBuf, String) {
    let root = std::env::temp_dir().join(format!("sluis-gitmirror-{tag}-{}", std::process::id()));
    std::fs::remove_dir_all(&root).ok();
    let work = root.join("origin");
    ok(std::fs::create_dir_all(&work));
    git(&work, &["init", "--quiet", "-b", "main"]);
    ok(std::fs::write(work.join("lib.rs"), "pub fn one() {}\n"));
    git(&work, &["add", "."]);
    git(&work, &["commit", "--quiet", "-m", "one"]);
    let sha = git(&work, &["rev-parse", "HEAD"]);
    (root, sha)
}

fn repo() -> GitRepo {
    match normalize("git+https://GitHub.com/Mvl-Lang/Mvl-Rust.git") {
        Some(r) => r,
        None => unreachable!("a plain repository URL"),
    }
}

/// The request body of a fetch of `sha`.
fn want(sha: &str) -> Vec<u8> {
    let line = format!("want {sha}\n");
    format!("{:04x}{line}00000009done\n", line.len().saturating_add(4)).into_bytes()
}

#[test]
fn a_repository_is_mirrored_advertised_and_fetched() {
    let (root, sha) = origin("fetch");
    let mirror = GitMirror::new(root.join("mirrors"));
    let repo = repo();
    assert!(!mirror.has(&repo));
    ok(mirror.sync(&repo, &root.join("origin").to_string_lossy()));
    assert!(mirror.has(&repo));
    // The directory is built from the normalised names only.
    assert!(
        mirror
            .dir(&repo)
            .ends_with("github.com/mvl-lang/mvl-rust.git")
    );

    let advert = String::from_utf8_lossy(&ok(mirror.advertise(&repo))).to_string();
    assert!(
        advert.starts_with("001e# service=git-upload-pack\n0000"),
        "{advert}"
    );
    assert!(advert.contains(&sha), "{advert}");

    let pack = ok(mirror.upload_pack(&repo, &want(&sha)));
    assert!(
        pack.windows(4).any(|w| w == b"PACK"),
        "no pack in the answer"
    );
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn a_second_sync_picks_up_a_new_commit() {
    let (root, first) = origin("update");
    let work = root.join("origin");
    let mirror = GitMirror::new(root.join("mirrors"));
    let repo = repo();
    ok(mirror.sync(&repo, &work.to_string_lossy()));
    ok(std::fs::write(work.join("lib.rs"), "pub fn two() {}\n"));
    git(&work, &["commit", "--quiet", "-am", "two"]);
    let second = git(&work, &["rev-parse", "HEAD"]);
    assert_ne!(first, second);
    ok(mirror.sync(&repo, &work.to_string_lossy()));
    let advert = String::from_utf8_lossy(&ok(mirror.advertise(&repo))).to_string();
    assert!(advert.contains(&second), "{advert}");
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn what_git_refuses_is_an_error_not_a_panic() {
    let root = std::env::temp_dir().join(format!("sluis-gitmirror-bad-{}", std::process::id()));
    std::fs::remove_dir_all(&root).ok();
    let mirror = GitMirror::new(root.join("mirrors"));
    let repo = repo();
    let missing = root.join("nowhere").to_string_lossy().to_string();
    assert!(matches!(
        mirror.sync(&repo, &missing),
        Err(GitError::Failed(_))
    ));
    assert!(!mirror.has(&repo));
    // Nothing is mirrored, so nothing is advertised.
    assert!(mirror.advertise(&repo).is_err());
    std::fs::remove_dir_all(&root).ok();
}

fn pkt(text: &str) -> Vec<u8> {
    let mut out = format!("{:04x}", text.len().saturating_add(4)).into_bytes();
    out.extend_from_slice(text.as_bytes());
    out
}

#[test]
fn wants_are_read_once_each() {
    let a = "a".repeat(40);
    let b = "b".repeat(40);
    let mut body = pkt(&format!("want {a} multi_ack side-band-64k\n"));
    body.extend(pkt(&format!("want {b}\n")));
    body.extend(pkt(&format!("want {a}\n")));
    body.extend(b"0000");
    body.extend(pkt(&format!("have {b}\n")));
    body.extend(pkt("done\n"));
    assert_eq!(wanted_commits(&body), vec![a, b]);
}

#[test]
fn a_body_that_is_not_pkt_lines_has_no_wants() {
    assert!(wanted_commits(b"").is_empty());
    assert!(wanted_commits(b"zzzzwant").is_empty());
    assert!(wanted_commits(b"ffff").is_empty());
    assert!(wanted_commits(&pkt("want nothex\n")).is_empty());
}

#[test]
fn a_commit_is_named_as_the_sbom_names_it() {
    let github = normalize("https://GitHub.com/Lab271/Sluis.git");
    let other = normalize("https://codeberg.org/o/r");
    let (Some(github), Some(other)) = (github, other) else {
        unreachable!("both normalise")
    };
    assert_eq!(purl(&github, "abc"), "pkg:github/lab271/sluis@abc");
    assert!(purl(&other, "abc").contains("vcs_url=git%2Bhttps://codeberg.org/o/r@abc"));
}

#[test]
fn only_a_served_fetch_hands_out_a_pack() {
    use sluis_core::gitmirror::{GitCall, hands_out_pack};
    assert!(hands_out_pack(200, GitCall::UploadPack));
    assert!(!hands_out_pack(200, GitCall::Advertise));
    assert!(!hands_out_pack(403, GitCall::UploadPack));
}

#[test]
fn pending_attempts_are_noted_once_per_repository() {
    let dir = std::env::temp_dir().join(format!("sluis-pending-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    let mirror = GitMirror::new(dir.join("git"));
    let repo = |url: &str| ok(normalize(url).ok_or("not a repo"));
    assert!(mirror.pending().is_empty());
    for url in [
        "https://github.com/Stranger/Tool.git",
        "https://github.com/stranger/tool",
        "https://github.com/stranger/other",
    ] {
        ok(mirror.note_pending(&repo(url)));
    }
    let held = mirror.pending();
    assert_eq!(held.len(), 2, "{held:?}");
    assert_eq!(
        held.first(),
        Some(&repo("https://github.com/stranger/tool"))
    );
    std::fs::remove_dir_all(&dir).ok();
}
