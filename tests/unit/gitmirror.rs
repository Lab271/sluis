//! The git mirror (ADR-0032): mirror a local repository, advertise its refs
//! and answer a fetch with a pack, all through the `git` binary.

use sluis_core::gitmirror::{GitError, GitMirror};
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
