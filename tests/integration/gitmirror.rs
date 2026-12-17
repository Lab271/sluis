//! A git fetch through sluis (ADR-0032, ADR-0008's one `POST`): a real
//! `git clone` through the proxy and the server, from an origin on disk. An
//! allowed owner's repository is mirrored and served; any other is refused
//! before anything is cloned.

use crate::dev::{TEST_TOKEN, ok, unique};
use crate::record::{Stack, data, decisions, field, log_events};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn git(dir: &Path, args: &[&str]) -> Output {
    ok(Command::new("git")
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
        .output())
}

/// An origin laid out as `<root>/github.com/<owner>/<repo>` with one commit.
fn origin(root: &Path, owner: &str, repo: &str) {
    let dir = root.join("github.com").join(owner).join(repo);
    ok(fs::create_dir_all(&dir));
    // HEAD must name `main`, the branch pushed below: the default branch
    // depends on the machine's git config (CI's is `master`).
    assert!(
        git(&dir, &["init", "--quiet", "--bare", "-b", "main"])
            .status
            .success()
    );
    let work = root.join(format!("work-{owner}-{repo}"));
    ok(fs::create_dir_all(&work));
    // A crate, so cargo can depend on it.
    ok(fs::write(
        work.join("Cargo.toml"),
        format!("[package]\nname = \"{repo}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
    ));
    ok(fs::create_dir_all(work.join("src")));
    ok(fs::write(
        work.join("src/lib.rs"),
        "pub fn one() -> u8 { 1 }\n",
    ));
    let steps: [&[&str]; 5] = [
        &["init", "--quiet", "-b", "main"],
        &["add", "."],
        &["commit", "--quiet", "-m", "first"],
        &["push", "--quiet", dir.to_str().unwrap_or(""), "main"],
        &["log", "-1"],
    ];
    for args in steps {
        let out = git(&work, args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn start(tag: &str) -> (Stack, PathBuf) {
    start_scanned(tag, None)
}

/// As `start`, with the mirror's trees scanned by the `clamd` at `clamd`.
fn start_scanned(tag: &str, clamd: Option<&str>) -> (Stack, PathBuf) {
    let root = ok(std::env::temp_dir().canonicalize()).join(unique(tag));
    ok(fs::create_dir_all(&root));
    origin(&root, "acme", "tool");
    origin(&root, "stranger", "tool");
    let policy = root.join("policy.toml");
    ok(fs::write(
        &policy,
        "[[allow_git]]\nowner = \"acme\"\nreason = \"ours\"\n",
    ));
    let config = root.join("server.toml");
    ok(fs::write(
        &config,
        format!(
            "git-origin = \"{}/\"\n{}",
            root.display(),
            clamd.map_or(String::new(), |a| format!("clamd = \"{a}\"\n"))
        ),
    ));
    let stack = Stack::start_with(
        tag,
        &[
            "--policy".to_string(),
            policy.display().to_string(),
            "--config".to_string(),
            config.display().to_string(),
        ],
    );
    (stack, root)
}

fn clone(port: u16, name: &str, into: &Path) -> Output {
    let url = format!("http://127.0.0.1:{port}/git/{TEST_TOKEN}/github.com/{name}");
    ok(Command::new("git")
        .args(["clone", "--quiet", &url])
        .arg(into)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output())
}

#[test]
fn an_allowed_owners_repository_is_cloned_through_the_proxy() {
    let (stack, root) = start("git-allowed");
    let proxy = stack.proxy(0);
    let into = root.join("clone-acme");
    let out = clone(proxy.port, "acme/tool", &into);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        git(&into, &["log", "-1", "--format=%s"])
            .stdout
            .starts_with(b"first")
    );
    assert!(
        data(&stack.xdg)
            .join("git/github.com/acme/tool.git")
            .is_dir()
    );
}

#[test]
fn an_unknown_owner_is_refused_and_never_cloned() {
    let (stack, root) = start("git-unknown");
    let proxy = stack.proxy(0);
    let into = root.join("clone-stranger");
    let out = clone(proxy.port, "stranger/tool", &into);
    assert!(!out.status.success());
    let said = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(said.contains("403") || said.contains("allow-git"), "{said}");
    assert!(!data(&stack.xdg).join("git/github.com/stranger").exists());
    assert!(!into.exists());
}

#[test]
fn a_fetch_is_recorded_in_decisions_and_downloads() {
    let (stack, root) = start("git-records");
    let proxy = stack.proxy(0);
    let into = root.join("clone-acme");
    assert!(clone(proxy.port, "acme/tool", &into).status.success());
    let head = String::from_utf8_lossy(&git(&into, &["rev-parse", "HEAD"]).stdout)
        .trim()
        .to_string();

    let served: Vec<_> = decisions(&stack.xdg)
        .into_iter()
        .filter(|l| field(l, "event") == "git" && field(l, "call") == "fetch")
        .collect();
    assert_eq!(served.len(), 1, "one fetch in decisions");
    for line in &served {
        assert_eq!(field(line, "repo"), "github.com/acme/tool");
        assert_eq!(field(line, "verdict"), "served");
        assert!(format!("{line:?}").contains(&head));
    }

    let purl = format!("pkg:github/acme/tool@{head}");
    let downloaded: Vec<_> = log_events(&stack.xdg.root, "downloads")
        .into_iter()
        .filter(|l| field(l, "purl") == purl)
        .collect();
    assert_eq!(downloaded.len(), 1, "one download of {purl}");
    assert!(
        downloaded
            .iter()
            .all(|l| !field(l, "identity-kind").is_empty()
                && !format!("{l:?}").contains("127.0.0.1"))
    );
}

#[test]
fn a_refused_git_request_is_in_decisions_and_not_in_downloads() {
    let (stack, root) = start("git-records-refused");
    let proxy = stack.proxy(0);
    assert!(
        !clone(proxy.port, "stranger/tool", &root.join("c"))
            .status
            .success()
    );
    let refused = decisions(&stack.xdg)
        .into_iter()
        .filter(|l| field(l, "event") == "git" && field(l, "verdict") == "refused")
        .count();
    assert!(refused >= 1);
    assert!(
        log_events(&stack.xdg.root, "downloads")
            .iter()
            .all(|l| !field(l, "purl").contains("stranger"))
    );
}

/// A project that depends on `owner/tool` by git; cargo is pointed at the
/// proxy the way `sluis setup --lockfile` does it.
fn project(root: &Path, port: u16, owner: &str) -> (PathBuf, PathBuf) {
    let dir = root.join(format!("project-{owner}"));
    ok(fs::create_dir_all(dir.join("src")));
    ok(fs::write(dir.join("src/lib.rs"), ""));
    ok(fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ntool = {{ git = \"https://github.com/{owner}/tool\" }}\n"
        ),
    ));
    // Cargo wants the lock file first for a replaced source (the one setup
    // reads); the commit is the origin's.
    let bare = root.join("github.com").join(owner).join("tool");
    let sha = String::from_utf8_lossy(&git(&bare, &["rev-parse", "main"]).stdout)
        .trim()
        .to_string();
    ok(fs::write(
        dir.join("Cargo.lock"),
        format!(
            "version = 3\n\n[[package]]\nname = \"p\"\nversion = \"0.1.0\"\ndependencies = [\"tool\"]\n\n[[package]]\nname = \"tool\"\nversion = \"0.1.0\"\nsource = \"git+https://github.com/{owner}/tool#{sha}\"\n"
        ),
    ));
    let home = root.join(format!("cargo-home-{owner}"));
    ok(fs::create_dir_all(&home));
    ok(fs::write(
        home.join("config.toml"),
        format!(
            "[source.git-x]\ngit = \"https://github.com/{owner}/tool\"\nreplace-with = \"sluis-git-x\"\n\n[source.sluis-git-x]\ngit = \"http://127.0.0.1:{port}/git/{TEST_TOKEN}/github.com/{owner}/tool\"\n"
        ),
    ));
    (dir, home)
}

fn cargo_fetch(dir: &Path, home: &Path) -> Output {
    ok(Command::new("cargo")
        .args(["fetch"])
        .current_dir(dir)
        .env("CARGO_HOME", home)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output())
}

#[test]
fn cargo_fetches_an_allowed_git_dependency_through_the_proxy() {
    let (stack, root) = start("git-cargo");
    let proxy = stack.proxy(0);
    let (dir, home) = project(&root, proxy.port, "acme");
    let out = cargo_fetch(&dir, &home);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        data(&stack.xdg)
            .join("git/github.com/acme/tool.git")
            .is_dir()
    );
}

#[test]
fn cargo_cannot_fetch_a_git_dependency_of_an_unknown_owner() {
    let (stack, root) = start("git-cargo-unknown");
    let proxy = stack.proxy(0);
    let (dir, home) = project(&root, proxy.port, "stranger");
    let out = cargo_fetch(&dir, &home);
    assert!(!out.status.success());
    let said = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(said.contains("403") || said.contains("allow-git"), "{said}");
    assert!(!data(&stack.xdg).join("git/github.com/stranger").exists());
}

fn policy_of(root: &Path) -> PathBuf {
    root.join("policy.toml")
}

fn set_policy(root: &Path, extra: &str) {
    ok(fs::write(
        policy_of(root),
        format!("[[allow_git]]\nowner = \"acme\"\nreason = \"ours\"\n{extra}"),
    ));
    // The policy is re-read when its modified time moves.
    std::thread::sleep(std::time::Duration::from_millis(1100));
}

#[test]
fn a_quarantined_repository_is_pending_and_a_release_lets_one_clone_through() {
    let (stack, root) = start("git-release");
    let proxy = stack.proxy(0);
    let pending = data(&stack.xdg).join("git/pending.txt");

    // Two spellings of one repository make one pending entry.
    let first = clone(proxy.port, "stranger/tool", &root.join("c1"));
    let second = clone(proxy.port, "Stranger/Tool.git", &root.join("c2"));
    assert!(!first.status.success() && !second.status.success());
    let said = String::from_utf8_lossy(&first.stderr).to_string();
    assert!(said.contains("403") || said.contains("--repo"), "{said}");
    assert_eq!(
        ok(fs::read_to_string(&pending)),
        "github.com/stranger/tool\n"
    );
    assert!(!data(&stack.xdg).join("git/github.com/stranger").exists());

    // Released by repository: the first fetch afterwards clones it, and a
    // sibling repository of the owner stays held.
    set_policy(
        &root,
        "[[allow_git]]\nowner = \"stranger\"\nrepo = \"tool\"\nreason = \"checked\"\n",
    );
    let into = root.join("c3");
    let out = clone(proxy.port, "STRANGER/tool.git", &into);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        data(&stack.xdg)
            .join("git/github.com/stranger/tool.git")
            .is_dir()
    );
    let sibling = clone(proxy.port, "stranger/other", &root.join("c4"));
    assert!(!sibling.status.success());

    // A deny-list entry wins over the release.
    set_policy(
        &root,
        "[[allow_git]]\nowner = \"stranger\"\nrepo = \"tool\"\nreason = \"checked\"\n\
         [[deny_git]]\nowner = \"stranger\"\nrepo = \"tool\"\nreason = \"bad\"\n",
    );
    assert!(
        !clone(proxy.port, "stranger/tool", &root.join("c5"))
            .status
            .success()
    );

    // And revoking the release holds it again.
    set_policy(&root, "");
    assert!(
        !clone(proxy.port, "stranger/tool", &root.join("c6"))
            .status
            .success()
    );
}

use crate::clamav::{FakeClamd, Mode};

/// A new commit on the origin of `acme/tool`, so its head moves.
fn move_head(root: &Path) {
    let work = root.join("work-acme-tool");
    ok(fs::write(
        work.join("src/more.rs"),
        "pub fn two() -> u8 { 2 }\n",
    ));
    for args in [
        &["add", "."][..],
        &["commit", "--quiet", "-m", "second"][..],
        &[
            "push",
            "--quiet",
            root.join("github.com/acme/tool").to_str().unwrap_or(""),
            "main",
        ][..],
    ] {
        assert!(git(&work, args).status.success(), "{args:?}");
    }
}

#[test]
fn a_clean_tree_is_scanned_once_per_head() {
    let clamd = FakeClamd::start(Mode::Clean);
    let (stack, root) = start_scanned("git-scan-clean", Some(&clamd.address));
    let proxy = stack.proxy(0);
    assert!(
        clone(proxy.port, "acme/tool", &root.join("c1"))
            .status
            .success()
    );
    assert_eq!(clamd.scanned().len(), 1);
    // The tree that was scanned is the head's `git archive`: a tar.
    assert!(
        clamd
            .scanned()
            .iter()
            .all(|t| t.windows(10).any(|w| w == b"Cargo.toml"))
    );
    // The same head again is not scanned again.
    assert!(
        clone(proxy.port, "acme/tool", &root.join("c2"))
            .status
            .success()
    );
    assert_eq!(clamd.scanned().len(), 1);
    // A moved head is.
    move_head(&root);
    assert!(
        clone(proxy.port, "acme/tool", &root.join("c3"))
            .status
            .success()
    );
    assert_eq!(clamd.scanned().len(), 2);
}

#[test]
fn a_detection_blocks_the_repository_for_good() {
    let clamd = FakeClamd::start(Mode::Found);
    let (stack, root) = start_scanned("git-scan-found", Some(&clamd.address));
    let proxy = stack.proxy(0);
    let out = clone(proxy.port, "acme/tool", &root.join("c1"));
    assert!(!out.status.success());
    assert!(!root.join("c1").join("Cargo.toml").exists());
    // Even a clean answer later does not release it, and nothing is rescanned.
    clamd.set(Mode::Clean);
    assert!(
        !clone(proxy.port, "acme/tool", &root.join("c2"))
            .status
            .success()
    );
    assert_eq!(clamd.scanned().len(), 1);
    assert!(
        data(&stack.xdg)
            .join("git/github.com/acme/tool.git/sluis-blocked")
            .is_file()
    );
}

#[test]
fn no_answer_from_clamd_holds_the_fetch_back_and_the_next_one_scans_again() {
    let clamd = FakeClamd::start(Mode::Silent);
    let (stack, root) = start_scanned("git-scan-silent", Some(&clamd.address));
    let proxy = stack.proxy(0);
    assert!(
        !clone(proxy.port, "acme/tool", &root.join("c1"))
            .status
            .success()
    );
    clamd.set(Mode::Clean);
    assert!(
        clone(proxy.port, "acme/tool", &root.join("c2"))
            .status
            .success()
    );
}
