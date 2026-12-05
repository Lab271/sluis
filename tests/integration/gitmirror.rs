//! A git fetch through sluis (ADR-0032, ADR-0008's one `POST`): a real
//! `git clone` through the proxy and the server, from an origin on disk. An
//! allowed owner's repository is mirrored and served; any other is refused
//! before anything is cloned.

use crate::dev::{TEST_TOKEN, ok, unique};
use crate::record::{Stack, data};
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
    assert!(git(&dir, &["init", "--quiet", "--bare"]).status.success());
    let work = root.join(format!("work-{owner}-{repo}"));
    ok(fs::create_dir_all(&work));
    let steps: [&[&str]; 4] = [
        &["init", "--quiet", "-b", "main"],
        &["commit", "--quiet", "--allow-empty", "-m", "first"],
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
        format!("git-origin = \"{}/\"\n", root.display()),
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
