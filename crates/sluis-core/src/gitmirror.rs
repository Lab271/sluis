//! The git mirror (ADR-0032): a bare mirror of each allowed repository, kept
//! under `<root>/<host>/<owner>/<repo>.git`, and the two reads of git's smart
//! HTTP protocol served from it by the `git` binary: the ref advertisement
//! and a fetch (`upload-pack`). Nothing here judges a repository: the caller
//! checks the policy's verdict first, and only a normalised [`GitRepo`] names
//! a directory, so no request text ever becomes a path.

use crate::fsutil::create_private_dir;
use crate::policy::git::GitRepo;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Why a mirror step failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitError {
    /// The `git` binary could not be run.
    NoGit(String),
    /// git ran and said no.
    Failed(String),
    /// The local directory could not be made.
    Io(String),
}

/// The mirrors under one directory.
#[derive(Debug, Clone)]
pub struct GitMirror {
    root: PathBuf,
}

impl GitMirror {
    #[mvl::total]
    pub fn new(root: PathBuf) -> GitMirror {
        GitMirror { root }
    }

    /// Where `repo` is mirrored: a path built from its normalised names.
    #[mvl::total]
    pub fn dir(&self, repo: &GitRepo) -> PathBuf {
        self.root
            .join(&repo.host)
            .join(&repo.owner)
            .join(format!("{}.git", repo.repo))
    }

    /// Whether `repo` is mirrored already.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn has(&self, repo: &GitRepo) -> bool {
        self.dir(repo).join("HEAD").is_file()
    }

    /// Mirror `repo` from `origin` (a URL or a path) if it is not yet, and
    /// bring an existing mirror up to date.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn sync(&self, repo: &GitRepo, origin: &str) -> Result<(), GitError> {
        let dir = self.dir(repo);
        if self.has(repo) {
            return run(&dir, &["remote", "update", "--prune"]).map(|_| ());
        }
        if let Some(parent) = dir.parent() {
            create_private_dir(parent).map_err(|e| GitError::Io(e.to_string()))?;
        }
        let target = dir.to_string_lossy().to_string();
        run(
            &self.root,
            &["clone", "--mirror", "--quiet", "--", origin, &target],
        )
        .map(|_| ())
    }

    /// The ref advertisement for `service` (`git-upload-pack`), as the body
    /// of `GET …/info/refs?service=…`.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn advertise(&self, repo: &GitRepo) -> Result<Vec<u8>, GitError> {
        let dir = self.dir(repo);
        let refs = upload_pack(&dir, &["--advertise-refs"], &[])?;
        // The smart protocol opens with the service line and a flush.
        let mut body = pkt_line("# service=git-upload-pack\n");
        body.extend_from_slice(b"0000");
        body.extend_from_slice(&refs);
        Ok(body)
    }

    /// The answer to a fetch: `request` is the body of
    /// `POST …/git-upload-pack` (the client's `want`s and `have`s).
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn upload_pack(&self, repo: &GitRepo, request: &[u8]) -> Result<Vec<u8>, GitError> {
        upload_pack(&self.dir(repo), &[], request)
    }
}

/// One pkt-line: four hex digits of length (counting themselves), then the
/// text.
#[mvl::total]
fn pkt_line(text: &str) -> Vec<u8> {
    let mut out = format!("{:04x}", text.len().saturating_add(4)).into_bytes();
    out.extend_from_slice(text.as_bytes());
    out
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn upload_pack(dir: &Path, flags: &[&str], input: &[u8]) -> Result<Vec<u8>, GitError> {
    let dir = dir.to_string_lossy().to_string();
    let mut args = vec!["upload-pack", "--stateless-rpc"];
    args.extend_from_slice(flags);
    args.push(&dir);
    pipe(Path::new("."), &args, input)
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn run(cwd: &Path, args: &[&str]) -> Result<Vec<u8>, GitError> {
    pipe(cwd, args, &[])
}

/// Run `git` with `args`, feeding it `input`, and return its output. The
/// environment is cleared of anything that could redirect git, and git never
/// prompts.
#[mvl::partial]
#[mvl::effect(Fs)]
fn pipe(cwd: &Path, args: &[&str], input: &[u8]) -> Result<Vec<u8>, GitError> {
    let mut child = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| GitError::NoGit(e.to_string()))?;
    if let Some(mut stdin) = child.stdin.take() {
        // A closed pipe means git has already answered or failed: its status says which.
        stdin.write_all(input).ok();
    }
    let out = child
        .wait_with_output()
        .map_err(|e| GitError::Failed(e.to_string()))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(GitError::Failed(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ))
    }
}
