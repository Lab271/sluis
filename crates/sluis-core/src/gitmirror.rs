//! The git mirror (ADR-0032): a bare mirror of each allowed repository, kept
//! under `<root>/<host>/<owner>/<repo>.git`, and the two reads of git's smart
//! HTTP protocol served from it by the `git` binary: the ref advertisement
//! and a fetch (`upload-pack`). Nothing here judges a repository: the caller
//! checks the policy's verdict first, and only a normalised [`GitRepo`] names
//! a directory, so no request text ever becomes a path.

use crate::fsutil::create_private_dir;
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::http::server::text;
use crate::oplog::{self, Layer, Level};
use crate::policy::Policy;
use crate::policy::git::{GitRepo, GitVerdict};
use crate::refusal::{Reason, Refusal};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The data plane's prefix for git: `/git/<host>/<owner>/<repo>/…`.
pub const GIT_PREFIX: &str = "/git/";

/// The two requests of git's smart HTTP fetch (ADR-0008's one `POST`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitCall {
    /// `GET …/info/refs?service=git-upload-pack`
    Advertise,
    /// `POST …/git-upload-pack`
    UploadPack,
}

/// The repository and call a `/git/…` path names, if it names one. The
/// names are normalised like a source URL; anything else (`git-receive-pack`,
/// another service, a deeper path) is not a route.
#[mvl::total]
pub fn route(path: &str) -> Option<(GitRepo, GitCall)> {
    let rest = path.strip_prefix(GIT_PREFIX)?;
    let (rest, query) = match rest.split_once('?') {
        Some((rest, query)) => (rest, Some(query)),
        None => (rest, None),
    };
    let names: Vec<&str> = rest.split('/').collect();
    let [host, owner, repo, tail @ ..] = names.as_slice() else {
        return None;
    };
    let call = match (tail, query) {
        (["info", "refs"], Some("service=git-upload-pack")) => GitCall::Advertise,
        (["git-upload-pack"], None) => GitCall::UploadPack,
        _ => return None,
    };
    let repo = crate::policy::git::normalize(&format!("https://{host}/{owner}/{repo}"))?;
    Some((repo, call))
}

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

    /// Where the held-back attempts are kept: one `host/owner/repo` per line.
    #[mvl::total]
    fn pending_file(&self) -> PathBuf {
        self.root.join("pending.txt")
    }

    /// Note that `repo` was asked for while in quarantine. Once only: URL
    /// variants of one repository are the same line.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn note_pending(&self, repo: &GitRepo) -> Result<(), GitError> {
        let line = format!("{}/{}/{}", repo.host, repo.owner, repo.repo);
        if self.pending().contains(repo) {
            return Ok(());
        }
        create_private_dir(&self.root).map_err(|e| GitError::Io(e.to_string()))?;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.pending_file())
            .map_err(|e| GitError::Io(e.to_string()))?;
        writeln!(file, "{line}").map_err(|e| GitError::Io(e.to_string()))
    }

    /// The repositories asked for while in quarantine, oldest first. Those
    /// since released or denied are still listed: the policy says which are
    /// still held.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn pending(&self) -> Vec<GitRepo> {
        let text = std::fs::read_to_string(self.pending_file()).unwrap_or_default();
        text.lines()
            .filter_map(|line| crate::policy::git::normalize(&format!("https://{line}")))
            .collect()
    }

    /// The pending repositories the `policy` still holds: not released, not
    /// denied since.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn pending_held(&self, policy: &Policy) -> Vec<GitRepo> {
        self.pending()
            .into_iter()
            .filter(|r| {
                let url = format!("https://{}/{}/{}", r.host, r.owner, r.repo);
                policy.git_verdict(&url) == GitVerdict::Quarantine
            })
            .collect()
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

    /// The data plane's answer to a `/git/…` request, or `None` if `head`
    /// names no git route. The policy's verdict comes first: a repository
    /// that is denied or not yet allowed is refused with a `403` and never
    /// fetched from its host. `origin` is where mirrors come from (`https://`
    /// in production); the repository's names are appended to it.
    #[mvl::partial]
    #[mvl::effect(Fs, Console, Clock)]
    pub fn answer(
        &self,
        origin: &str,
        policy: &Policy,
        head: &RequestHead,
        body: &[u8],
    ) -> Option<Response> {
        let (repo, call) = route(&head.path)?;
        let named = format!("{}/{}/{}", repo.host, repo.owner, repo.repo);
        let right_method = matches!(
            (call, head.method.as_str()),
            (GitCall::Advertise, "GET" | "HEAD") | (GitCall::UploadPack, "POST")
        );
        if !right_method {
            return Some(
                Refusal::method_not_allowed(format!(
                    "sluis: {} is not served for {named}; git fetches with GET info/refs and POST git-upload-pack\n",
                    head.method
                ))
                .into_response(),
            );
        }
        let (event, message) = match policy.git_verdict(&format!("https://{named}")) {
            GitVerdict::Allow { .. } => return Some(self.serve(&repo, call, origin, &named, body)),
            GitVerdict::Deny { reason } => (
                "git-denied",
                format!("sluis: {named} is denied: {reason}\n"),
            ),
            GitVerdict::Quarantine => {
                if let Err(e) = self.note_pending(&repo) {
                    oplog::emit(
                        Level::Error,
                        Layer::Two,
                        "git-error",
                        &[("repo", named.clone()), ("detail", format!("{e:?}"))],
                    );
                }
                (
                    "git-quarantined",
                    format!(
                        "sluis: {named} is held in quarantine and is not fetched; an administrator can release it with `sluis admin allow-git {} --repo {} --reason TEXT` (or allow the whole owner without --repo)\n",
                        repo.owner, repo.repo
                    ),
                )
            }
        };
        oplog::emit_security(
            Level::Warn,
            Layer::Two,
            event,
            &[("repo", named.clone()), ("method", head.method.clone())],
        );
        Some(Refusal::new(Reason::Withheld, message).into_response())
    }

    /// Serve an allowed repository: bring the mirror up to date on the ref
    /// advertisement, and answer a fetch from it.
    #[mvl::partial]
    #[mvl::effect(Fs, Console, Clock)]
    fn serve(
        &self,
        repo: &GitRepo,
        call: GitCall,
        origin: &str,
        named: &str,
        body: &[u8],
    ) -> Response {
        let (result, kind) = match call {
            GitCall::Advertise => (
                self.sync(repo, &format!("{origin}{named}"))
                    .and_then(|()| self.advertise(repo)),
                "advertisement",
            ),
            GitCall::UploadPack if !self.has(repo) => {
                return Refusal::not_found(format!(
                    "sluis: {named} is not mirrored yet; fetch its refs first\n"
                ))
                .into_response();
            }
            GitCall::UploadPack => (self.upload_pack(repo, body), "result"),
        };
        match result {
            Ok(bytes) => {
                oplog::emit(
                    Level::Info,
                    Layer::Two,
                    "git",
                    &[("repo", named.to_string()), ("call", kind.to_string())],
                );
                Response {
                    status: 200,
                    reason: "OK".to_string(),
                    headers: vec![
                        (
                            "Content-Type".to_string(),
                            format!("application/x-git-upload-pack-{kind}"),
                        ),
                        ("Cache-Control".to_string(), "no-cache".to_string()),
                    ],
                    body: bytes,
                }
            }
            Err(e) => {
                oplog::emit(
                    Level::Error,
                    Layer::Two,
                    "git-error",
                    &[("repo", named.to_string()), ("detail", format!("{e:?}"))],
                );
                text(
                    502,
                    "Bad Gateway",
                    &format!("sluis: cannot serve {named} from its mirror\n"),
                )
            }
        }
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

/// The commits a `POST git-upload-pack` body asks for: the object names on
/// its `want` lines (pkt-lines, `0032want <40 hex>…`), each once.
// Partial, not total: the solver cannot show `left` shrinks, though each pass
// takes at least four bytes.
#[mvl::partial]
pub fn wanted_commits(body: &[u8]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut left = body.len();
    while left >= 4 {
        let rest = body
            .get(body.len().saturating_sub(left)..)
            .unwrap_or_default();
        let Some(len) = rest
            .get(..4)
            .and_then(|size| std::str::from_utf8(size).ok())
            .and_then(|hex| usize::from_str_radix(hex, 16).ok())
        else {
            break;
        };
        // `0000` (flush) and `0001` (delim) carry no data.
        let name = rest
            .get(4..len)
            .map(String::from_utf8_lossy)
            .and_then(|line| {
                line.strip_prefix("want ")
                    .and_then(|l| l.split([' ', '\n']).next())
                    .filter(|n| n.len() >= 40 && n.bytes().all(|b| b.is_ascii_hexdigit()))
                    .map(str::to_string)
            });
        if let Some(name) = name
            && !found.contains(&name)
        {
            found.push(name);
        }
        left = left.saturating_sub(len.max(4));
    }
    found
}

/// Whether an answer hands a pack out, so each commit it was asked for is a
/// download: a `200` to a fetch, not to an advertisement.
#[mvl::total]
pub fn hands_out_pack(status: u16, call: GitCall) -> bool {
    status == 200 && call == GitCall::UploadPack
}

/// The package URL of a commit of `repo`, as the SBOM names it
/// (`pkg:github/OWNER/REPO@COMMIT`); another host is named by its
/// `vcs_url`, the way `sluis sbom check` reads it.
#[mvl::total]
pub fn purl(repo: &GitRepo, commit: &str) -> String {
    if repo.host == "github.com" {
        format!("pkg:github/{}/{}@{commit}", repo.owner, repo.repo)
    } else {
        format!(
            "pkg:generic/{}@{commit}?vcs_url=git%2Bhttps://{}/{}/{}@{commit}",
            repo.repo, repo.host, repo.owner, repo.repo
        )
    }
}
