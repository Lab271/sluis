//! Git sources (ADR-0032): which repositories a cargo `git+` dependency may
//! come from. A repository's URL is normalised first, so spelling (case, a
//! trailing `.git` or slash, a `?rev=` or `#commit` suffix) cannot get round
//! the owner allow-list. Only `https://HOST/OWNER/REPO` is a repository: a
//! userinfo, a port, another scheme or a deeper path is not one.

/// A repository by the names the allow-list compares: all lower case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitRepo {
    pub host: String,
    pub owner: String,
    pub repo: String,
}

/// An owner whose repositories are served without a prompt, or one
/// repository of it that an administrator released from quarantine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedGit {
    pub host: String,
    pub owner: String,
    /// `None`: every repository of the owner.
    pub repo: Option<String>,
    pub reason: String,
}

/// An owner, or one repository of it, that is refused whatever the
/// allow-list says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeniedGit {
    pub host: String,
    pub owner: String,
    /// `None`: every repository of the owner.
    pub repo: Option<String>,
    pub reason: String,
}

/// What the policy says of a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitVerdict {
    /// On the owner allow-list: served without a prompt.
    Allow { reason: String },
    /// Denied by name, or not a repository URL this reads.
    Deny { reason: String },
    /// Unknown: held until an administrator releases it.
    Quarantine,
}

/// The repository a git source URL names, normalised; `None` if it is not
/// a plain `https://HOST/OWNER/REPO`.
#[mvl::total]
pub fn normalize(url: &str) -> Option<GitRepo> {
    let url = url.trim();
    let url = url.strip_prefix("git+").unwrap_or(url);
    let rest = url.strip_prefix("https://")?;
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    let mut parts = rest.split('/');
    let host = parts.next().unwrap_or("").to_ascii_lowercase();
    if host.is_empty() || host.contains(['@', ':', ' ']) {
        return None;
    }
    let names: Vec<&str> = parts.filter(|p| !p.is_empty()).collect();
    let [owner, repo] = names.as_slice() else {
        return None;
    };
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    let dotted = |s: &str| s.is_empty() || s.starts_with('.');
    if dotted(owner) || dotted(repo) {
        return None;
    }
    Some(GitRepo {
        host,
        owner: owner.to_ascii_lowercase(),
        repo: repo.to_ascii_lowercase(),
    })
}

/// The verdict for `url` under the allow-list and deny-list. A deny wins
/// over an allow.
#[mvl::total]
pub fn verdict(allowed: &[AllowedGit], denied: &[DeniedGit], url: &str) -> GitVerdict {
    let Some(repo) = normalize(url) else {
        return GitVerdict::Deny {
            reason: "not an https://HOST/OWNER/REPO git URL".to_string(),
        };
    };
    if let Some(d) = denied.iter().find(|d| denies(d, &repo)) {
        return GitVerdict::Deny {
            reason: d.reason.clone(),
        };
    }
    match allowed.iter().find(|a| allows(a, &repo)) {
        Some(a) => GitVerdict::Allow {
            reason: a.reason.clone(),
        },
        None => GitVerdict::Quarantine,
    }
}

#[mvl::total]
fn allows(a: &AllowedGit, repo: &GitRepo) -> bool {
    if a.host != repo.host {
        return false;
    }
    if a.owner != repo.owner {
        return false;
    }
    match &a.repo {
        Some(name) => *name == repo.repo,
        None => true,
    }
}

#[mvl::total]
fn denies(d: &DeniedGit, repo: &GitRepo) -> bool {
    if d.host != repo.host {
        return false;
    }
    if d.owner != repo.owner {
        return false;
    }
    match &d.repo {
        Some(name) => *name == repo.repo,
        None => true,
    }
}
