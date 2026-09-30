//! Container image references without a digest (E4-S11; spec 001, Req 10):
//! `FROM` in Dockerfiles and Containerfiles, `image:` in compose files and
//! Kubernetes manifests. A tag can be moved to other bytes at any time; only
//! `@sha256:` pins an image. They are reported, not failed: images come
//! through sluis only from E13.

use std::fs;
use std::path::{Path, PathBuf};

/// How many directory levels below a root are searched.
const MAX_DEPTH: usize = 8;

/// Directories that hold other people's files, or none of ours.
const SKIPPED: [&str; 3] = ["node_modules", "target", ".git"];

/// One image reference that isn't pinned by digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    pub file: PathBuf,
    /// 1-based.
    pub line: usize,
    pub image: String,
}

/// What kind of file a name is, for image references.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Dockerfile,
    /// A compose file, or a YAML file that may be a Kubernetes manifest.
    Yaml,
}

#[mvl::total]
fn kind_of(name: &str) -> Option<Kind> {
    let lower = name.to_ascii_lowercase();
    let dockerfile = [
        lower == "dockerfile",
        lower == "containerfile",
        lower.starts_with("dockerfile."),
        lower.ends_with(".dockerfile"),
    ];
    if dockerfile.contains(&true) {
        return Some(Kind::Dockerfile);
    }
    [lower.ends_with(".yaml"), lower.ends_with(".yml")]
        .contains(&true)
        .then_some(Kind::Yaml)
}

/// Every image reference without a digest at or under `roots`, sorted.
#[mvl::partial]
pub fn scan(roots: &[PathBuf]) -> Vec<ImageRef> {
    let mut found = Vec::new();
    for root in roots {
        let mut level = vec![root.clone()];
        for _ in 0..=MAX_DEPTH {
            let mut next = Vec::new();
            for dir in &level {
                let Ok(entries) = fs::read_dir(dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
                    match (is_dir, kind_of(&name)) {
                        (true, _) if !SKIPPED.contains(&name.as_str()) => next.push(entry.path()),
                        (false, Some(kind)) => found.extend(in_file(&entry.path(), kind)),
                        _ => {}
                    }
                }
            }
            level = next;
        }
    }
    found.sort_by(|a, b| (&a.file, a.line).cmp(&(&b.file, b.line)));
    found
}

#[mvl::partial]
fn in_file(path: &Path, kind: Kind) -> Vec<ImageRef> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let found = match kind {
        Kind::Dockerfile => dockerfile(&text),
        Kind::Yaml => yaml(&text),
    };
    found
        .into_iter()
        .map(|(line, image)| ImageRef {
            file: path.to_path_buf(),
            line,
            image,
        })
        .collect()
}

/// `(line, image)` for every `FROM` without a digest: not `scratch`, not a
/// build argument, not an earlier stage.
#[mvl::total]
pub fn dockerfile(text: &str) -> Vec<(usize, String)> {
    let mut stages: Vec<String> = Vec::new();
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let mut words = line.split_whitespace();
        if !words.next().is_some_and(|w| w.eq_ignore_ascii_case("FROM")) {
            continue;
        }
        let rest: Vec<&str> = words.filter(|w| !w.starts_with("--")).collect();
        let Some(image) = rest.first().map(|s| s.to_string()) else {
            continue;
        };
        if let (Some(as_), Some(stage)) = (rest.get(1), rest.get(2)) {
            if as_.eq_ignore_ascii_case("AS") {
                stages.push(stage.to_ascii_lowercase());
            }
        }
        let known = [
            image.eq_ignore_ascii_case("scratch"),
            image.contains('$'),
            stages.iter().any(|s| *s == image.to_ascii_lowercase()),
            image.contains("@sha256:"),
        ];
        if !known.contains(&true) {
            found.push((index.saturating_add(1), image));
        }
    }
    found
}

/// `(line, image)` for every `image:` without a digest, in a compose file or
/// a Kubernetes manifest. A templated value (`${…}`, `{{ … }}`) can't be
/// judged and is left out.
#[mvl::total]
pub fn yaml(text: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let content = line.trim_start().trim_start_matches("- ").trim_start();
        let Some(value) = content.strip_prefix("image:") else {
            continue;
        };
        let value = value
            .split(" #")
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches(['"', '\'']);
        let unknown = [
            value.is_empty(),
            value.contains('$'),
            value.contains("{{"),
            value.contains("@sha256:"),
        ];
        if !unknown.contains(&true) {
            found.push((index.saturating_add(1), value.to_string()));
        }
    }
    found
}
