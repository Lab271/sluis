//! PEP 440 versions and specifiers (E5-S4), for OSV's PyPI ranges and the
//! exclusion list. Ordering follows the PEP, as the reference `packaging`
//! library implements it: epoch, then the release (trailing zeros don't
//! count: `1.0 == 1.0.0`), then pre-release, post-release and development
//! release, then the local label, so that
//! `1.0.dev0 < 1.0a1 < 1.0b2 < 1.0rc1 < 1.0 < 1.0+local < 1.0.post1`.

use std::cmp::Ordering;

/// A part of the ordering key that may sort below or above every value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Bound<T> {
    Below,
    At(T),
    Above,
}

/// A local version label's segment: alphanumeric ones sort below numeric
/// ones, as `packaging` has it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Local {
    Text(String),
    Number(u64),
}

/// A PEP 440 version.
#[derive(Debug, Clone)]
pub struct Version {
    epoch: u64,
    release: Vec<u64>,
    /// `(a = 0, b = 1, rc = 2, number)`.
    pre: Option<(u8, u64)>,
    post: Option<u64>,
    dev: Option<u64>,
    local: Option<Vec<Local>>,
}

impl Version {
    /// A version in any of the spellings PEP 440 normalises (`1.0`, `v1.0`,
    /// `1!2.0`, `1.0a1`, `1.0-alpha.1`, `1.0.post1`, `1.0-1`, `1.0.dev2`,
    /// `1.0+ubuntu.1`), case-insensitive. `None` if it isn't one.
    #[mvl::total]
    pub fn parse(text: &str) -> Option<Version> {
        let lower = text.trim().to_ascii_lowercase();
        let text = lower.strip_prefix('v').unwrap_or(&lower);
        let (public, local) = match text.split_once('+') {
            Some((public, local)) => (public, Some(parse_local(local)?)),
            None => (text, None),
        };
        let (epoch, rest) = match public.split_once('!') {
            Some((epoch, rest)) => (epoch.parse().ok()?, rest),
            None => (0, public),
        };
        let release_end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        let (release_text, mut tail) = rest.split_at(release_end);
        // A trailing `.` belongs to what follows (`1.0.post1`).
        let release_text = release_text.strip_suffix('.').unwrap_or(release_text);
        let release = release_text
            .split('.')
            .map(|n| n.parse().ok())
            .collect::<Option<Vec<u64>>>()?;
        let pre = take_pre(&mut tail);
        let post = take_post(&mut tail);
        let dev = take_number(&mut tail, &["dev"]);
        let tail_ok = tail.trim_start_matches(['.', '-', '_']).is_empty();
        (![tail_ok, !release.is_empty()].contains(&false)).then_some(Version {
            epoch,
            release,
            pre,
            post: post.flatten(),
            dev: dev.flatten(),
            local,
        })
    }

    /// The release with trailing zeros removed: `1.0.0` and `1` are one.
    #[mvl::total]
    fn release_key(&self) -> &[u64] {
        let end = self
            .release
            .iter()
            .rposition(|n| *n != 0)
            .map_or(0, |i| i.saturating_add(1));
        self.release.get(..end).unwrap_or(&[])
    }

    /// The order key, as `packaging` builds it.
    #[mvl::total]
    #[allow(clippy::type_complexity)]
    fn key(
        &self,
    ) -> (
        u64,
        &[u64],
        Bound<(u8, u64)>,
        Bound<u64>,
        Bound<u64>,
        Option<&[Local]>,
    ) {
        // A development release of a final release sorts before its
        // pre-releases (`1.0.dev0 < 1.0a1`).
        let pre = match (self.pre, self.post, self.dev) {
            (None, None, Some(_)) => Bound::Below,
            (None, _, _) => Bound::Above,
            (Some(pre), _, _) => Bound::At(pre),
        };
        let post = self.post.map_or(Bound::Below, Bound::At);
        let dev = self.dev.map_or(Bound::Above, Bound::At);
        (
            self.epoch,
            self.release_key(),
            pre,
            post,
            dev,
            self.local.as_deref(),
        )
    }

    /// Whether this is a pre-release or a development release.
    #[mvl::total]
    pub fn is_prerelease(&self) -> bool {
        self.pre.is_some() || self.dev.is_some()
    }

    /// Without its local label: what `==` and the other comparisons match
    /// against when the specifier has none.
    #[mvl::total]
    fn public(&self) -> Version {
        Version {
            local: None,
            ..self.clone()
        }
    }
}

impl PartialEq for Version {
    #[mvl::total]
    fn eq(&self, other: &Version) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Version {}

impl Ord for Version {
    #[mvl::total]
    fn cmp(&self, other: &Version) -> Ordering {
        self.key().cmp(&other.key())
    }
}

impl PartialOrd for Version {
    #[mvl::total]
    fn partial_cmp(&self, other: &Version) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The pre-release at the start of `tail` (`a1`, `.beta.2`, `-rc3`, `c`),
/// consumed from it.
#[mvl::total]
fn take_pre(tail: &mut &str) -> Option<(u8, u64)> {
    let spellings: [(&str, u8); 8] = [
        ("alpha", 0),
        ("a", 0),
        ("beta", 1),
        ("b", 1),
        ("preview", 2),
        ("pre", 2),
        ("rc", 2),
        ("c", 2),
    ];
    let rest = tail.trim_start_matches(['.', '-', '_']);
    let (word, rank) = spellings.iter().find(|(w, _)| rest.starts_with(*w))?;
    let mut after = rest.get(word.len()..).unwrap_or("");
    let number = take_digits(&mut after).unwrap_or(0);
    *tail = after;
    Some((*rank, number))
}

/// The post-release at the start of `tail` (`.post1`, `-r2`, `rev3`, or an
/// implicit `-1`), consumed from it.
#[mvl::total]
fn take_post(tail: &mut &str) -> Option<Option<u64>> {
    if let Some(implicit) = tail.strip_prefix('-') {
        if implicit.starts_with(|c: char| c.is_ascii_digit()) {
            let mut after = implicit;
            let number = take_digits(&mut after);
            *tail = after;
            return Some(number);
        }
    }
    take_number(tail, &["post", "rev", "r"])
}

/// One of `words`, after an optional separator, and its optional number
/// (0 if absent), consumed from `tail`. `None` if `tail` doesn't start with
/// one.
#[mvl::total]
fn take_number(tail: &mut &str, words: &[&str]) -> Option<Option<u64>> {
    let rest = tail.trim_start_matches(['.', '-', '_']);
    let word = words.iter().find(|w| rest.starts_with(**w))?;
    let mut after = rest.get(word.len()..).unwrap_or("");
    let number = take_digits(&mut after).unwrap_or(0);
    *tail = after;
    Some(Some(number))
}

/// A number after an optional separator, consumed from `text`.
#[mvl::total]
fn take_digits(text: &mut &str) -> Option<u64> {
    let rest = text.trim_start_matches(['.', '-', '_']);
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    let number = rest.get(..end)?.parse().ok()?;
    *text = rest.get(end..).unwrap_or("");
    Some(number)
}

#[mvl::total]
fn parse_local(text: &str) -> Option<Vec<Local>> {
    let segments: Vec<Local> = text
        .split(['.', '-', '_'])
        .map(|s| match s.parse() {
            Ok(n) => Local::Number(n),
            Err(_) => Local::Text(s.to_string()),
        })
        .collect();
    let valid = text
        .split(['.', '-', '_'])
        .all(|s| ![!s.is_empty(), s.chars().all(|c| c.is_ascii_alphanumeric())].contains(&false));
    valid.then_some(segments)
}

/// Whether `version` satisfies a PEP 440 specifier set (`>=1.0, <2.0`,
/// `~=1.4.2`, `==1.0.*`, `!=1.3`, `===1.0`). `None` if the specifier or the
/// version can't be read. Pre-releases are matched like any version: for an
/// exclusion, matching more is the safe side.
#[mvl::total]
pub fn specifier_matches(specifiers: &str, version: &str) -> Option<bool> {
    let candidate = Version::parse(version);
    let mut all = true;
    for clause in specifiers.split(',') {
        all &= clause_matches(clause.trim(), version, candidate.as_ref())?;
    }
    Some(all)
}

/// Whether a specifier set is one [`specifier_matches`] can read.
#[mvl::total]
pub fn specifier_readable(specifiers: &str) -> bool {
    specifiers
        .split(',')
        .all(|clause| clause_matches(clause.trim(), "0", Version::parse("0").as_ref()).is_some())
}

/// One clause against the version (its text, for `===`).
#[mvl::total]
fn clause_matches(clause: &str, text: &str, version: Option<&Version>) -> Option<bool> {
    let operators = ["===", "~=", "==", "!=", "<=", ">=", "<", ">"];
    let op = operators.iter().find(|op| clause.starts_with(**op))?;
    let operand = clause.get(op.len()..)?.trim();
    if *op == "===" {
        return (!operand.is_empty()).then(|| operand == text.trim());
    }
    if let Some(prefix) = operand.strip_suffix(".*") {
        let prefix = Version::parse(prefix)?;
        let matched = version.map(|v| has_prefix(v, &prefix))?;
        return match *op {
            "==" => Some(matched),
            "!=" => Some(!matched),
            _ => None,
        };
    }
    let bound = Version::parse(operand)?;
    let version = version?;
    // A specifier without a local label compares public versions.
    let version = match bound.local {
        Some(_) => version.clone(),
        None => version.public(),
    };
    Some(match *op {
        "==" => version == bound,
        "!=" => version != bound,
        "<=" => version <= bound,
        ">=" => version >= bound,
        "<" => version < bound,
        ">" => version > bound,
        "~=" => compatible(&version, &bound)?,
        _ => return None,
    })
}

/// `~=X.Y.Z`: `>= X.Y.Z` and `== X.Y.*`. Needs at least two release parts.
#[mvl::total]
fn compatible(version: &Version, bound: &Version) -> Option<bool> {
    let keep = bound.release.len().checked_sub(1).filter(|n| *n >= 1)?;
    let prefix = Version {
        epoch: bound.epoch,
        release: bound.release.get(..keep)?.to_vec(),
        pre: None,
        post: None,
        dev: None,
        local: None,
    };
    Some(![version >= bound, has_prefix(version, &prefix)].contains(&false))
}

/// Whether `version`'s release starts with `prefix`'s (`==1.4.*`), in the
/// same epoch, missing parts of `version` counting as zero.
#[mvl::total]
fn has_prefix(version: &Version, prefix: &Version) -> bool {
    let own = |i: usize| version.release.get(i).copied().unwrap_or(0);
    let same_release = prefix
        .release
        .iter()
        .enumerate()
        .all(|(i, part)| own(i) == *part);
    ![version.epoch == prefix.epoch, same_release].contains(&false)
}
