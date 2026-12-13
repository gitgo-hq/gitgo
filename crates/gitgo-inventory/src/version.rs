//! Version ordering and fix advice for advisory findings.
//!
//! One place for the words every surface uses about a fix: `gitgo check
//! --deps` (CLI), dependency checks, and PR gates.
//!
//! API:
//! - [`compare`]: total order over versions in PEP 440 or `SemVer` shape
//!   (`N!` epoch, dotted numeric core, optional suffix such as `-rc.1`,
//!   `rc1`, `.post2`; `+build` metadata is ignored). `None` when either
//!   side does not parse, so callers can skip the candidate.
//! - [`major`], [`same_major`], and [`is_prerelease`] read versions.
//! - [`fix_advice`] takes the installed version and each advisory's fixed
//!   version (`None` when it has none above the installed one), and returns
//!   a [`FixAdvice`]. Its [`FixAdvice::hint`] gives the text, for example
//!   `fix: upgrade to >=14.2.35; 26 advisories need >=15.5.29 (major upgrade)`.
//!   The caller adds its own unpatched count.

use std::cmp::Ordering;

/// Orders two versions. `None` when either one does not parse.
#[must_use]
pub fn compare(a: &str, b: &str) -> Option<Ordering> {
    let (ea, ca, sa) = split(a)?;
    let (eb, cb, sb) = split(b)?;
    let core = (0..ca.len().max(cb.len()))
        .map(|i| {
            ca.get(i)
                .copied()
                .unwrap_or(0)
                .cmp(&cb.get(i).copied().unwrap_or(0))
        })
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal);
    Some(
        ea.cmp(&eb)
            .then(core)
            .then_with(|| suffix_key(sa).cmp(&suffix_key(sb))),
    )
}

/// The first numeric component of a version (`14` for `14.2.3`).
#[must_use]
pub fn major(version: &str) -> Option<u64> {
    split(version).and_then(|(_, core, _)| core.first().copied())
}

/// Whether a version is a pre-release (`1.0.0-rc.1`, `2.0rc1`, `1.0.0a2`,
/// `1.0.0.dev3`). Post-releases (`2.0.post1`) and Maven release qualifiers
/// (`1.0.0.Final`, `1.0.0.RELEASE`, `1.0.0-GA`) are not.
#[must_use]
pub fn is_prerelease(version: &str) -> bool {
    split(version).is_some_and(|(_, _, suffix)| {
        let key = suffix_key(suffix);
        key.phase < 0 || !key.not_dev
    })
}

/// The fix picture for one installed version.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FixAdvice {
    /// Highest fix in the installed major. Upgrading to it clears every
    /// advisory that has a fix in that major.
    pub same_major: Option<String>,
    /// Advisories whose only fix is in a later major.
    pub cross_major_count: usize,
    /// Highest fix among those later-major fixes.
    pub cross_major: Option<String>,
    /// Advisories with no fix above the installed version.
    pub unfixed_count: usize,
}

fn epoch_major(version: &str) -> Option<(u64, u64)> {
    split(version).and_then(|(epoch, core, _)| core.first().map(|&maj| (epoch, maj)))
}

/// Whether two versions share the same `(epoch, major)` pair. `None` when
/// either version does not parse.
#[must_use]
pub fn same_major(a: &str, b: &str) -> Option<bool> {
    Some(epoch_major(a)? == epoch_major(b)?)
}

/// Sorts each advisory's fixed version into the installed `(epoch, major)` or
/// a later one. Advisories with `None`, an unparseable candidate, or a
/// candidate `<= installed` increment `unfixed_count`. `installed` may be
/// unparseable: then every parseable fix counts as the same major.
#[must_use]
pub fn fix_advice(installed: &str, fixes: &[Option<&str>]) -> FixAdvice {
    let mut advice = FixAdvice::default();
    for entry in fixes {
        let Some(candidate) = entry else {
            advice.unfixed_count += 1;
            continue;
        };
        if split(candidate).is_none()
            || matches!(
                compare(candidate, installed),
                Some(Ordering::Less | Ordering::Equal)
            )
        {
            advice.unfixed_count += 1;
            continue;
        }
        if same_major(installed, candidate).unwrap_or(true) {
            advice.same_major = Some(highest(advice.same_major.take(), candidate));
        } else {
            advice.cross_major_count += 1;
            advice.cross_major = Some(highest(advice.cross_major.take(), candidate));
        }
    }
    advice
}

impl FixAdvice {
    /// The fix text without a leading separator, or `None` when no advisory
    /// has a fix. Says `(major upgrade)` when the only fix is in a later
    /// major, and names the later-major fix for the advisories it covers.
    #[must_use]
    pub fn hint(&self) -> Option<String> {
        match (&self.same_major, &self.cross_major) {
            (Some(same), Some(cross)) => {
                let (count, verb) = if self.cross_major_count == 1 {
                    ("1 advisory".to_owned(), "needs")
                } else {
                    (format!("{} advisories", self.cross_major_count), "need")
                };
                Some(format!(
                    "fix: upgrade to >={same}; {count} {verb} >={cross} (major upgrade)"
                ))
            }
            (Some(same), None) => Some(format!("fix: upgrade to >={same}")),
            (None, Some(cross)) => Some(format!("fix: upgrade to >={cross} (major upgrade)")),
            (None, None) => None,
        }
    }
}

/// The higher of `current` and `candidate`. A parseable version always beats
/// an unparseable one, and an unparseable candidate never replaces a parseable
/// value.
fn highest(current: Option<String>, candidate: &str) -> String {
    let Some(cur) = current else {
        return candidate.to_owned();
    };
    match compare(&cur, candidate) {
        Some(Ordering::Less) => candidate.to_owned(),
        Some(Ordering::Equal | Ordering::Greater) => cur,
        None => {
            if split(&cur).is_none() && split(candidate).is_some() {
                candidate.to_owned()
            } else {
                cur
            }
        }
    }
}

/// Maximum attached numeric digits allowed on a single-integer PEP 440
/// pre/post/dev suffix (e.g. `1a123` is allowed; `98c1234567890...` is rejected).
const MAX_PEP440_ATTACHED_DIGITS: usize = 9;

fn take_leading_digits_capped(s: &str) -> Option<&str> {
    let n = s.bytes().take_while(u8::is_ascii_digit).count();
    (n <= MAX_PEP440_ATTACHED_DIGITS).then_some(&s[n..])
}

fn strip_keyword_ci<'a>(s: &'a str, words: &[&str]) -> Option<&'a str> {
    for &w in words {
        if s.len() >= w.len() && s[..w.len()].eq_ignore_ascii_case(w) {
            return Some(&s[w.len()..]);
        }
    }
    None
}

/// Whether `suffix` attached directly to a single-integer core (no `.`, `-`, or
/// `+` separator) is a valid PEP 440 pre/post/dev marker such as `a1`, `b2`,
/// `rc1`, `dev0`, `post1`, or `a1.dev0` (rejecting bare hex git SHAs like
/// `14b2c3d4e5f6...` or `98c1234567890...`).
fn is_valid_pep440_attached_suffix(suffix: &str) -> bool {
    let mut rest = suffix;
    let mut matched = false;
    if let Some(after) = strip_keyword_ci(
        rest,
        &["alpha", "beta", "preview", "pre", "rc", "a", "b", "c"],
    ) {
        let Some(tail) = take_leading_digits_capped(after) else {
            return false;
        };
        rest = tail;
        matched = true;
    }
    let post_in = if matched {
        rest.strip_prefix(['.', '-', '_']).unwrap_or(rest)
    } else {
        rest
    };
    if let Some(after) = strip_keyword_ci(post_in, &["post", "rev", "r"]) {
        let Some(tail) = take_leading_digits_capped(after) else {
            return false;
        };
        rest = tail;
        matched = true;
    }
    let dev_in = if matched {
        rest.strip_prefix(['.', '-', '_']).unwrap_or(rest)
    } else {
        rest
    };
    if let Some(after) = strip_keyword_ci(dev_in, &["dev"]) {
        let Some(tail) = take_leading_digits_capped(after) else {
            return false;
        };
        rest = tail;
        matched = true;
    }
    matched && rest.is_empty()
}

/// Epoch, numeric core and suffix (build metadata removed).
fn split(v: &str) -> Option<(u64, Vec<u64>, &str)> {
    let v = v.trim();
    if v.is_empty() || v.chars().any(char::is_whitespace) || v.contains(['<', '>', ',', '|', '*']) {
        return None;
    }
    let (epoch, v) = match v.split_once('!') {
        Some((e, rest)) if !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()) => {
            (e.parse().ok()?, rest)
        }
        Some(_) => return None,
        None => (0, v),
    };
    let v = v.strip_prefix(['v', 'V']).unwrap_or(v);
    let body_no_build = v.split('+').next().unwrap_or(v);
    // Reject short/full git SHAs and other >=7-char pure-hex tokens without `.` or `-`.
    if body_no_build.len() >= 7
        && !body_no_build.contains(['.', '-'])
        && body_no_build.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let end = v
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(v.len());
    let raw_core = &v[..end];
    let had_trailing_dot = raw_core.ends_with('.');
    let core = raw_core.trim_end_matches('.');
    if core.is_empty() {
        return None;
    }
    let nums = core
        .split('.')
        .map(|p| p.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    let raw_suffix = &v[end..];
    let suffix = raw_suffix.split('+').next().unwrap_or("");
    // Reject standalone wildcard segments (`1.2.x`, `1.2.X`, `1.x.0`, `1.2.x-rc.1`).
    if had_trailing_dot
        && suffix
            .split(['.', '-'])
            .next()
            .is_some_and(|seg| seg.eq_ignore_ascii_case("x"))
    {
        return None;
    }
    if !core.contains('.')
        && !had_trailing_dot
        && !raw_suffix.is_empty()
        && !raw_suffix.starts_with(['-', '+'])
        && !is_valid_pep440_attached_suffix(suffix)
    {
        return None;
    }
    Some((epoch, nums, suffix))
}

/// One part of a version suffix: numbers sort below words.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Ident {
    Num(u64),
    Word(String),
}

/// Lexicographic suffix key covering `SemVer` 2.0.0 numeric/word pre-releases,
/// PEP 440 `(pre, post, dev)` sub-phases, and Maven release qualifiers.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SuffixKey {
    /// `-5`: standalone `.devN`; `-4`: numeric `SemVer` pre-release (`-0.3.7`);
    /// `-3`: alpha; `-2`: beta; `-1`: rc / other word pre-release;
    /// `0`: final release (`""`, `final`, `release`, `ga`) and `.postN`.
    phase: i8,
    idents: Vec<Ident>,
    post: Option<Vec<Ident>>,
    /// `false` for `.devN` sub-phases so `.devN` sorts before the release it targets.
    not_dev: bool,
    dev: Vec<Ident>,
}

fn is_pep440_phase_word(word: &str) -> bool {
    matches!(
        word,
        "a" | "alpha"
            | "b"
            | "beta"
            | "c"
            | "rc"
            | "pre"
            | "preview"
            | "post"
            | "rev"
            | "r"
            | "dev"
    )
}

fn has_prerelease_token(tokens: &[Ident]) -> bool {
    tokens.iter().any(|t| {
        matches!(
            t,
            Ident::Word(w) if matches!(
                w.as_str(),
                "snapshot"
                    | "dev"
                    | "a"
                    | "alpha"
                    | "b"
                    | "beta"
                    | "c"
                    | "rc"
                    | "cr"
                    | "pre"
                    | "preview"
            )
        )
    })
}

/// Tokenize a version suffix on non-alphanumeric separators. Pure-digit tokens
/// become `Ident::Num`, mixed alphanumeric tokens such as `0a` stay a single
/// `Ident::Word` (per `SemVer` 2.0.0 §11.4.4), and attached PEP 440 phase tokens
/// such as `rc1` or `post2` split into `(Word, Num)`.
fn tokenize_suffix(suffix: &str) -> Vec<Ident> {
    let mut parts = Vec::new();
    for token in suffix.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.is_empty() {
            continue;
        }
        if token.bytes().all(|b| b.is_ascii_digit()) {
            parts.push(
                token
                    .parse::<u64>()
                    .map_or_else(|_| Ident::Word(token.to_ascii_lowercase()), Ident::Num),
            );
            continue;
        }
        let alpha_len = token.bytes().take_while(u8::is_ascii_alphabetic).count();
        if alpha_len > 0
            && alpha_len < token.len()
            && token[alpha_len..].bytes().all(|b| b.is_ascii_digit())
        {
            let word = token[..alpha_len].to_ascii_lowercase();
            if is_pep440_phase_word(&word) {
                let digits = &token[alpha_len..];
                parts.push(Ident::Word(word));
                parts.push(
                    digits
                        .parse::<u64>()
                        .map_or_else(|_| Ident::Word(digits.to_owned()), Ident::Num),
                );
                continue;
            }
        }
        parts.push(Ident::Word(token.to_ascii_lowercase()));
    }
    parts
}

/// Decompose a suffix into its primary phase, optional `.postN` sub-phase, and
/// optional `.devN` sub-phase.
fn suffix_key(suffix: &str) -> SuffixKey {
    let mut parts = tokenize_suffix(suffix);

    let (mut not_dev, mut dev) = (true, Vec::new());
    if let Some(dev_idx) = parts
        .iter()
        .rposition(|p| matches!(p, Ident::Word(w) if w == "dev"))
        && parts[dev_idx + 1..]
            .iter()
            .all(|p| matches!(p, Ident::Num(_)))
    {
        let tail = parts.split_off(dev_idx);
        not_dev = false;
        dev = if tail.len() > 1 {
            tail.into_iter().skip(1).collect()
        } else {
            vec![Ident::Num(0)]
        };
    }

    let mut post = None;
    if let Some(post_idx) = parts
        .iter()
        .rposition(|p| matches!(p, Ident::Word(w) if matches!(w.as_str(), "post" | "rev" | "r")))
        && parts[post_idx + 1..]
            .iter()
            .all(|p| matches!(p, Ident::Num(_)))
    {
        let tail = parts.split_off(post_idx);
        post = Some(if tail.len() > 1 {
            tail.into_iter().skip(1).collect()
        } else {
            vec![Ident::Num(0)]
        });
    }

    if parts.is_empty() {
        let phase = if post.is_none() && !not_dev { -5 } else { 0 };
        return SuffixKey {
            phase,
            idents: Vec::new(),
            post,
            not_dev,
            dev,
        };
    }

    let (phase, canonical) = match &parts[0] {
        Ident::Word(w) => match w.as_str() {
            "final" | "release" | "ga" if !has_prerelease_token(&parts[1..]) => {
                parts.remove(0);
                (0, "")
            }
            "dev" => (-5, "dev"),
            "a" | "alpha" => (-3, "alpha"),
            "b" | "beta" => (-2, "beta"),
            "c" | "rc" | "pre" | "preview" => (-1, "rc"),
            _ => (-1, ""),
        },
        Ident::Num(_) => (-4, ""),
    };
    if !canonical.is_empty() {
        parts[0] = Ident::Word(canonical.to_owned());
    }
    SuffixKey {
        phase,
        idents: parts,
        post,
        not_dev,
        dev,
    }
}

#[cfg(test)]
mod tests {
    use super::{compare, fix_advice, is_prerelease, major, same_major};
    use std::cmp::Ordering::{Equal, Greater, Less};

    #[test]
    fn orders_semver_and_pep440_shapes() {
        assert_eq!(compare("14.2.35", "14.2.3"), Some(Greater));
        assert_eq!(compare("1.10.0", "1.9.9"), Some(Greater));
        assert_eq!(compare("1.2", "1.2.0"), Some(Equal));
        assert_eq!(compare("1.2.0-alpha.1", "1.2.0"), Some(Less));
        assert_eq!(compare("2.0rc1", "2.0"), Some(Less));
        assert_eq!(compare("2.0rc2", "2.0rc1"), Some(Greater));
        assert_eq!(compare("2.0.post1", "2.0"), Some(Greater));
        assert_eq!(compare("1!0.5", "9.9"), Some(Greater));
        assert_eq!(compare("1.0+build5", "1.0"), Some(Equal));
        assert_eq!(compare("not-a-version", "1.0"), None);
    }

    #[test]
    fn reads_major_and_prerelease() {
        assert_eq!(major("14.2.3"), Some(14));
        assert_eq!(major("2.0rc1"), Some(2));
        assert_eq!(major("v3.1"), Some(3));
        assert!(is_prerelease("2.0rc1"));
        assert!(is_prerelease("1.0.0-beta.2"));
        assert!(!is_prerelease("2.0.post1"));
        assert!(!is_prerelease("14.2.35"));
    }

    #[test]
    fn next_hint_uses_installed_major_and_names_major_upgrade() {
        // next@14.2.3: 12 advisories fixed in 14.x (max 14.2.35), 26 need 15.x.
        let mut fixes: Vec<Option<&str>> = vec![Some("14.2.25"); 11];
        fixes.push(Some("14.2.35"));
        fixes.extend(std::iter::repeat_n(Some("15.5.29"), 26));
        fixes.push(None);
        let advice = fix_advice("14.2.3", &fixes);
        assert_eq!(advice.same_major.as_deref(), Some("14.2.35"));
        assert_eq!(advice.cross_major.as_deref(), Some("15.5.29"));
        assert_eq!(advice.cross_major_count, 26);
        assert_eq!(advice.unfixed_count, 1);
        assert_eq!(
            advice.hint().as_deref(),
            Some("fix: upgrade to >=14.2.35; 26 advisories need >=15.5.29 (major upgrade)")
        );
    }

    #[test]
    fn hint_when_only_a_later_major_fixes_it() {
        let advice = fix_advice("1.4.0", &[Some("2.0.1")]);
        assert_eq!(
            advice.hint().as_deref(),
            Some("fix: upgrade to >=2.0.1 (major upgrade)")
        );
        let one = fix_advice("14.2.3", &[Some("14.2.35"), Some("15.5.29")]);
        assert_eq!(
            one.hint().as_deref(),
            Some("fix: upgrade to >=14.2.35; 1 advisory needs >=15.5.29 (major upgrade)")
        );
    }

    #[test]
    fn no_fix_gives_no_hint() {
        assert_eq!(fix_advice("1.0.0", &[None, None]).hint(), None);
        assert_eq!(fix_advice("1.0.0", &[]).hint(), None);
    }

    #[test]
    fn pypi_prerelease_installed_compares_against_release_fix() {
        let advice = fix_advice("2.0rc1", &[Some("2.0")]);
        assert_eq!(advice.same_major.as_deref(), Some("2.0"));
    }

    #[test]
    fn rejects_ranges_whitespace_and_git_shas() {
        for invalid in [
            "1.0.0 || 2.0.0",
            ">=1.0.0",
            "<2.0.0",
            "1.0.0, 2.0.0",
            "1.0.0 2.0.0",
            "14b2c3d4e5f60718293a4b5c6d7e8f9012345678",
            "0123456789abcdef0123456789abcdef01234567",
        ] {
            assert_eq!(compare(invalid, "1.0.0"), None, "must reject: {invalid}");
            assert_eq!(major(invalid), None, "major must reject: {invalid}");
        }
        // Valid single-integer PEP 440 pre/post/dev shapes still parse.
        assert_eq!(compare("1a1", "1b2"), Some(Less));
        assert_eq!(compare("1rc1", "1post1"), Some(Less));
        assert_eq!(compare("1dev0", "1a1"), Some(Less));
    }

    #[test]
    fn orders_pep440_subphases_semver_numeric_prerelease_and_maven_qualifiers() {
        // PEP 440 (pre, post, dev) sub-phases.
        assert_eq!(compare("1.0.0.dev0", "1.0.0a1.dev0"), Some(Less));
        assert_eq!(compare("1.0.0a1.dev0", "1.0.0a1"), Some(Less));
        assert_eq!(compare("1.0.0a1", "1.0.0a1.post1.dev0"), Some(Less));
        assert_eq!(compare("1.0.0a1.post1.dev0", "1.0.0a1.post1"), Some(Less));
        assert_eq!(compare("1.0.0", "1.0.0.post1.dev0"), Some(Less));
        assert_eq!(compare("1.0.0.post1.dev0", "1.0.0.post1"), Some(Less));

        // SemVer 2.0.0 §11.4.4: numeric prerelease < word prerelease.
        assert_eq!(compare("1.0.0-0.3.7", "1.0.0-alpha"), Some(Less));
        assert_eq!(compare("1.0.0-0.3.7", "1.0.0-0.3.8"), Some(Less));
        assert!(is_prerelease("1.0.0-0.3.7"));

        // Maven/Java release qualifiers are phase 0 (not prerelease).
        for rel in ["1.0.0.Final", "1.0.0.RELEASE", "1.0.0-GA"] {
            assert!(!is_prerelease(rel), "{rel} must not be prerelease");
            assert_eq!(compare("1.0.0-rc.1", rel), Some(Less));
            assert_eq!(compare(rel, "1.0.0"), Some(Equal));
            assert_eq!(compare(rel, "1.0.0.post1"), Some(Less));
        }
    }

    #[test]
    fn fix_advice_handles_epochs_downgrades_and_unparseable_candidates() {
        // Epoch bump with same major number is a major upgrade.
        let epoch_bump = fix_advice("1.0.0", &[Some("1!1.0.0")]);
        assert_eq!(epoch_bump.same_major, None);
        assert_eq!(epoch_bump.cross_major.as_deref(), Some("1!1.0.0"));
        assert_eq!(epoch_bump.cross_major_count, 1);
        assert_eq!(
            epoch_bump.hint().as_deref(),
            Some("fix: upgrade to >=1!1.0.0 (major upgrade)")
        );

        // Fix strictly lower than installed (e.g. 14.2.35 when on 15.1.0) counts as unfixed.
        let lower = fix_advice("15.1.0", &[Some("14.2.35")]);
        assert_eq!(lower.same_major, None);
        assert_eq!(lower.cross_major, None);
        assert_eq!(lower.cross_major_count, 0);
        assert_eq!(lower.unfixed_count, 1);
        assert_eq!(lower.hint(), None);

        // Fix equal to installed counts as unfixed.
        let equal = fix_advice("15.1.0", &[Some("15.1.0")]);
        assert_eq!(equal.same_major, None);
        assert_eq!(equal.unfixed_count, 1);
        assert_eq!(equal.hint(), None);

        // Unparseable candidate counts as unfixed and never surfaces as a fix.
        let only_bad = fix_advice("1.0.0", &[Some("not-a-version")]);
        assert_eq!(only_bad.same_major, None);
        assert_eq!(only_bad.unfixed_count, 1);
        assert_eq!(only_bad.hint(), None);

        let unparseable_first = fix_advice("1.0.0", &[Some("not-a-version"), Some("1.2.0")]);
        assert_eq!(unparseable_first.same_major.as_deref(), Some("1.2.0"));
        assert_eq!(unparseable_first.unfixed_count, 1);
        let parseable_first = fix_advice("1.0.0", &[Some("1.2.0"), Some("not-a-version")]);
        assert_eq!(parseable_first.same_major.as_deref(), Some("1.2.0"));
        assert_eq!(parseable_first.unfixed_count, 1);
    }

    #[test]
    fn same_major_wildcards_short_hex_shas_alphanum_prerelease_and_final_snapshot() {
        // Exported `same_major` compares `(epoch, major)`.
        assert_eq!(same_major("14.2.3", "14.9.0"), Some(true));
        assert_eq!(same_major("14.2.3", "15.0.0"), Some(false));
        assert_eq!(same_major("1.0.0", "1!1.0.0"), Some(false));
        assert_eq!(same_major("1!2.0", "1!2.5"), Some(true));
        assert_eq!(same_major("not-a-version", "1.0.0"), None);

        // Wildcards, short/long hex SHAs, and overlong PEP 440 attached digits return `None`.
        for invalid in [
            "*",
            "1.*",
            "1.2.*",
            "1.2.x",
            "1.2.X",
            "1.x.0",
            "1.2.x-rc.1",
            "4a89123",
            "1234567",
            "98c1234567890123456789012345678901234567",
            "1rc1234567890",
        ] {
            assert_eq!(compare(invalid, "1.0.0"), None, "must reject: {invalid}");
            assert_eq!(major(invalid), None, "major must reject: {invalid}");
        }

        // SemVer 2.0.0 §11.4.4: mixed alphanumeric `0a` is a word, sorting above numeric `1`.
        assert_eq!(compare("1.0.0-0a", "1.0.0-1"), Some(Greater));
        assert_eq!(compare("1.0.0-alpha.0a", "1.0.0-alpha.1"), Some(Greater));
        assert_eq!(compare("1.0.0-x.7.z.92", "1.0.0"), Some(Less));

        // Trailing pre-release qualifiers after `Final`/`RELEASE`/`GA` stay pre-release.
        for pre in [
            "1.0.0.Final-SNAPSHOT",
            "1.0.0.RELEASE-rc.1",
            "1.0.0-GA-alpha.1",
            "1.0.0.Final-beta",
            "1.0.0.Final-dev",
        ] {
            assert!(is_prerelease(pre), "{pre} must be prerelease");
            assert_eq!(compare(pre, "1.0.0.Final"), Some(Less), "{pre} < Final");
            assert_eq!(compare(pre, "1.0.0"), Some(Less), "{pre} < 1.0.0");
        }
    }
}
