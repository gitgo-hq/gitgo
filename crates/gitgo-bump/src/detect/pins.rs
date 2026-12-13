//! API versions pinned in TypeScript, JavaScript and Python code.
//!
//! * Stripe: a quoted `YYYY-MM-DD` or `YYYY-MM-DD.name` on a line that sets
//!   `apiVersion`, `api_version`, `stripe_version`, `stripeVersion` or the
//!   `Stripe-Version` header.
//! * Shopify: `ApiVersion.October24` (and every other month, and
//!   `ApiVersion.Unstable`), or a quoted `YYYY-MM` / `unstable` on a line
//!   that sets `apiVersion`, `api_version`, `version` or opens a
//!   `Session(`.
//!
//! A file counts only for a vendor it names (case-insensitive), and comment
//! lines are skipped. The two date shapes cannot be confused: Stripe
//! versions have a day, Shopify versions do not.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use super::{FileChange, NullApiVersion, PinChange};
use crate::vendor::{Ecosystem, Vendor};

/// One pinned API version in a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Pin {
    pub vendor: Vendor,
    /// `2024-06-20`, `2024-09-30.acacia`, `2024-10`, `unstable`.
    pub value: String,
    /// One-based.
    pub line: u32,
}

/// Compared with the line in lower case, so constants count too:
/// dj-stripe's `DEFAULT_STRIPE_API_VERSION = "2020-08-27"`, Django's
/// `STRIPE_API_VERSION`, `StripeApiVersion`.
const STRIPE_KEYS: [&str; 5] = [
    "apiversion",
    "api_version",
    "api-version",
    "stripe_version",
    "stripe-version",
];
const SHOPIFY_KEYS: [&str; 4] = ["apiVersion", "api_version", "version", "Session("];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Longest release name after the date. Stripe's are short words (`acacia`,
/// `basil`); a longer run is not a version, and would only bloat the check
/// run and comment that quote it.
const MAX_RELEASE_NAME: usize = 32;

/// `2024-06-20` or `2024-09-30.acacia`.
pub(crate) fn is_stripe_version(s: &str) -> bool {
    let (date, name) = s.split_once('.').unwrap_or((s, ""));
    if name.len() > MAX_RELEASE_NAME {
        return false;
    }
    let b = date.as_bytes();
    let valid_date = b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit);
    valid_date
        && ((name.is_empty() && !s.ends_with('.'))
            || (!name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase())))
}

/// `2024-10` or `unstable`.
pub(crate) fn is_shopify_version(s: &str) -> bool {
    if s == "unstable" {
        return true;
    }
    matches!(s.split_once('-'), Some((y, m)) if y.len() == 4 && m.len() == 2 && digits(y) && digits(m))
}

/// `October24` to `2024-10`, `Unstable` to `unstable`.
pub(crate) fn shopify_enum_member(member: &str) -> Option<String> {
    if member == "Unstable" {
        return Some("unstable".to_owned());
    }
    if !member.is_ascii() {
        return None;
    }
    let (month, year) = member.split_at(member.len().checked_sub(2)?);
    let number = MONTHS.iter().position(|m| *m == month)? + 1;
    digits(year).then(|| format!("20{year}-{number:02}"))
}

fn quoted(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(start) = rest.find(['"', '\'', '`']) {
        let quote = &rest[start..=start];
        let after = &rest[start + 1..];
        let Some(end) = after.find(quote) else { break };
        out.push(&after[..end]);
        rest = &after[end + 1..];
    }
    out
}

fn is_comment(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("//") || t.starts_with('#') || t.starts_with("/*") || t.starts_with('*')
}

/// Zero-allocation ASCII case-insensitive substring check (`needle` is lowercase ASCII).
fn contains_ascii_ci(haystack: &str, needle: &[u8]) -> bool {
    let bytes = haystack.as_bytes();
    let Some(&first) = needle.first() else {
        return true;
    };
    if bytes.len() < needle.len() {
        return false;
    }
    let first_upper = first.to_ascii_uppercase();
    bytes
        .windows(needle.len())
        .any(|w| (w[0] == first || w[0] == first_upper) && w.eq_ignore_ascii_case(needle))
}

/// Every pinned API version in a code file.
pub fn pins_in(text: &str) -> Vec<Pin> {
    let stripe = contains_ascii_ci(text, b"stripe");
    let shopify = contains_ascii_ci(text, b"shopify");
    let mut out = Vec::new();
    if !(stripe || shopify) {
        return out;
    }
    for (index, line) in text.lines().enumerate() {
        if is_comment(line) {
            continue;
        }
        let Ok(line_no) = u32::try_from(index + 1) else {
            break;
        };
        let mut push = |vendor, value: String| {
            out.push(Pin {
                vendor,
                value,
                line: line_no,
            });
        };
        if stripe
            && (STRIPE_KEYS
                .iter()
                .any(|k| contains_ascii_ci(line, k.as_bytes()))
                || contains_ascii_ci(line, b"stripeversion"))
        {
            for s in quoted(line).into_iter().filter(|s| is_stripe_version(s)) {
                push(Vendor::Stripe, s.to_owned());
            }
        }
        if shopify {
            let mut rest = line;
            while let Some(at) = rest.find("ApiVersion.") {
                let tail = &rest[at + "ApiVersion.".len()..];
                let end = tail
                    .find(|c: char| !c.is_ascii_alphanumeric())
                    .unwrap_or(tail.len());
                if let Some(v) = shopify_enum_member(&tail[..end]) {
                    push(Vendor::Shopify, v);
                }
                rest = &tail[end..];
            }
            if SHOPIFY_KEYS.iter().any(|k| line.contains(k)) {
                for s in quoted(line).into_iter().filter(|s| is_shopify_version(s)) {
                    push(Vendor::Shopify, s.to_owned());
                }
            }
        }
    }
    out
}

/// Strip `//` line comments, `/* ... */` block comments (carrying state across
/// lines), and quoted string/template literals from `line` so comments and
/// string literals never masquerade as `apiVersion: null` assignments.
fn strip_code_comments_and_strings(line: &str, in_block_comment: &mut bool) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if *in_block_comment {
            if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                *in_block_comment = false;
                out.push(' ');
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            break;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            *in_block_comment = true;
            out.push(' ');
            i += 2;
            continue;
        }
        if matches!(b, b'"' | b'\'' | b'`') {
            let quote = b;
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    out
}

/// First non-modifier keyword on a comment-stripped JS/TS line.
fn leading_decl_keyword(clean: &str) -> Option<(&str, &str)> {
    let mut rest = clean.trim_start();
    loop {
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        if end == 0 {
            return None;
        }
        let word = &rest[..end];
        let after = rest[end..].trim_start();
        if matches!(
            word,
            "export"
                | "default"
                | "declare"
                | "async"
                | "public"
                | "private"
                | "protected"
                | "readonly"
                | "abstract"
                | "static"
        ) {
            rest = after;
            continue;
        }
        return Some((word, after));
    }
}

fn is_type_or_interface_decl(clean: &str) -> bool {
    let Some((kw, after)) = leading_decl_keyword(clean) else {
        return false;
    };
    let next_is_ident = after
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$');
    match kw {
        "interface" | "type" => next_is_ident,
        _ => false,
    }
}

fn is_function_decl(clean: &str) -> bool {
    let Some((kw, after)) = leading_decl_keyword(clean) else {
        return false;
    };
    kw == "function"
        && after
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, '_' | '$' | '*' | '('))
}

/// Whether the byte index `pos` sits inside `(...)` before an arrow `=>` on the
/// same line (e.g. `const initStripe = (apiVersion = null) => ...`).
fn is_inside_arrow_params(line: &str, pos: usize) -> bool {
    let Some(arrow_rel) = line[pos..].find("=>") else {
        return false;
    };
    let before_arrow = &line[..pos + arrow_rel];
    let mut depth = 0i32;
    let mut in_parens_at_pos = false;
    for (idx, b) in before_arrow.bytes().enumerate() {
        if idx == pos {
            in_parens_at_pos = depth > 0;
        }
        match b {
            b'(' => depth += 1,
            b')' => depth = (depth - 1).max(0),
            _ => {}
        }
    }
    in_parens_at_pos
}

/// Whether `line` (already stripped of comments and string literals) sets a
/// Stripe API version key (`apiVersion`, `api_version`, `stripeVersion`,
/// `stripe_version`) to `null` (including TypeScript casts such as `null as any`
/// or `(null as unknown as Stripe.LatestApiVersion)`).
fn line_sets_null_stripe_api_version(line: &str) -> bool {
    const KEYS: [&str; 4] = [
        "apiversion",
        "api_version",
        "stripeversion",
        "stripe_version",
    ];
    let bytes = line.as_bytes();
    for key in KEYS {
        let kb = key.as_bytes();
        if bytes.len() < kb.len() {
            continue;
        }
        for start in 0..=bytes.len() - kb.len() {
            let before_ok = start == 0
                || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
            if !before_ok || !bytes[start..start + kb.len()].eq_ignore_ascii_case(kb) {
                continue;
            }
            let after_idx = start + kb.len();
            if bytes
                .get(after_idx)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                continue;
            }
            let rest = line[after_idx..].trim_start();
            let value = if let Some(after_colon) = rest.strip_prefix(':') {
                after_colon
            } else if let Some(after_eq) = rest.strip_prefix('=') {
                // Reject comparisons (`==`, `===`), arrow syntax (`=>`), and
                // arrow-function default parameters like `(apiVersion = null) =>`.
                if after_eq.starts_with('=')
                    || after_eq.starts_with('>')
                    || is_inside_arrow_params(line, start)
                {
                    continue;
                }
                after_eq
            } else {
                continue;
            };
            let trimmed = value.trim_start().trim_start_matches('(').trim_start();
            let Some(after_null) = trimmed.strip_prefix("null") else {
                continue;
            };
            if after_null
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'$')
            {
                continue;
            }
            let tail = after_null.trim_start();
            let is_valid_tail = tail.is_empty()
                || tail.starts_with([',', '}', ';', ')'])
                || tail
                    .strip_prefix("as")
                    .is_some_and(|t| t.starts_with(char::is_whitespace));
            if is_valid_tail {
                return true;
            }
        }
    }
    false
}

/// One-based line numbers in `text` that explicitly set Stripe `apiVersion` to
/// `null` (or `null as any`), causing wire requests to fall back to the Stripe
/// account default while SDK types still follow the installed SDK.
pub fn null_api_version_lines(text: &str) -> Vec<u32> {
    if !contains_ascii_ci(text, b"stripe") {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut in_block_comment = false;
    let mut type_brace_depth = 0usize;
    for (index, line) in text.lines().enumerate() {
        let Ok(line_no) = u32::try_from(index + 1) else {
            break;
        };
        if !in_block_comment && line.trim_start().starts_with('#') {
            continue;
        }
        let clean = strip_code_comments_and_strings(line, &mut in_block_comment);
        let opens = clean.bytes().filter(|&b| b == b'{').count();
        let closes = clean.bytes().filter(|&b| b == b'}').count();
        if type_brace_depth > 0 {
            type_brace_depth = type_brace_depth
                .saturating_add(opens)
                .saturating_sub(closes);
            continue;
        }
        if is_type_or_interface_decl(&clean) {
            type_brace_depth = opens.saturating_sub(closes);
            continue;
        }
        if is_function_decl(&clean) {
            continue;
        }
        if line_sets_null_stripe_api_version(&clean) {
            out.push(line_no);
        }
    }
    out
}

/// Head-side `apiVersion: null` / `null as any` overrides across changed code files,
/// comparing `base` vs `head` to mark whether each override was newly introduced.
pub(super) fn null_overrides(files: &[&FileChange]) -> Vec<NullApiVersion> {
    let mut out = Vec::new();
    for file in files {
        let Some(head) = file.head.as_deref() else {
            continue;
        };
        let head_lines = null_api_version_lines(head);
        if head_lines.is_empty() {
            continue;
        }
        let base_lines = file
            .base
            .as_deref()
            .map(null_api_version_lines)
            .unwrap_or_default();
        let increased = head_lines.len() > base_lines.len();
        let mut base_texts: BTreeMap<&str, usize> = BTreeMap::new();
        if increased && let Some(base) = file.base.as_deref() {
            let base_all: Vec<&str> = base.lines().collect();
            for line_no in &base_lines {
                if let Some(raw) = base_all.get(line_no.saturating_sub(1) as usize) {
                    *base_texts.entry(raw.trim()).or_default() += 1;
                }
            }
        }
        let head_all: Vec<&str> = head.lines().collect();
        let ecosystem = Ecosystem::of_code(&file.path);
        for line in head_lines {
            let introduced = if increased {
                let text = head_all
                    .get(line.saturating_sub(1) as usize)
                    .map_or("", |s| s.trim());
                if let Some(rem) = base_texts.get_mut(text)
                    && *rem > 0
                {
                    *rem -= 1;
                    false
                } else {
                    true
                }
            } else {
                false
            };
            out.push(NullApiVersion {
                vendor: Vendor::Stripe,
                ecosystem,
                path: file.path.clone(),
                line,
                introduced,
            });
        }
    }
    out.sort_by(|a, b| (&a.path, a.line).cmp(&(&b.path, b.line)));
    out
}

/// Pin changes across the pull request's code files, per vendor and
/// ecosystem. Values are compared as sets over all files, so a pin moved
/// to another file is no change. A pin removed where the file stays counts
/// (requests fall back to the SDK's default); pins only added, or only
/// removed with their files, do not.
pub(super) fn changes(files: &[&FileChange]) -> Vec<PinChange> {
    // (vendor, ecosystem) -> pins with their file, and whether the file
    // was deleted.
    type Side<'a> = BTreeMap<(Vendor, Ecosystem), Vec<(Pin, &'a str, bool)>>;
    let mut base: Side<'_> = BTreeMap::new();
    let mut head: Side<'_> = BTreeMap::new();
    for file in files {
        let ecosystem = Ecosystem::of_code(&file.path);
        let deleted = file.head.is_none();
        for (side, text) in [(&mut base, &file.base), (&mut head, &file.head)] {
            for pin in text.as_deref().map(pins_in).unwrap_or_default() {
                side.entry((pin.vendor, ecosystem)).or_default().push((
                    pin,
                    file.path.as_str(),
                    deleted,
                ));
            }
        }
    }
    let keys: BTreeSet<(Vendor, Ecosystem)> = base.keys().chain(head.keys()).copied().collect();
    let mut out = Vec::new();
    for key in keys {
        let mut old = base.remove(&key).unwrap_or_default();
        let mut new = head.remove(&key).unwrap_or_default();
        old.sort_by(|a, b| (a.1, a.0.line, &a.0.value).cmp(&(b.1, b.0.line, &b.0.value)));
        new.sort_by(|a, b| (a.1, a.0.line, &a.0.value).cmp(&(b.1, b.0.line, &b.0.value)));
        let values = |pins: &[(Pin, &str, bool)]| -> BTreeSet<String> {
            pins.iter().map(|(p, _, _)| p.value.clone()).collect()
        };
        let (from, to) = (values(&old), values(&new));
        if from == to || from.is_empty() {
            continue;
        }
        if to.is_empty() && old.iter().all(|(_, _, deleted)| *deleted) {
            continue;
        }
        let place = new
            .iter()
            .find(|(p, _, _)| !from.contains(&p.value))
            .or_else(|| old.iter().find(|(p, _, _)| !to.contains(&p.value)));
        let Some((pin, path, _)) = place else {
            continue;
        };
        let matching_new: Vec<&str> = new
            .iter()
            .filter(|(p, _, _)| !from.contains(&p.value))
            .map(|(_, p, _)| *p)
            .collect();
        let extra_paths: Vec<&str> = if matching_new.is_empty() {
            old.iter()
                .filter(|(p, _, _)| !to.contains(&p.value))
                .map(|(_, p, _)| *p)
                .collect()
        } else {
            matching_new
        };
        let mut also_in: Vec<String> = extra_paths
            .into_iter()
            .filter(|other| *other != *path)
            .map(str::to_owned)
            .collect();
        also_in.sort();
        also_in.dedup();
        out.push(PinChange {
            vendor: key.0,
            ecosystem: key.1,
            path: (*path).to_owned(),
            line: Some(pin.line),
            from: from.into_iter().collect(),
            to: to.into_iter().collect(),
            also_in,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;

    use super::*;

    fn values(text: &str) -> Vec<(Vendor, String, u32)> {
        pins_in(text)
            .into_iter()
            .map(|p| (p.vendor, p.value, p.line))
            .collect()
    }

    /// W2-L8: a release name is a short word; a quoted date followed by a
    /// long run of letters is not a version and never reaches a report.
    #[test]
    fn release_names_are_capped() {
        assert!(is_stripe_version("2024-09-30.acacia"));
        assert!(is_stripe_version(&format!("2024-09-30.{}", "a".repeat(32))));
        assert!(!is_stripe_version(&format!(
            "2024-09-30.{}",
            "a".repeat(33)
        )));
        let long = format!(
            "const stripe = new Stripe(key, {{ apiVersion: '2024-09-30.{}' }});\n",
            "a".repeat(100_000)
        );
        let long_vals = values(&long);
        assert!(long_vals.is_empty(), "{long_vals:?}");
    }

    #[test]
    fn stripe_pins() {
        let ts = "import Stripe from 'stripe';\nconst stripe = new Stripe(key, {\n  apiVersion: '2024-06-20',\n});\n// apiVersion: '2023-10-16'\n";
        assert_eq!(values(ts), vec![(Vendor::Stripe, "2024-06-20".into(), 3)]);
        let py = "import stripe\nstripe.api_version = \"2024-09-30.acacia\"\nclient = stripe.StripeClient(key, stripe_version='2024-10-28.acacia')\n";
        assert_eq!(
            values(py),
            vec![
                (Vendor::Stripe, "2024-09-30.acacia".into(), 2),
                (Vendor::Stripe, "2024-10-28.acacia".into(), 3)
            ]
        );
        // A Kubernetes manifest built in TypeScript is not a Stripe pin.
        assert_eq!(values("const m = { apiVersion: 'v1' };"), []);
        assert_eq!(
            values("// stripe\nconst x = { apiVersion: '2024-06-20' };").len(),
            1
        );
        assert_eq!(values("const x = { apiVersion: '2024-06-20' };"), []);
        // dj-stripe (djstripe/settings.py, f7eb91f): a settings constant in
        // upper case, passed to `stripe.api_version` elsewhere.
        let settings = "import stripe\n\nclass DjstripeSettings:\n    DEFAULT_STRIPE_API_VERSION = \"2026-05-27.dahlia\"\n";
        assert_eq!(
            values(settings),
            vec![(Vendor::Stripe, "2026-05-27.dahlia".into(), 4)]
        );
        assert_eq!(
            values("# stripe\nSTRIPE_API_VERSION = os.getenv('X', '2024-06-20')\n").len(),
            1
        );
    }

    #[test]
    fn shopify_pins() {
        let ts = "import {shopifyApi, ApiVersion} from '@shopify/shopify-api';\nconst shopify = shopifyApi({apiVersion: ApiVersion.October24});\nconst rest = {apiVersion: '2025-01'};\n";
        assert_eq!(
            values(ts),
            vec![
                (Vendor::Shopify, "2024-10".into(), 2),
                (Vendor::Shopify, "2025-01".into(), 3)
            ]
        );
        let py = "import shopify\nsession = shopify.Session(shop, '2024-07', token)\n";
        assert_eq!(values(py), vec![(Vendor::Shopify, "2024-07".into(), 2)]);
        assert_eq!(shopify_enum_member("January25"), Some("2025-01".into()));
        assert_eq!(shopify_enum_member("Unstable"), Some("unstable".into()));
        assert_eq!(shopify_enum_member("Octobr24"), None);
        assert_eq!(shopify_enum_member("X"), None);
    }

    #[test]
    fn version_shapes() {
        assert!(is_stripe_version("2024-06-20"));
        assert!(is_stripe_version("2024-09-30.acacia"));
        assert!(!is_stripe_version("2024-09-30."));
        assert!(!is_stripe_version("2024-10"));
        assert!(!is_stripe_version("2024-09-30.Acacia"));
        assert!(is_shopify_version("2024-10"));
        assert!(!is_shopify_version("2024-10-01"));
    }

    #[test]
    fn changed_pins_only() {
        let file = |path: &str, base: Option<&str>, head: Option<&str>| FileChange {
            path: path.into(),
            base: base.map(Into::into),
            head: head.map(Into::into),
        };
        let pin = |v: &str| format!("// stripe\nconst a = {{apiVersion: '{v}'}};\n");
        let changed = file(
            "src/stripe.ts",
            Some("// stripe\nconst a = {apiVersion: '2023-10-16'};\n"),
            Some("// stripe\n\nconst a = {apiVersion: '2024-06-20'};\n"),
        );
        assert_eq!(
            changes(&[&changed]),
            vec![PinChange {
                vendor: Vendor::Stripe,
                ecosystem: Ecosystem::Npm,
                path: "src/stripe.ts".into(),
                line: Some(3),
                from: vec!["2023-10-16".into()],
                to: vec!["2024-06-20".into()],
                also_in: Vec::new(),
            }]
        );
        // Moved within a file, or to another file: no change.
        let old = pin("2024-06-20");
        let within = file("a.ts", Some(&old), Some(&format!("\n\n{old}")));
        assert_eq!(changes(&[&within]), []);
        let gone = file("a.ts", Some(&old), None);
        let arrived = file("lib/stripe.ts", None, Some(&old));
        assert_eq!(changes(&[&gone, &arrived]), []);
        // Moved and changed: one change, at the new file.
        let newer = pin("2024-09-30.acacia");
        let arrived = file("lib/stripe.ts", None, Some(&newer));
        let found = changes(&[&gone, &arrived]);
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].path.as_str(), found[0].line),
            ("lib/stripe.ts", Some(2))
        );
        assert_eq!(found[0].to, ["2024-09-30.acacia"]);
        // Only added, or deleted with its file: no change.
        assert_eq!(changes(&[&arrived]), []);
        assert_eq!(changes(&[&gone]), []);
        // Removed from a file that stays: requests fall back to the default.
        let unpinned = file("a.ts", Some(&old), Some("// stripe\nconst a = {};\n"));
        let found = changes(&[&unpinned]);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].line, found[0].to.len()), (Some(2), 0));
        // Python and TypeScript pins are kept apart.
        let py = file(
            "app/pay.py",
            Some("import stripe\nstripe.api_version = '2023-10-16'\n"),
            Some("import stripe\nstripe.api_version = '2023-10-16'\n"),
        );
        let found = changes(&[&py, &changed]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].ecosystem, Ecosystem::Npm);
    }

    #[test]
    fn multi_file_pin_changes_populate_also_in_and_detect_null_overrides() {
        let file = |path: &str, base: &str, head: &str| FileChange {
            path: path.into(),
            base: Some(base.into()),
            head: Some(head.into()),
        };
        let a = file(
            "src/a.ts",
            "// stripe\nconst a = { apiVersion: '2023-10-16' };\n",
            "// stripe\nconst a = { apiVersion: '2024-06-20' };\n",
        );
        let b = file(
            "src/b.ts",
            "// stripe\nconst b = { apiVersion: '2023-10-16' };\n",
            "// stripe\nconst b = { apiVersion: '2024-06-20' };\n",
        );
        let c = file(
            "src/c.ts",
            "// stripe\nconst c = { apiVersion: '2023-10-16' };\n",
            "// stripe\nconst c = { apiVersion: '2024-06-20' };\n",
        );
        let found = changes(&[&a, &b, &c]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, "src/a.ts");
        assert_eq!(found[0].also_in, vec!["src/b.ts", "src/c.ts"]);

        // `apiVersion: null` / `null as any` / parenthesized cast detected; comparisons ignored.
        let ts = "\
import Stripe from 'stripe';
const a = new Stripe(k, { apiVersion: null });
const b = new Stripe(k, { apiVersion: null as any });
const c = new Stripe(k, { apiVersion: (null as unknown as Stripe.LatestApiVersion) });
if (opts.apiVersion === null) {}
// apiVersion: null
const d = { apiVersion: nullable };
const e = { apiVersion: null ? '2024-06-20' : '2023-10-16' };
";
        assert_eq!(null_api_version_lines(ts), vec![2, 3, 4]);
    }

    #[test]
    fn null_api_version_lines_ignores_comments_strings_types_and_function_params() {
        let ts = "\
import Stripe from 'stripe';
doWork(); // apiVersion: null
doWork(); /* apiVersion: null */
/*
 * multiline block comment
 * apiVersion: null
 */
console.warn(\"apiVersion: null\");
console.warn('apiVersion: null');
console.warn(`apiVersion: null`);
interface StripeOpts { apiVersion: null }
export interface MultiLineOpts {
  apiVersion: null;
}
type StripeConfig = { apiVersion: null };
function initStripe(apiVersion = null) {
  return new Stripe(k, { apiVersion: null });
}
const arrowParam = (apiVersion = null) => new Stripe(k);
const arrowBody = () => new Stripe(k, { apiVersion: null });
";
        assert_eq!(null_api_version_lines(ts), vec![17, 20]);
    }

    #[test]
    fn pin_changes_order_is_deterministic_regardless_of_input_file_order() {
        let file = |path: &str, base: &str, head: &str| FileChange {
            path: path.into(),
            base: Some(base.into()),
            head: Some(head.into()),
        };
        let a = file(
            "src/a.ts",
            "// stripe\nconst a = { apiVersion: '2023-10-16' };\n",
            "// stripe\nconst a = { apiVersion: '2024-06-20' };\n",
        );
        let b = file(
            "src/b.ts",
            "// stripe\nconst b = { apiVersion: '2023-10-16' };\n",
            "// stripe\nconst b = { apiVersion: '2024-06-20' };\n",
        );
        let c = file(
            "src/c.ts",
            "// stripe\nconst c = { apiVersion: '2023-10-16' };\n",
            "// stripe\nconst c = { apiVersion: '2024-06-20' };\n",
        );
        let expected = changes(&[&a, &b, &c]);
        for order in [[&c, &b, &a], [&b, &c, &a], [&c, &a, &b]] {
            assert_eq!(changes(&order), expected);
        }
    }

    #[test]
    fn null_overrides_tracks_introduced_vs_preexisting_against_base() {
        let preexisting = FileChange {
            path: "src/stripe.ts".into(),
            base: Some("import Stripe from 'stripe';\nconst s = new Stripe(k, { apiVersion: null });\n".into()),
            head: Some(
                "import Stripe from 'stripe';\n// unrelated edit\nconst s = new Stripe(k, { apiVersion: null });\n"
                    .into(),
            ),
        };
        let found = null_overrides(&[&preexisting]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].line, 3);
        assert!(!found[0].introduced);

        let added = FileChange {
            path: "src/stripe.ts".into(),
            base: Some(
                "import Stripe from 'stripe';\nconst a = new Stripe(k, { apiVersion: null });\n"
                    .into(),
            ),
            head: Some(
                "import Stripe from 'stripe';\nconst a = new Stripe(k, { apiVersion: null });\nconst b = new Stripe(k, { apiVersion: null });\n"
                    .into(),
            ),
        };
        let found_added = null_overrides(&[&added]);
        assert_eq!(found_added.len(), 2);
        assert!(!found_added[0].introduced);
        assert!(found_added[1].introduced);
    }
}
