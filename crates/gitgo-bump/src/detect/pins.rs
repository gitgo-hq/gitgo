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

use super::{FileChange, PinChange};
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

/// Pins that differ between the base and head side of one code file.
/// A pin only added (a new file, a new client) or only removed is not a
/// version change and is not reported.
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
        let old = base.get(&key).map(Vec::as_slice).unwrap_or_default();
        let new = head.get(&key).map(Vec::as_slice).unwrap_or_default();
        let values = |pins: &[(Pin, &str, bool)]| -> BTreeSet<String> {
            pins.iter().map(|(p, _, _)| p.value.clone()).collect()
        };
        let (from, to) = (values(old), values(new));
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
        out.push(PinChange {
            vendor: key.0,
            ecosystem: key.1,
            path: (*path).to_owned(),
            line: Some(pin.line),
            from: from.into_iter().collect(),
            to: to.into_iter().collect(),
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
}
