//! Python manifests and lockfiles: `requirements*.txt` (and `.in`),
//! `pyproject.toml` (PEP 621 `[project]` lists, dependency groups and
//! Poetry tables) and `poetry.lock` / `uv.lock`. Package names are keyed
//! after PEP 503 normalisation.

use super::{Found, Versions};
use crate::vendor::{Ecosystem, Sdk, normalize_pypi};

fn tracked(name: &str) -> bool {
    Sdk::for_package(Ecosystem::PyPi, name).is_some()
}

fn line_no(index: usize) -> Option<u32> {
    u32::try_from(index + 1).ok()
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
}

/// A PEP 508 requirement's name and version specifier: `stripe==9.1.0`,
/// `stripe[async] >= 9, < 10 ; python_version >= "3.8"`, `stripe (~=9.1)`.
/// `None` without a specifier, or for a direct URL (`name @ https://…`).
fn pep508(text: &str) -> Option<(String, String)> {
    let text = text.split(';').next().unwrap_or_default().trim();
    let name_end = text.find(|c: char| !is_name_char(c)).unwrap_or(text.len());
    let name = &text[..name_end];
    if name.is_empty() || !name.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return None;
    }
    let mut rest = text[name_end..].trim_start();
    if rest.starts_with('[') {
        rest = rest[rest.find(']')? + 1..].trim_start();
    }
    if rest.starts_with('@') {
        return None;
    }
    let spec = rest.trim_start_matches('(').trim_end_matches(')').trim();
    if spec.is_empty() || !spec.starts_with(['<', '>', '=', '~', '!']) {
        return None;
    }
    Some((name.to_owned(), spec.to_owned()))
}

fn record(out: &mut Versions, name: &str, spec: String, line: Option<u32>) {
    if tracked(name) {
        out.entry(normalize_pypi(name))
            .or_insert(Found { raw: spec, line });
    }
}

fn strip_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && i > 0 && bytes[i - 1].is_ascii_whitespace() {
            return &line[..i];
        }
    }
    line
}

pub(super) fn requirements(text: &str) -> Versions {
    let mut out = Versions::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', '-']) {
            continue;
        }
        let line = strip_inline_comment(line);
        let line = line.split(" --").next().unwrap_or_default();
        let line = line.trim_end_matches('\\').trim();
        if let Some((name, spec)) = pep508(line) {
            record(&mut out, &name, spec, line_no(index));
        }
    }
    out
}

/// Every quoted string on a line (`"..."` with `\"` escapes, or literal `'...'`).
fn quoted(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() {
                if b == b'"' && bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b {
                    out.push(&line[start..i]);
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Extracts the `version = "..."` value from a Poetry inline table (`{ ... }`),
/// splitting only top-level comma-separated `key = value` pairs so earlier keys
/// like `python_version` or `extras = ["version-v2"]` never shadow `version`.
fn poetry_inline_version(table: &str) -> Option<&str> {
    let inner = table.strip_prefix('{')?.trim();
    let inner = inner.strip_suffix('}').unwrap_or(inner);
    let bytes = inner.as_bytes();
    let mut quote: Option<u8> = None;
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;
    while i <= bytes.len() {
        let at_end = i == bytes.len();
        let at_comma = !at_end && quote.is_none() && depth == 0 && bytes[i] == b',';
        if at_end || at_comma {
            let pair = inner[start..i].trim();
            if let Some((k, v)) = pair.split_once('=')
                && k.trim().trim_matches(['"', '\'']) == "version"
            {
                return quoted(v).first().copied();
            }
            start = i + 1;
            i += 1;
            continue;
        }
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn strip_toml_comment(line: &str) -> &str {
    let mut quote: Option<u8> = None;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else {
            if b == b'#' {
                return &line[..i];
            }
            if b == b'"' || b == b'\'' {
                quote = Some(b);
            }
        }
        i += 1;
    }
    line
}

pub(super) fn pyproject(text: &str) -> Versions {
    let mut out = Versions::new();
    let mut poetry_table = false;
    for (index, raw_line) in text.lines().enumerate() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            let table = line.trim_matches(['[', ']']).trim();
            poetry_table = table.starts_with("tool.poetry")
                && (table.ends_with("dependencies") || table.ends_with("dev-dependencies"));
            continue;
        }
        // Poetry: `stripe = "^9.0"` or `stripe = { version = "^9.0", extras = [...] }`.
        if poetry_table && let Some((key, value)) = line.split_once('=') {
            let key = key.trim().trim_matches(['"', '\'']);
            if !key.is_empty() && key.chars().all(is_name_char) && tracked(key) {
                let value = value.trim();
                let spec = if value.starts_with('{') {
                    poetry_inline_version(value)
                } else {
                    quoted(value).first().copied()
                };
                if let Some(spec) = spec.filter(|s| !s.trim().is_empty() && *s != "*") {
                    record(&mut out, key, spec.trim().to_owned(), line_no(index));
                }
                continue;
            }
        }
        // PEP 621 and dependency groups: requirement strings in arrays.
        for string in quoted(line) {
            if let Some((name, spec)) = pep508(string) {
                record(&mut out, &name, spec, line_no(index));
            }
        }
    }
    out
}

/// `poetry.lock` and `uv.lock`: `[[package]]` blocks with `name` and `version`.
pub(super) fn lock(text: &str) -> Versions {
    let mut out = Versions::new();
    let mut in_package = false;
    let mut name: Option<String> = None;
    let mut version: Option<(String, Option<u32>)> = None;
    for (index, line) in text.lines().enumerate() {
        let line = strip_toml_comment(line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_package = line == "[[package]]";
            name = None;
            version = None;
            continue;
        }
        if !in_package {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches(['"', '\'']);
        match key.trim() {
            "name" => {
                if let Some((ver, ver_line)) = version.take() {
                    record(&mut out, value, ver, ver_line);
                } else {
                    name = Some(value.to_owned());
                }
            }
            "version" => {
                if let Some(n) = name.take() {
                    record(&mut out, &n, value.to_owned(), line_no(index));
                } else {
                    version = Some((value.to_owned(), line_no(index)));
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;

    use super::*;

    fn raw(v: &Versions, name: &str) -> Option<(String, Option<u32>)> {
        v.get(name).map(|f| (f.raw.clone(), f.line))
    }

    #[test]
    fn requirement_strings() {
        assert_eq!(
            pep508("stripe==9.1.0"),
            Some(("stripe".into(), "==9.1.0".into()))
        );
        assert_eq!(
            pep508("stripe[async] >= 9, < 10 ; python_version >= \"3.8\""),
            Some(("stripe".into(), ">= 9, < 10".into()))
        );
        assert_eq!(
            pep508("stripe (~=9.1)"),
            Some(("stripe".into(), "~=9.1".into()))
        );
        assert_eq!(pep508("stripe"), None);
        assert_eq!(pep508("stripe @ https://example.com/s.whl"), None);
        assert_eq!(pep508("^9.0"), None);
    }

    #[test]
    fn requirements_file() {
        let text = "# payments\n-r base.txt\nStripe==9.1.0 \\\n    --hash=sha256:abc\nShopifyAPI>=12.0  # admin\nrequests==2.0\n";
        let v = requirements(text);
        assert_eq!(raw(&v, "stripe"), Some(("==9.1.0".into(), Some(3))));
        assert_eq!(raw(&v, "shopifyapi"), Some((">=12.0".into(), Some(5))));
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn pyproject_pep621_and_poetry() {
        let text = r#"[project]
name = "shop"
dependencies = [
  "requests>=2",
  "stripe>=10,<11",
]

[tool.poetry.group.dev.dependencies]
ShopifyAPI = { version = "^12.4", optional = true }
"#;
        let v = pyproject(text);
        assert_eq!(raw(&v, "stripe"), Some((">=10,<11".into(), Some(5))));
        assert_eq!(raw(&v, "shopifyapi"), Some(("^12.4".into(), Some(9))));

        let poetry = "[tool.poetry.dependencies]\npython = \"^3.11\"\nstripe = \"^9.0\"\n";
        assert_eq!(
            raw(&pyproject(poetry), "stripe"),
            Some(("^9.0".into(), Some(3)))
        );
    }

    #[test]
    fn lockfiles() {
        let text = "[[package]]\nname = \"requests\"\nversion = \"2.32.0\"\n\n[[package]]\nname = \"stripe\"\nversion = \"10.12.0\"\ndescription = \"x\"\n";
        assert_eq!(
            raw(&lock(text), "stripe"),
            Some(("10.12.0".into(), Some(7)))
        );
    }

    #[test]
    fn lockfiles_ignore_subtable_fields_and_strip_tab_comments() {
        // A workspace root `[[package]]` without a `version`, followed by a
        // `[package.source]` sub-table that has a `version` key, must not
        // misattribute that sub-table's version to the package.
        let lock_text = "\
version = 1

[[package]]
name = 'stripe'

[package.source]
version = '0.0.1-wrong'

[[package]]
name = 'stripe' # inline comment
version = '11.4.0' # single quoted
";
        assert_eq!(
            raw(&lock(lock_text), "stripe"),
            Some(("11.4.0".into(), Some(11)))
        );

        let req = "stripe==11.4.0\t# pinned with tab before comment\n";
        assert_eq!(
            raw(&requirements(req), "stripe"),
            Some(("==11.4.0".into(), Some(1)))
        );
    }

    #[test]
    fn pyproject_skips_col0_and_tab_comments_and_lock_handles_version_before_name() {
        let pyproj = "\
[project]
dependencies = [
# \"stripe==8.0.0\",
  # \"ShopifyAPI==10.0.0\",
  \"stripe==11.2.0\"\t# \"ShopifyAPI==11.0.0\"
]
";
        let v = pyproject(pyproj);
        assert_eq!(raw(&v, "stripe"), Some(("==11.2.0".into(), Some(5))));
        assert_eq!(raw(&v, "shopifyapi"), None);

        let rev_lock = "\
[[package]]
version = \"11.5.0\"
name = \"stripe\"
";
        assert_eq!(
            raw(&lock(rev_lock), "stripe"),
            Some(("11.5.0".into(), Some(2)))
        );
    }

    #[test]
    fn quoted_handles_escaped_quotes_and_poetry_inline_table_matches_exact_version_key() {
        assert_eq!(
            quoted(r#"dep = "stripe>=10.0; extra == \"billing\"" "other""#),
            vec![r#"stripe>=10.0; extra == \"billing\""#, "other"]
        );
        let pyproj = r#"[tool.poetry.dependencies]
stripe = { python_version = ">=3.9", extras = ["version-v2", "async"], version = "^11.3" }
ShopifyAPI = { version = "^12.5", optional = true }

[project]
dependencies = [
  "stripe>=10.5; python_version >= \"3.10\"",
]
"#;
        let v = pyproject(pyproj);
        assert_eq!(raw(&v, "stripe"), Some(("^11.3".into(), Some(2))));
        assert_eq!(raw(&v, "shopifyapi"), Some(("^12.5".into(), Some(3))));
    }
}
