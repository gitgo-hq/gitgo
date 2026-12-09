//! Unified deterministic security rules shared across the GitGo CLI,
//! merge engine, and server scanners.
//!
//! * [`secrets`]: single canonical secret catalog (vendor prefixes, GitGo
//!   tokens, PEM private keys, signed JWTs, URL embedded credentials, ODBC/env
//!   secret assignments, and HTTP Authorization headers) with O(n) scanning
//!   and redaction.
//! * [`infra`]: deterministic SQL migration safety checks (destructive DDL,
//!   locking `ADD COLUMN ... NOT NULL` without `DEFAULT`, missing tenant RLS)
//!   and infrastructure hardening checks (`Dockerfile`, `systemd`, `Caddyfile`,
//!   `nftables`).
//! * [`sarif`]: SARIF 2.1.0 formatter for GitHub Code Scanning and CI tools.

pub mod const_eval;
pub mod infra;
pub mod sarif;
pub mod secrets;

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

/// Severity of a deterministic security finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Warn,
    Block,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }

    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Warn => "warning",
            Self::Block => "error",
        }
    }
}

/// One deterministic security finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_code: String,
    pub pattern_key: String,
    pub severity: Severity,
    pub path: String,
    pub line: usize,
    pub title: String,
    pub detail: String,
}

/// Metadata describing one built-in rule provided by `gitgo-sec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltinRule {
    pub code: &'static str,
    pub pattern_key: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub default_severity: Severity,
}

pub const EXTRA_RULES: &[BuiltinRule] = &[
    BuiltinRule {
        code: "sec:secret_content",
        pattern_key: "secret_content",
        title: "Hardcoded credential, API token, or private key",
        description: "Detects vendor API keys, GitGo tokens, PEM private keys, JWTs, embedded URL passwords, and hardcoded secret assignments.",
        default_severity: Severity::Block,
    },
    BuiltinRule {
        code: "sec:sql_migration_safety",
        pattern_key: "sql_migration_safety",
        title: "Unsafe SQL schema migration",
        description: "Detects destructive DDL (DROP TABLE/TRUNCATE), locking ADD COLUMN NOT NULL without DEFAULT, and new org-scoped tables missing row-level security.",
        default_severity: Severity::Block,
    },
    BuiltinRule {
        code: "sec:infra_config",
        pattern_key: "infra_config",
        title: "Insecure infrastructure configuration",
        description: "Detects remote curl/wget piped to shell in Dockerfiles, exposed Caddy admin endpoints, permissive nftables input policies, and unhardened systemd units.",
        default_severity: Severity::Warn,
    },
];

/// Returns metadata for the security rules implemented directly in `gitgo-sec`.
pub const fn builtin_rules() -> &'static [BuiltinRule] {
    EXTRA_RULES
}

/// Scan a file's content for secrets plus SQL migration & infrastructure config
/// hazards. Non-production/fixture paths skip infra/heuristic checks unless
/// scanning an `.env*` file, and inline Rust `#[cfg(test)]` blocks are skipped
/// for heuristic secret matching.
pub fn scan_extra(path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let skip_heuristics = is_test_or_fixture_path(path);
    let example_path = is_example_or_template_path(path);
    let prod_content = strip_rust_cfg_test(path, content);
    if !skip_heuristics || is_env_file(path) {
        findings.extend(secrets::scan_content(path, &prod_content));
    } else {
        findings.extend(secrets::scan_pem_private_keys(path, content));
    }
    if !skip_heuristics && !example_path {
        findings.extend(infra::scan_content(path, &prod_content));
    }
    findings
}

/// For Rust `.rs` source files, mask only top-level items annotated with
/// `#[cfg(test)]` or `#[cfg(all(test, ...))]` (preserving line breaks so line
/// numbers remain exact and production code following a test item — or a
/// `#[cfg(test)]` mention inside a comment or string literal — is still scanned).
#[allow(
    clippy::too_many_lines,
    reason = "lexical Rust scanner tracking comments, raw/normal strings, char literals, and brace depth"
)]
pub fn strip_rust_cfg_test<'a>(path: &str, content: &'a str) -> Cow<'a, str> {
    let is_rs = std::path::Path::new(path)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("rs"));
    if !is_rs || !content.contains("#[cfg(") {
        return Cow::Borrowed(content);
    }

    let bytes = content.as_bytes();
    let mut masked_ranges: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut masking_start: Option<usize> = None;
    let mut saw_item_brace = false;

    while i < bytes.len() {
        let b = bytes[i];
        // Line comment `// ...`
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment `/* ... */`
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Raw string `r#"..."#`, `br#"..."#`, `cr#"..."#`
        if matches!(b, b'r' | b'b' | b'c')
            && let Some(next_i) = skip_rust_raw_string(bytes, i)
        {
            i = next_i;
            continue;
        }
        // Double-quoted string `"..."`
        if b == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Char literal vs lifetime
        if b == b'\'' {
            if let Some(next_i) = skip_rust_char_literal(content, i) {
                i = next_i;
            } else {
                i += 1;
            }
            continue;
        }
        // Top-level `#[cfg(test)]` / `#[cfg(all(test, ...))]` attribute start.
        if brace_depth == 0
            && masking_start.is_none()
            && b == b'#'
            && bytes.get(i + 1) == Some(&b'[')
            && let Some(attr_end) = rust_cfg_test_attr_end(bytes, i)
        {
            masking_start = Some(i);
            saw_item_brace = false;
            i = attr_end;
            continue;
        }
        match b {
            b'{' => {
                if masking_start.is_some() && brace_depth == 0 {
                    saw_item_brace = true;
                }
                brace_depth += 1;
            }
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                if let Some(start) = masking_start
                    && brace_depth == 0
                    && saw_item_brace
                {
                    masked_ranges.push((start, i + 1));
                    masking_start = None;
                    saw_item_brace = false;
                }
            }
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b';' if brace_depth == 0 && bracket_depth == 0 && paren_depth == 0 => {
                if let Some(start) = masking_start {
                    masked_ranges.push((start, i + 1));
                    masking_start = None;
                    saw_item_brace = false;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if let Some(start) = masking_start {
        masked_ranges.push((start, bytes.len()));
    }
    if masked_ranges.is_empty() {
        return Cow::Borrowed(content);
    }
    let mut out = String::with_capacity(content.len());
    let mut cursor = 0usize;
    for (start, end) in masked_ranges {
        out.push_str(&content[cursor..start]);
        for ch in content[start..end].chars() {
            if ch == '\n' {
                out.push('\n');
            }
        }
        cursor = end;
    }
    out.push_str(&content[cursor..]);
    Cow::Owned(out)
}

fn skip_rust_raw_string(bytes: &[u8], i: usize) -> Option<usize> {
    let r_pos = match bytes.get(i)? {
        b'r' => i,
        b'b' | b'c' if bytes.get(i + 1) == Some(&b'r') => i + 1,
        _ => return None,
    };
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
        return None;
    }
    let mut j = r_pos + 1;
    let mut hashes = 0usize;
    while bytes.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    j += 1;
    while j < bytes.len() {
        if bytes[j] == b'"' {
            let mut h = 0usize;
            while h < hashes && bytes.get(j + 1 + h) == Some(&b'#') {
                h += 1;
            }
            if h == hashes {
                return Some(j + 1 + hashes);
            }
        }
        j += 1;
    }
    Some(bytes.len())
}

fn skip_rust_char_literal(content: &str, quote_idx: usize) -> Option<usize> {
    let bytes = content.as_bytes();
    let next = *bytes.get(quote_idx + 1)?;
    if next == b'\\' {
        let mut j = quote_idx + 2;
        if j >= bytes.len() {
            return None;
        }
        j += 1;
        let limit = (quote_idx + 24).min(bytes.len());
        while j < limit {
            if bytes[j] == b'\'' {
                return Some(j + 1);
            }
            if bytes[j] == b'\n' {
                return None;
            }
            j += 1;
        }
        return None;
    }
    if next == b'\'' || next == b'\n' {
        return None;
    }
    let ch = content.get(quote_idx + 1..)?.chars().next()?;
    let close = quote_idx + 1 + ch.len_utf8();
    (bytes.get(close) == Some(&b'\'')).then_some(close + 1)
}

fn rust_cfg_test_attr_end(bytes: &[u8], start: usize) -> Option<usize> {
    // Expect `#[` at `start`. Find matching `]` within a reasonable bound.
    let mut j = start + 2;
    let mut depth = 1usize;
    let limit = (start + 256).min(bytes.len());
    while j < limit && depth > 0 {
        match bytes[j] {
            b'[' => depth += 1,
            b']' => depth -= 1,
            b'\n' => return None,
            _ => {}
        }
        j += 1;
    }
    if depth != 0 {
        return None;
    }
    let inner = std::str::from_utf8(&bytes[start + 2..j - 1]).ok()?;
    let compact: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
    if compact == "cfg(test)"
        || (compact.starts_with("cfg(all(")
            && compact.ends_with("))")
            && compact[8..compact.len() - 2]
                .split(',')
                .any(|part| part == "test"))
    {
        Some(j)
    } else {
        None
    }
}

/// Whether `path` is an example, sample, template, or distribution stub file
/// (such as `.env.example`, `.env.local.example`, `.env.sample`, `.env.template`,
/// `config.toml.sample`, or `settings.dist`).
pub fn is_example_or_template_path(path: &str) -> bool {
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    std::path::Path::new(base).extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("example")
            || ext.eq_ignore_ascii_case("sample")
            || ext.eq_ignore_ascii_case("template")
            || ext.eq_ignore_ascii_case("dist")
    })
}

/// Whether `path` looks like an environment secret file (`.env`, `.env.prod`, etc.).
pub fn is_env_file(path: &str) -> bool {
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let lower = base.to_ascii_lowercase();
    (lower == ".env" || lower.starts_with(".env.")) && !is_example_or_template_path(path)
}

/// Whether `path` sits in obvious test, fixture, or documentation directories.
pub fn is_test_or_fixture_path(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if parts.iter().any(|p| {
        matches!(
            *p,
            "test"
                | "tests"
                | "__tests__"
                | "fixtures"
                | "fixture"
                | "testdata"
                | "examples"
                | "benches"
        )
    }) {
        return true;
    }
    let base = parts.last().copied().unwrap_or("");
    let doc_ext = std::path::Path::new(base).extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("md")
            || ext.eq_ignore_ascii_case("mdx")
            || ext.eq_ignore_ascii_case("txt")
    });
    doc_ext
        || base.contains(".test.")
        || base.contains(".spec.")
        || base.ends_with("_test.rs")
        || base.ends_with("_test.go")
        || base.starts_with("test_")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_example_template_and_env_paths() {
        for p in [
            ".env.example",
            ".env.local.example",
            "apps/web/.env.sample",
            "deploy/config.toml.template",
            "phpunit.xml.dist",
            ".env.dist",
        ] {
            assert!(is_example_or_template_path(p), "expected example: {p}");
            assert!(!is_env_file(p), "example should not be real env file: {p}");
        }
        assert!(is_env_file(".env"));
        assert!(is_env_file(".env.local"));
        assert!(is_env_file("apps/web/.env.production"));
        assert!(!is_example_or_template_path(".env.local"));
    }

    #[test]
    fn scan_extra_blocks_real_live_key_in_env_local_example() {
        let live = format!(
            "STRIPE_SECRET_KEY={}{}\n",
            "sk_live_", "51Habcdefghijklmnop1234"
        );
        let hits = scan_extra(".env.local.example", &live);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_code, "sec:secret_content");
        assert_eq!(hits[0].severity, Severity::Block);

        let demo_only = "JWT_SECRET=super-secret-local-dev-value-123456\n";
        let demo_hits = scan_extra(".env.local.example", demo_only);
        assert!(demo_hits.is_empty(), "{demo_hits:?}");
        assert_eq!(scan_extra(".env.local", demo_only).len(), 1);
    }
}
