//! Single canonical secret catalog, detector, and redactor.
//!
//! Pure O(n) single-pass string/byte scanning with zero regex backtracking.

use crate::{Finding, Severity};

/// Replacement text emitted by [`redact_line`] and [`redact_text`].
pub const MASK: &str = "[redacted]";

/// Maximum findings emitted per file by [`scan_content`].
pub const MAX_SECRET_FINDINGS_PER_FILE: usize = 32;

/// Maximum lines redacted by an unclosed `-----BEGIN ... PRIVATE KEY` header.
const MAX_PEM_BLOCK_LINES: usize = 256;

/// Canonical match label for PEM private key headers (never suppressible).
const PEM_PRIVATE_KEY_LABEL: &str = "PEM private key header";

/// Vendor secret prefix rule: `(prefix, min_suffix_len, require_digit, allow_dot, label)`.
#[derive(Debug, Clone, Copy)]
pub struct PrefixRule {
    pub prefix: &'static str,
    pub min_suffix: usize,
    pub require_digit: bool,
    pub allow_dot: bool,
    pub label: &'static str,
}

/// Unified superset of vendor key/token prefixes across Stripe, Shopify,
/// GitHub, GitLab, Slack, Anthropic, `OpenAI`, AWS/Bedrock, Google, Resend,
/// Cloudflare, `SendGrid`, Square, npm, `PyPI`, `HuggingFace`, `DigitalOcean`,
/// Razorpay, Docker, Linear, Supabase, Atlassian, and GitGo's own credentials.
pub const PREFIX_RULES: &[PrefixRule] = &[
    // Stripe
    PrefixRule {
        prefix: "sk_live_",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        label: "Stripe live secret key",
    },
    PrefixRule {
        prefix: "sk_test_",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        label: "Stripe test secret key",
    },
    PrefixRule {
        prefix: "rk_live_",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        label: "Stripe live restricted key",
    },
    PrefixRule {
        prefix: "rk_test_",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        label: "Stripe test restricted key",
    },
    PrefixRule {
        prefix: "whsec_",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        label: "Stripe webhook secret",
    },
    // Shopify
    PrefixRule {
        prefix: "shpat_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        label: "Shopify Admin API access token",
    },
    PrefixRule {
        prefix: "shpca_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        label: "Shopify custom app token",
    },
    PrefixRule {
        prefix: "shppa_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        label: "Shopify partner API token",
    },
    PrefixRule {
        prefix: "shpss_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        label: "Shopify shared secret",
    },
    // GitHub
    PrefixRule {
        prefix: "github_pat_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        label: "GitHub fine-grained PAT",
    },
    PrefixRule {
        prefix: "ghp_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        label: "GitHub personal access token",
    },
    PrefixRule {
        prefix: "gho_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        label: "GitHub OAuth token",
    },
    PrefixRule {
        prefix: "ghu_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        label: "GitHub user-to-server token",
    },
    PrefixRule {
        prefix: "ghs_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        label: "GitHub server-to-server token",
    },
    PrefixRule {
        prefix: "ghr_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        label: "GitHub refresh token",
    },
    // GitLab
    PrefixRule {
        prefix: "glpat-",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        label: "GitLab personal access token",
    },
    PrefixRule {
        prefix: "glrt-",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        label: "GitLab runner token",
    },
    PrefixRule {
        prefix: "gldt-",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        label: "GitLab deploy token",
    },
    // Slack
    PrefixRule {
        prefix: "xoxb-",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        label: "Slack bot token",
    },
    PrefixRule {
        prefix: "xoxp-",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        label: "Slack user token",
    },
    PrefixRule {
        prefix: "xoxa-",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        label: "Slack app token",
    },
    PrefixRule {
        prefix: "xoxr-",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        label: "Slack refresh token",
    },
    PrefixRule {
        prefix: "xoxs-",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        label: "Slack session token",
    },
    PrefixRule {
        prefix: "xapp-",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        label: "Slack app-level token",
    },
    PrefixRule {
        prefix: "xoxe-",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        label: "Slack config token",
    },
    // AI / Model providers
    PrefixRule {
        prefix: "sk-ant-",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        label: "Anthropic API key",
    },
    PrefixRule {
        prefix: "sk-proj-",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        label: "OpenAI project API key",
    },
    PrefixRule {
        prefix: "sk-",
        min_suffix: 32,
        require_digit: true,
        allow_dot: false,
        label: "OpenAI-style API key",
    },
    PrefixRule {
        prefix: "hf_",
        min_suffix: 20,
        require_digit: true,
        allow_dot: false,
        label: "HuggingFace token",
    },
    PrefixRule {
        prefix: "ABSK",
        min_suffix: 24,
        require_digit: false,
        allow_dot: false,
        label: "AWS Bedrock API key",
    },
    // Cloud & Email & Hosting
    PrefixRule {
        prefix: "AKIA",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        label: "AWS access key ID",
    },
    PrefixRule {
        prefix: "ASIA",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        label: "AWS temporary access key ID",
    },
    PrefixRule {
        prefix: "AIza",
        min_suffix: 24,
        require_digit: false,
        allow_dot: false,
        label: "Google API key",
    },
    PrefixRule {
        prefix: "ya29.",
        min_suffix: 24,
        require_digit: false,
        allow_dot: true,
        label: "Google OAuth access token",
    },
    PrefixRule {
        prefix: "re_",
        min_suffix: 24,
        require_digit: true,
        allow_dot: false,
        label: "Resend API key",
    },
    PrefixRule {
        prefix: "SG.",
        min_suffix: 24,
        require_digit: false,
        allow_dot: true,
        label: "SendGrid API key",
    },
    PrefixRule {
        prefix: "sq0atp-",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        label: "Square access token",
    },
    PrefixRule {
        prefix: "sq0csp-",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        label: "Square OAuth secret",
    },
    PrefixRule {
        prefix: "npm_",
        min_suffix: 20,
        require_digit: true,
        allow_dot: false,
        label: "npm access token",
    },
    PrefixRule {
        prefix: "pypi-",
        min_suffix: 24,
        require_digit: false,
        allow_dot: false,
        label: "PyPI API token",
    },
    PrefixRule {
        prefix: "dop_v1_",
        min_suffix: 24,
        require_digit: false,
        allow_dot: false,
        label: "DigitalOcean personal token",
    },
    PrefixRule {
        prefix: "rzp_live_",
        min_suffix: 12,
        require_digit: false,
        allow_dot: false,
        label: "Razorpay live key",
    },
    PrefixRule {
        prefix: "rzp_test_",
        min_suffix: 12,
        require_digit: false,
        allow_dot: false,
        label: "Razorpay test key",
    },
    PrefixRule {
        prefix: "dckr_pat_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        label: "Docker personal access token",
    },
    PrefixRule {
        prefix: "lin_api_",
        min_suffix: 24,
        require_digit: false,
        allow_dot: false,
        label: "Linear API key",
    },
    PrefixRule {
        prefix: "sbp_",
        min_suffix: 24,
        require_digit: true,
        allow_dot: false,
        label: "Supabase access token",
    },
    PrefixRule {
        prefix: "ATATT",
        min_suffix: 24,
        require_digit: false,
        allow_dot: false,
        label: "Atlassian API token",
    },
    PrefixRule {
        prefix: "cfut_",
        min_suffix: 24,
        require_digit: false,
        allow_dot: false,
        label: "Cloudflare API token",
    },
    // GitGo own tokens (session before API key because prefixes overlap)
    PrefixRule {
        prefix: "ak_s_",
        min_suffix: 19,
        require_digit: false,
        allow_dot: false,
        label: "GitGo session token",
    },
    PrefixRule {
        prefix: "grt_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        label: "GitGo runner token",
    },
    PrefixRule {
        prefix: "ak_",
        min_suffix: 37,
        require_digit: false,
        allow_dot: false,
        label: "GitGo API key",
    },
];

/// A secret found on a single line (never contains the secret value itself).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMatch {
    pub label: &'static str,
}

fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    h.windows(n.len())
        .any(|w| w.iter().zip(n).all(|(&a, &b)| a.to_ascii_lowercase() == b))
}

fn strip_ascii_ci_prefix<'a>(s: &'a str, prefix_lower: &str) -> Option<&'a str> {
    let bytes = s.as_bytes();
    let pbytes = prefix_lower.as_bytes();
    if bytes.len() < pbytes.len() {
        return None;
    }
    if bytes[..pbytes.len()]
        .iter()
        .zip(pbytes)
        .all(|(&a, &b)| a.to_ascii_lowercase() == b)
    {
        Some(&s[pbytes.len()..])
    } else {
        None
    }
}

fn strip_matching_quotes(raw: &str) -> &str {
    if let Some(rest) = raw
        .strip_prefix("\\\"")
        .and_then(|s| s.strip_suffix("\\\""))
    {
        return rest;
    }
    if let Some(rest) = raw.strip_prefix("\\'").and_then(|s| s.strip_suffix("\\'")) {
        return rest;
    }
    if (raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2)
        || (raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2)
    {
        &raw[1..raw.len() - 1]
    } else {
        raw
    }
}

fn is_ref_func_name(func: &str) -> bool {
    [
        "env",
        "secret",
        "file",
        "var",
        "ssm",
        "os.getenv",
        "os.environ.get",
        "deno.env.get",
        "std::env::var",
        "std::env::var_os",
    ]
    .iter()
    .any(|name| func.eq_ignore_ascii_case(name))
}

fn is_ref_inner_ident(raw: &str) -> bool {
    let inner = strip_matching_quotes(raw.trim());
    !inner.is_empty()
        && inner.len() <= 256
        && inner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'/' | b'-'))
}

/// Zero-allocation recognizer for config/runtime environment and secret-manager
/// references such as `env(SUPABASE_AUTH_EXTERNAL_GITHUB_SECRET)`, `secret(...)`,
/// `op://...`, `vault:...`, `arn:aws:secretsmanager:...`, `process.env.*`,
/// `os.environ[...]`, `os.getenv(...)`, `Deno.env.get(...)`, `import.meta.env.*`,
/// and `std::env::var(...)`.
fn is_secret_reference(raw: &str) -> bool {
    let val = strip_matching_quotes(raw);
    if val.is_empty() {
        return false;
    }
    if let Some(open) = val.find('(')
        && val.ends_with(')')
    {
        let func = &val[..open];
        let inner = &val[open + 1..val.len() - 1];
        if is_ref_func_name(func) && is_ref_inner_ident(inner) {
            return true;
        }
    }
    if let Some(rest) = val.strip_prefix("os.environ[")
        && let Some(inner) = rest.strip_suffix(']')
        && is_ref_inner_ident(inner)
    {
        return true;
    }
    for prefix in ["process.env.", "import.meta.env."] {
        if let Some(rest) = val.strip_prefix(prefix)
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return true;
        }
    }
    for prefix in [
        "op://",
        "vault:",
        "ssm://",
        "aws-sm://",
        "gcp-sm://",
        "arn:aws:secretsmanager:",
    ] {
        if let Some(rest) = strip_ascii_ci_prefix(val, prefix)
            && !rest.is_empty()
            && !rest.contains(char::is_whitespace)
        {
            return true;
        }
    }
    false
}

/// Returns true when a value is clearly a template/placeholder rather than a secret.
/// Zero-allocation on the hot path so scanning long token runs cannot churn heap memory.
pub fn is_placeholder(val: &str) -> bool {
    if val.is_empty() {
        return true;
    }
    // Structured template variables only — never exempt RFC 3986 `%40RealPass`
    // or bcrypt/literal `$ecret` values.
    if val.contains("${") || val.contains("{{") {
        return true;
    }
    if is_secret_reference(val) {
        return true;
    }
    if is_published_demo_jwt(val) {
        return true;
    }
    if let Some(env_var) = val.strip_prefix('$')
        && env_var.len() >= 2
        && env_var
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        && env_var
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return true;
    }
    if (val.starts_with('{') && val.ends_with('}') && val.len() >= 3)
        || (val.starts_with('<') && val.ends_with('>') && val.len() >= 3)
        || (val.starts_with('%') && val.ends_with('%') && val.len() >= 3)
    {
        return true;
    }
    if [
        "true",
        "false",
        "null",
        "none",
        "undefined",
        "redacted",
        "[redacted]",
        "...",
        "token",
        "pass",
        "password",
        "secret",
        "key",
        "pwd",
        "passwd",
    ]
    .iter()
    .any(|exact| val.eq_ignore_ascii_case(exact))
    {
        return true;
    }
    // Cap substring check to first 512 bytes (real placeholders are short; prevents O(N^2)).
    let check_len = val.len().min(512);
    let mut bound = check_len;
    while bound > 0 && !val.is_char_boundary(bound) {
        bound -= 1;
    }
    let slice = &val[..bound];
    slice.contains("xxxx")
        || slice.contains("XXXX")
        || [
            "placeholder",
            "changeme",
            "replace_me",
            "your_",
            "example",
            "dummy",
            "test_only",
            "fake_",
        ]
        .iter()
        .any(|p| contains_ascii_ci(slice, p))
}

/// Matches an actual PEM/PGP private key header (`-----BEGIN [TYPE ]PRIVATE KEY-----`
/// or `-----BEGIN PGP PRIVATE KEY BLOCK-----`) in O(1) per `-----BEGIN ` marker,
/// ignoring regex patterns (e.g. `[A-Z ]*`) and bare quoted header constants
/// with no key material (e.g. `const H = "-----BEGIN PRIVATE KEY-----";`).
fn has_pem_private_key_header(trimmed: &str) -> bool {
    const BEGIN: &str = "-----BEGIN ";
    const ENDS: &[&str] = &["PRIVATE KEY-----", "PGP PRIVATE KEY BLOCK-----"];
    let mut from = 0usize;
    while let Some(rel) = trimmed[from..].find(BEGIN) {
        let start = from + rel;
        let after_begin = start + BEGIN.len();
        for &end_marker in ENDS {
            let max_end = trimmed.len().min(after_begin + 32 + end_marker.len());
            let mut win_end = max_end;
            while win_end < trimmed.len() && !trimmed.is_char_boundary(win_end) {
                win_end += 1;
            }
            let window = &trimmed[after_begin..win_end.min(trimmed.len())];
            if let Some(end_rel) = window.find(end_marker) {
                let label = &window[..end_rel];
                if label.len() <= 32
                    && label.bytes().all(|b| {
                        b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b' ' | b'-')
                    })
                {
                    let end_pos = after_begin + end_rel + end_marker.len();
                    let before_ch = start
                        .checked_sub(1)
                        .and_then(|i| trimmed.as_bytes().get(i))
                        .copied();
                    let after_ch = trimmed.as_bytes().get(end_pos).copied();
                    let bare_quoted_const =
                        matches!(before_ch, Some(b'"' | b'\'' | b'`')) && before_ch == after_ch;
                    if !bare_quoted_const
                        && !is_anchored_regex_pem_pattern(trimmed, start)
                        && !is_quoted_pem_stub_literal(trimmed, start, end_pos)
                    {
                        return true;
                    }
                }
            }
        }
        from = after_begin;
    }
    false
}

/// Exempt single-line quoted documentation/test stub literals that carry no
/// real key material:
/// 1. Ellipsis placeholder (a quoted PEM header followed by `\n...`), ending at the matching quote.
/// 2. Closed single-line stub (quoted PEM `BEGIN` + short stub + `END` on one line)
///    where both `BEGIN` and `END` sit inside the same single-line quoted literal
///    and the body between them has no contiguous base64 run of 32+ characters
///    (the shortest real PEM private key is Ed25519 PKCS#8 at 64 base64 chars).
///
/// Multi-line PEM blocks, unclosed headers with non-ellipsis text, and any
/// single-line PEM containing >= 32 contiguous base64 chars STILL BLOCK.
fn is_quoted_pem_stub_literal(trimmed: &str, start: usize, end_pos: usize) -> bool {
    let bytes = trimmed.as_bytes();
    // Locate the enclosing quote opening immediately before `start` (allowing an
    // escaped newline prefix like `b"\n-----BEGIN ..."` or `KEY='-----BEGIN ...'`).
    let quote = match start.checked_sub(1).and_then(|i| bytes.get(i)).copied() {
        Some(q @ (b'"' | b'\'' | b'`')) => q,
        Some(b'n')
            if start >= 3
                && bytes[start - 2] == b'\\'
                && matches!(bytes[start - 3], b'"' | b'\'' | b'`') =>
        {
            bytes[start - 3]
        }
        _ => return false,
    };
    let tail = &trimmed[end_pos..];
    let Some(close_rel) = find_unescaped_quote(tail, quote) else {
        return false;
    };
    let inside = &tail[..close_rel];
    // Case 1: Ellipsis doc placeholder immediately after the header (`\n...`, `\\n...`, `...`).
    let norm = inside.trim_start_matches(['\\', 'n', 'r', ' ']);
    if norm == "..." {
        return true;
    }
    // Case 2: Closed single-line stub (`-----END ...-----` inside the same quote)
    // with no >= 32-char base64 run in the body.
    if let Some(end_marker_pos) = inside.find("-----END ") {
        let body = &inside[..end_marker_pos];
        if !has_long_base64_run(body, 32) {
            return true;
        }
    }
    false
}

fn find_unescaped_quote(s: &str, quote: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == quote {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn is_anchored_regex_pem_pattern(trimmed: &str, start: usize) -> bool {
    let prefix = &trimmed[..start];
    let Some(body) = [
        ("'''^", "'''", true),
        ("\"\"\"^", "\"\"\"", true),
        ("'^", "'", false),
        ("\"^", "\"", false),
    ]
    .iter()
    .find_map(|&(open, close, allow_prefix)| {
        let open_pos = prefix.rfind(open)?;
        let before_marker = &prefix[open_pos + open.len()..];
        if (!allow_prefix && !before_marker.is_empty()) || before_marker.contains(close) {
            return None;
        }
        let close_rel = trimmed[start..].find(close)?;
        Some(&trimmed[open_pos + open.len()..start + close_rel])
    }) else {
        return false;
    };
    !has_long_base64_run(body, 32)
}

fn has_long_base64_run(s: &str, min_len: usize) -> bool {
    let mut run = 0usize;
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=') {
            run += 1;
            if run >= min_len {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// High-confidence secret detectors that still block on example/template files
/// (PEM private keys, prefixed vendor keys, non-demo JWTs, and production URLs
/// with embedded plaintext credentials).
fn scan_line_high_confidence(trimmed: &str) -> Option<SecretMatch> {
    if has_pem_private_key_header(trimmed) {
        return Some(SecretMatch {
            label: PEM_PRIVATE_KEY_LABEL,
        });
    }
    if let Some(label) = find_prefixed_secret(trimmed) {
        return Some(SecretMatch { label });
    }
    if has_jwt(trimmed) {
        return Some(SecretMatch {
            label: "signed JSON Web Token",
        });
    }
    if has_embedded_url_secret(trimmed) {
        return Some(SecretMatch {
            label: "URL with embedded plaintext credentials",
        });
    }
    None
}

/// Detect whether `line` contains a hardcoded secret or private key header.
pub fn scan_line(line: &str) -> Option<SecretMatch> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(high) = scan_line_high_confidence(trimmed) {
        return Some(high);
    }
    if has_odbc_or_env_secret(trimmed) {
        return Some(SecretMatch {
            label: "hardcoded password or secret assignment",
        });
    }
    if has_auth_header_secret(trimmed) {
        return Some(SecretMatch {
            label: "hardcoded Authorization header credential",
        });
    }
    None
}

fn contains_directive_token(line: &str, directive: &str) -> bool {
    let bytes = line.as_bytes();
    let dlen = directive.len();
    let mut from = 0usize;
    while let Some(rel) = line[from..].find(directive) {
        let pos = from + rel;
        let after = pos + dlen;
        let boundary_before = pos == 0
            || !(bytes[pos - 1].is_ascii_alphanumeric() || matches!(bytes[pos - 1], b'_' | b'-'));
        let boundary_after = bytes
            .get(after)
            .is_none_or(|&b| !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')));
        if boundary_before && boundary_after {
            return true;
        }
        from = after;
    }
    false
}

fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with('#')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("--")
        || trimmed.starts_with(';')
        || trimmed.starts_with("<!--")
}

/// Whether `line` contains an inline `gitgo:ignore` directive (not `gitgo:ignore-next-line`).
pub fn has_inline_ignore_directive(line: &str) -> bool {
    contains_directive_token(line, "gitgo:ignore")
}

/// Whether `line` is a comment containing `gitgo:ignore-next-line`.
pub fn has_ignore_next_line_directive(line: &str) -> bool {
    let trimmed = line.trim();
    is_comment_line(trimmed) && contains_directive_token(trimmed, "gitgo:ignore-next-line")
}

/// Scan `content` strictly for non-suppressible PEM/PGP private key headers,
/// ignoring inline `gitgo:ignore` directives and path-type heuristics.
pub fn scan_pem_private_keys(path: &str, content: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        if out.len() >= MAX_SECRET_FINDINGS_PER_FILE {
            break;
        }
        let trimmed = line.trim();
        if !trimmed.is_empty() && has_pem_private_key_header(trimmed) {
            out.push(Finding {
                rule_code: "sec:secret_content".to_owned(),
                pattern_key: "secret_content".to_owned(),
                severity: Severity::Block,
                path: path.to_owned(),
                line: idx + 1,
                title: "Hardcoded credential, API token, or private key".to_owned(),
                detail: format!("Detected {PEM_PRIVATE_KEY_LABEL} (redacted)."),
            });
        }
    }
    out
}

/// Scan full file text for hardcoded credentials (never exposes raw secret bytes).
///
/// Honors `gitgo:ignore` on the same line and `gitgo:ignore-next-line` on an
/// immediately preceding comment line for `sec:secret_content` findings, except
/// PEM private key headers which are never suppressible. On example/template
/// paths (`.example`, `.sample`, `.template`, `.dist`), generic heuristic
/// env/header assignments are skipped while high-confidence vendor keys, PEM
/// private keys, real JWTs, and production URL passwords still block.
pub fn scan_content(path: &str, content: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let example_path = crate::is_example_or_template_path(path);
    let mut ignore_next = false;
    for (idx, line) in content.lines().enumerate() {
        let suppress_this = ignore_next || has_inline_ignore_directive(line);
        ignore_next = has_ignore_next_line_directive(line);
        if out.len() >= MAX_SECRET_FINDINGS_PER_FILE {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let matched = if example_path {
            scan_line_high_confidence(trimmed)
        } else {
            scan_line(line)
        };
        if let Some(m) = matched {
            if suppress_this && m.label != PEM_PRIVATE_KEY_LABEL {
                continue;
            }
            out.push(Finding {
                rule_code: "sec:secret_content".to_owned(),
                pattern_key: "secret_content".to_owned(),
                severity: Severity::Block,
                path: path.to_owned(),
                line: idx + 1,
                title: "Hardcoded credential, API token, or private key".to_owned(),
                detail: format!("Detected {} (redacted).", m.label),
            });
        }
    }
    out
}

/// Redact all recognized secrets across multi-line text, preserving line breaks.
pub fn redact_text(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut total = 0usize;
    let mut pem_lines_left = 0usize;
    for line in text.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        let trimmed = body.trim();
        if has_pem_private_key_header(trimmed) {
            pem_lines_left = if trimmed.contains("-----END ") {
                0
            } else {
                MAX_PEM_BLOCK_LINES
            };
            out.push_str(MASK);
            out.push_str(nl);
            total += 1;
            continue;
        }
        if pem_lines_left > 0 {
            if trimmed.contains("-----END ") {
                pem_lines_left = 0;
                out.push_str(MASK);
                out.push_str(nl);
                continue;
            }
            if looks_like_pem_body_line(trimmed) {
                pem_lines_left -= 1;
                out.push_str(MASK);
                out.push_str(nl);
                continue;
            }
            pem_lines_left = 0;
        }
        let (redacted, count) = redact_line(body);
        total += count;
        out.push_str(&redacted);
        out.push_str(nl);
    }
    (out, total)
}

fn looks_like_pem_body_line(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    // PEM headers (`Proc-Type:`, `DEK-Info:`) or base64 body lines.
    trimmed.starts_with("Proc-Type:")
        || trimmed.starts_with("DEK-Info:")
        || trimmed.starts_with("Version:")
        || trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

/// Redact secrets on one line in guaranteed O(n) time and return
/// `(redacted_line, count)`.
pub fn redact_line(line: &str) -> (String, usize) {
    if has_pem_private_key_header(line.trim()) {
        return (MASK.to_owned(), 1);
    }
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut count = 0usize;
    let mut copied = 0usize;
    let mut i = 0usize;
    let mut skip_jwt_until = 0usize;
    let mut skip_no_digit_until = 0usize;
    let mut skip_no_digit_dot_until = 0usize;
    let mut skip_long_placeholder_until = 0usize;

    while i < bytes.len() {
        if is_boundary_before(bytes, i) {
            let mut matched = false;
            for rule in PREFIX_RULES {
                let skip_for_rule = if rule.allow_dot {
                    skip_no_digit_dot_until
                } else {
                    skip_no_digit_until
                };
                if rule.require_digit && i < skip_for_rule {
                    continue;
                }
                if i < skip_long_placeholder_until && rule.allow_dot {
                    continue;
                }
                if bytes[i..].starts_with(rule.prefix.as_bytes()) {
                    let start = i + rule.prefix.len();
                    let suffix_len = token_run_len(&bytes[start..], rule.allow_dot);
                    let run_end = start + suffix_len;
                    if suffix_len >= rule.min_suffix {
                        let suffix = &line[start..run_end];
                        let digit_ok =
                            !rule.require_digit || suffix.bytes().any(|b| b.is_ascii_digit());
                        if !digit_ok {
                            if rule.allow_dot {
                                skip_no_digit_dot_until = skip_no_digit_dot_until.max(run_end);
                            } else {
                                skip_no_digit_until = skip_no_digit_until.max(run_end);
                            }
                            continue;
                        }
                        if is_placeholder(suffix) {
                            if suffix_len > 256 {
                                let segment_end = if rule.allow_dot {
                                    bytes[start..run_end]
                                        .iter()
                                        .position(|&b| b == b'.')
                                        .map_or(run_end, |rel| start + rel)
                                } else {
                                    run_end
                                };
                                skip_long_placeholder_until =
                                    skip_long_placeholder_until.max(segment_end);
                            }
                            continue;
                        }
                        if !is_all_same_char(suffix) {
                            out.push_str(&line[copied..i]);
                            out.push_str(MASK);
                            i = run_end;
                            copied = i;
                            count += 1;
                            matched = true;
                            break;
                        }
                    }
                }
            }
            if matched {
                continue;
            }

            // O(n) JWT scan with monotonic high-water mark `skip_jwt_until`.
            if i >= skip_jwt_until && bytes[i..].starts_with(b"eyJ") {
                let (jwt_span, scanned_end) = scan_jwt_run(bytes, i);
                skip_jwt_until = scanned_end;
                if let Some((s, e)) = jwt_span {
                    out.push_str(&line[copied..s]);
                    out.push_str(MASK);
                    i = e;
                    copied = e;
                    count += 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    out.push_str(&line[copied..]);

    // Single-pass span redaction for URLs, Authorization headers, ODBC/env secrets.
    let (out, url_count) = redact_url_passwords(&out);
    let (out, auth_count) = redact_auth_headers(&out);
    let (out, kv_count) = redact_odbc_and_env(&out);
    (out, count + url_count + auth_count + kv_count)
}

fn is_jwt_seg_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_boundary_before(bytes: &[u8], pos: usize) -> bool {
    pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_')
}

fn token_run_len(slice: &[u8], allow_dot: bool) -> usize {
    let mut len = slice
        .iter()
        .take_while(|&&b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-') || (allow_dot && b == b'.')
        })
        .count();
    while allow_dot && len > 0 && slice[len - 1] == b'.' {
        len -= 1;
    }
    len
}

fn is_all_same_char(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return true;
    };
    chars.all(|c| c == first)
}

fn find_prefixed_secret(line: &str) -> Option<&'static str> {
    let bytes = line.as_bytes();
    for rule in PREFIX_RULES {
        let pbytes = rule.prefix.as_bytes();
        let mut from = 0usize;
        let mut skip_until = 0usize;
        while let Some(rel) = line[from..].find(rule.prefix) {
            let pos = from + rel;
            let start = pos + pbytes.len();
            if pos >= skip_until && is_boundary_before(bytes, pos) {
                let suffix_len = token_run_len(&bytes[start..], rule.allow_dot);
                let run_end = start + suffix_len;
                if suffix_len >= rule.min_suffix {
                    let suffix = &line[start..run_end];
                    let digit_ok =
                        !rule.require_digit || suffix.bytes().any(|b| b.is_ascii_digit());
                    if !digit_ok || is_all_same_char(suffix) {
                        // Neither digits nor character diversity can appear inside this run.
                        skip_until = run_end;
                    } else if is_placeholder(suffix) {
                        if suffix_len > 256 {
                            skip_until = if rule.allow_dot {
                                bytes[start..run_end]
                                    .iter()
                                    .position(|&b| b == b'.')
                                    .map_or(run_end, |rel| start + rel)
                            } else {
                                run_end
                            };
                        }
                    } else {
                        return Some(rule.label);
                    }
                }
            }
            from = start.max(skip_until);
            if from >= line.len() {
                break;
            }
        }
    }
    None
}

/// Published demo tokens, compared whole, signature included: a real key
/// that reuses a demo payload (`"iss": "supabase-demo"`) is still a secret.
/// Each is signed with a secret its publisher prints in the docs.
const DEMO_JWTS: &[&str] = &[
    // Supabase CLI local `anon` and `service_role` keys.
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6ImFub24iLCJleHAiOjE5ODM4MTI5OTZ9.CRXP1A7WOeoJeXxjNni43kdQwgnWNReilDMblYTn_I0",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6MTk4MzgxMjk5Nn0.EGIM96RAZx35lJzdJsyH-qQwv8Hdp7fsn3W0YpN81IU",
    // jwt.io example tokens, older and current.
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWUsImlhdCI6MTUxNjIzOTAyMn0.KMUFsIDTnFmyG3nMiGM6H9FNFUROf3wh7SmqJp-QV30",
];

/// Whether `token` is one of the published demo JWTs ([`DEMO_JWTS`]),
/// signature included.
pub fn is_published_demo_jwt(token: &str) -> bool {
    DEMO_JWTS.contains(&token)
}

/// Guaranteed `O(run_len)` single-pass JWT scanner returning `(Option<(start, end)>, scanned_end)`.
fn scan_jwt_run(bytes: &[u8], start: usize) -> (Option<(usize, usize)>, usize) {
    let mut pos = start;
    let mut w = [(0usize, 0usize); 3];
    let mut w_len = 0usize;

    while pos < bytes.len() && (is_jwt_seg_byte(bytes[pos]) || bytes[pos] == b'.') {
        let seg_start = pos;
        while pos < bytes.len() && is_jwt_seg_byte(bytes[pos]) {
            pos += 1;
        }
        let seg_end = pos;

        if seg_end > seg_start {
            if w_len < 3 {
                w[w_len] = (seg_start, seg_end);
                w_len += 1;
            } else {
                w[0] = w[1];
                w[1] = w[2];
                w[2] = (seg_start, seg_end);
            }
            if w_len == 3 {
                let (s0, e0) = w[0];
                let (s1, e1) = w[1];
                let (s2, e2) = w[2];
                if e0 - s0 >= 10
                    && e1 - s1 >= 10
                    && e2 - s2 >= 10
                    && bytes[s0..e0].starts_with(b"eyJ")
                    && (e2 >= bytes.len()
                        || bytes[e2] != b'.'
                        || !bytes.get(e2 + 1).is_some_and(|&b| is_jwt_seg_byte(b)))
                    && !DEMO_JWTS.iter().any(|d| d.as_bytes() == &bytes[s0..e2])
                {
                    return (Some((s0, e2)), pos);
                }
            }
        } else {
            w_len = 0;
        }

        if pos < bytes.len() && bytes[pos] == b'.' {
            pos += 1;
        }
    }

    (None, pos.max(start + 1))
}

fn has_jwt(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut from = 0usize;
    let mut skip_until = 0usize;
    while let Some(rel) = line[from..].find("eyJ") {
        let pos = from + rel;
        if pos >= skip_until && is_boundary_before(bytes, pos) {
            let (found, scanned_end) = scan_jwt_run(bytes, pos);
            skip_until = scanned_end;
            if found.is_some() {
                return true;
            }
        }
        from = pos + 3;
    }
    false
}

const URL_SCHEMES: &[&str] = &[
    "postgres://",
    "postgresql://",
    "cockroachdb://",
    "mysql://",
    "mariadb://",
    "mssql://",
    "mongodb://",
    "mongodb+srv://",
    "redis://",
    "rediss://",
    "amqp://",
    "amqps://",
    "smtp://",
    "smtps://",
    "ftp://",
    "sftp://",
    "ldaps://",
    "http://",
    "https://",
];

fn is_local_or_example_host(host: &str) -> bool {
    let bare = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        host.split(':').next().unwrap_or(host)
    };
    let h = bare.to_ascii_lowercase();
    matches!(
        h.as_str(),
        "localhost"
            | "127.0.0.1"
            | "::1"
            | "host"
            | "example"
            | "example.com"
            | "example.org"
            | "example.net"
    ) || h.ends_with(".example")
        || h.ends_with(".example.com")
        || h.ends_with(".invalid")
        || h.rsplit('.').next() == Some("test")
}

fn find_authority_end(rest: &str) -> usize {
    let mut in_brackets = false;
    for (i, c) in rest.char_indices() {
        if c == '[' {
            in_brackets = true;
        } else if c == ']' {
            if in_brackets {
                in_brackets = false;
            } else {
                return i;
            }
        } else if c.is_whitespace()
            || matches!(
                c,
                '/' | '?' | '#' | '"' | '\'' | '`' | ')' | '}' | ',' | ';'
            )
        {
            return i;
        }
    }
    rest.len()
}

fn apply_redaction_spans(line: &str, mut spans: Vec<(usize, usize)>) -> (String, usize) {
    if spans.is_empty() {
        return (line.to_owned(), 0);
    }
    spans.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut out = String::with_capacity(line.len());
    let mut copied = 0usize;
    let mut count = 0usize;
    for (s, e) in spans {
        if s < copied || e <= s || e > line.len() {
            continue;
        }
        out.push_str(&line[copied..s]);
        out.push_str(MASK);
        copied = e;
        count += 1;
    }
    out.push_str(&line[copied..]);
    (out, count)
}

/// Detect `scheme://user:password@host` (or `scheme://:password@host`) embedded
/// credentials, ignoring placeholders, RFC 2606 example domains, and loopback
/// local-dev URLs.
pub fn has_embedded_url_secret(line: &str) -> bool {
    if !line.contains("://") || !line.contains('@') {
        return false;
    }
    let lower = line.to_ascii_lowercase();
    for scheme in URL_SCHEMES {
        let mut from = 0usize;
        while let Some(rel) = lower[from..].find(scheme) {
            let start = from + rel + scheme.len();
            let rest = &line[start..];
            let authority_end = find_authority_end(rest);
            let authority = &rest[..authority_end];
            if let Some((userinfo, host)) = authority.rsplit_once('@')
                && !host.is_empty()
                && !is_local_or_example_host(host)
                && let Some((_, pass)) = userinfo.split_once(':')
                && !pass.is_empty()
                && !is_placeholder(pass)
            {
                return true;
            }
            from = start + authority_end;
        }
    }
    false
}

fn redact_url_passwords(line: &str) -> (String, usize) {
    if !line.contains("://") || !line.contains('@') {
        return (line.to_owned(), 0);
    }
    let lower = line.to_ascii_lowercase();
    let mut spans = Vec::new();
    for scheme in URL_SCHEMES {
        let mut from = 0usize;
        while let Some(rel) = lower[from..].find(scheme) {
            let start = from + rel + scheme.len();
            let rest = &line[start..];
            let authority_end = find_authority_end(rest);
            let authority = &rest[..authority_end];
            if let Some((userinfo, host)) = authority.rsplit_once('@')
                && !host.is_empty()
                && let Some((user, pass)) = userinfo.split_once(':')
                && !pass.is_empty()
                && pass != MASK
                && !is_placeholder(pass)
            {
                let pass_start = start + user.len() + 1;
                spans.push((pass_start, pass_start + pass.len()));
            }
            from = start + authority_end;
        }
    }
    apply_redaction_spans(line, spans)
}

/// Detect ODBC/libpq `Server=...;Password=...;` / `host=... password=...` or
/// hardcoded `*_SECRET="..."` / `*_API_KEY=...` assignments while excluding
/// code type annotations and variable expressions.
pub fn has_odbc_or_env_secret(line: &str) -> bool {
    find_odbc_secret_span(line).is_some() || find_env_secret_span(line).is_some()
}

fn redact_odbc_and_env(line: &str) -> (String, usize) {
    let mut spans = Vec::new();
    if let Some(span) = find_odbc_secret_span(line) {
        spans.push(span);
    }
    if let Some(span) = find_env_secret_span(line) {
        spans.push(span);
    }
    apply_redaction_spans(line, spans)
}

fn find_odbc_secret_span(line: &str) -> Option<(usize, usize)> {
    let lower_full = line.to_ascii_lowercase();
    let has_conn_cue = lower_full.contains("server=")
        || lower_full.contains("data source=")
        || lower_full.contains("uid=")
        || lower_full.contains("user id=")
        || lower_full.contains("driver=")
        || (lower_full.contains("host=")
            && (lower_full.contains("user=")
                || lower_full.contains("dbname=")
                || lower_full.contains("port=")));
    if !has_conn_cue {
        return None;
    }
    let sep = if line.contains(';') { ';' } else { ' ' };
    let mut offset = 0usize;
    for part in line.split(sep) {
        let part_start = offset;
        offset += part.len() + 1;
        let Some(eq_idx) = part.find('=') else {
            continue;
        };
        let key = part[..eq_idx].trim().trim_matches(['"', '\'']);
        if !(key.eq_ignore_ascii_case("password") || key.eq_ignore_ascii_case("pwd")) {
            continue;
        }
        let val_slice = &part[eq_idx + 1..];
        let trimmed_start = val_slice.len() - val_slice.trim_start().len();
        let after_ws = &val_slice[trimmed_start..];
        let trimmed_end = after_ws.trim_end_matches(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ',' | ';')
        });
        let val = trimmed_end.trim_start_matches(['"', '\'']);
        let lead_q = trimmed_end.len() - val.len();
        if val.len() >= 4
            && val != MASK
            && !val.contains(char::is_whitespace)
            && !is_placeholder(val)
        {
            let s = part_start + eq_idx + 1 + trimmed_start + lead_q;
            return Some((s, s + val.len()));
        }
    }
    None
}

fn strip_inline_comment(rhs: &str) -> &str {
    let bytes = rhs.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if q == b'"' && b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            in_quote = Some(b);
        } else if b == b'#' || (b == b'/' && bytes.get(i + 1) == Some(&b'/')) {
            return rhs[..i].trim_end();
        }
        i += 1;
    }
    rhs
}

#[allow(
    clippy::too_many_lines,
    reason = "parses multi-language env/config/code secret assignments with comment and type-annotation stripping"
)]
fn find_env_secret_span(line: &str) -> Option<(usize, usize)> {
    let lead_ws = line.len() - line.trim_start().len();
    let trimmed = line[lead_ws..].trim_end();
    // Strip common declaration modifiers (`pub`, `export`, `const`, `static`, `let`, `mut`, `var`).
    let mut body_offset = lead_ws;
    let mut body = trimmed;
    loop {
        let rest = if let Some(r) = body.strip_prefix("pub(crate) ") {
            r
        } else if let Some(r) = body.strip_prefix("pub(super) ") {
            r
        } else if let Some(r) = body.strip_prefix("pub ") {
            r
        } else if let Some(r) = body.strip_prefix("export ") {
            r
        } else if let Some(r) = body.strip_prefix("static ") {
            r
        } else if let Some(r) = body.strip_prefix("const ") {
            r
        } else if let Some(r) = body.strip_prefix("let ") {
            r
        } else if let Some(r) = body.strip_prefix("mut ") {
            r
        } else if let Some(r) = body.strip_prefix("var ") {
            r
        } else {
            break;
        };
        let ws = rest.len() - rest.trim_start().len();
        body_offset += (body.len() - rest.len()) + ws;
        body = rest.trim_start();
    }

    // Prefer `=` (handling typed declarations `API_KEY: &str = "..."` and Go `:=`),
    // falling back to `:` for JSON/YAML/object literals.
    let (idx, sep, key_part) = if let Some(e) = body.find('=') {
        if body
            .as_bytes()
            .get(e + 1)
            .is_some_and(|&b| matches!(b, b'=' | b'>'))
            || (e > 0 && matches!(body.as_bytes()[e - 1], b'!' | b'<' | b'>'))
        {
            return None;
        }
        let lhs = body[..e].trim_end_matches(':').trim();
        let name = lhs.split(':').next().unwrap_or(lhs).trim();
        (e, '=', name)
    } else {
        let c = body.find(':')?;
        if body.as_bytes().get(c + 1) == Some(&b':') {
            return None;
        }
        (c, ':', body[..c].trim())
    };

    let raw_key = key_part.trim_matches(['"', '\'']);
    if raw_key.is_empty()
        || !raw_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return None;
    }
    let key_upper = normalize_secret_key_name(raw_key);
    let is_meta_key = key_upper.starts_with("ENV_")
        || [
            "_ID", "_NAME", "_PATH", "_FILE", "_HOST", "_PORT", "_URL", "_URI", "_HEADER", "_ENV",
            "_VAR", "_LEN", "_LENGTH", "_TTL", "_KEY_ID", "_HASH", "_COUNT",
        ]
        .iter()
        .any(|suf| key_upper.ends_with(suf));
    let is_secret_key = !is_meta_key
        && (matches!(
            key_upper.as_str(),
            "API_KEY"
                | "SECRET"
                | "SECRET_KEY"
                | "PRIVATE_KEY"
                | "ACCESS_KEY"
                | "CLIENT_SECRET"
                | "DB_PASSWORD"
                | "PASSWORD"
                | "TOKEN"
        ) || [
            "_API_KEY",
            "_SECRET",
            "_SECRET_KEY",
            "_PRIVATE_KEY",
            "_ACCESS_KEY",
            "_PASSWORD",
            "_TOKEN",
        ]
        .iter()
        .any(|suf| key_upper.ends_with(suf)));
    if !is_secret_key {
        return None;
    }

    let after_sep = &body[idx + 1..];
    let rhs_lead = after_sep.len() - after_sep.trim_start().len();
    let rhs_no_comment = strip_inline_comment(&after_sep[rhs_lead..]);
    let rhs_raw = rhs_no_comment.trim_end_matches([',', ';']).trim_end();
    let is_quoted = (rhs_raw.starts_with('"') && rhs_raw.ends_with('"') && rhs_raw.len() >= 2)
        || (rhs_raw.starts_with('\'') && rhs_raw.ends_with('\'') && rhs_raw.len() >= 2);
    if !is_quoted
        && (rhs_raw.contains(['<', '>', '(', ')', '[', ']', '{', '}', '.'])
            || rhs_raw.contains("::")
            || rhs_raw.contains("=>")
            || (sep == ':' && !rhs_raw.bytes().any(|b| b.is_ascii_digit())))
    {
        return None;
    }
    let val = if is_quoted {
        &rhs_raw[1..rhs_raw.len() - 1]
    } else {
        rhs_raw
    };
    if val.len() < 8
        || val == MASK
        || val.contains(char::is_whitespace)
        || val.contains("://")
        || (!is_quoted && val.contains(['(', ')', '[', ']', '{', '}', '<', '>']))
        || is_placeholder(val)
        || is_all_same_char(val)
        || is_env_var_name_constant(val)
    {
        return None;
    }
    let has_alpha = val.bytes().any(|b| b.is_ascii_alphabetic());
    let has_digit = val.bytes().any(|b| b.is_ascii_digit());
    if !(has_alpha && (has_digit || (is_quoted && val.len() >= 16))) {
        return None;
    }
    let val_start = body_offset + idx + 1 + rhs_lead + usize::from(is_quoted);
    Some((val_start, val_start + val.len()))
}

/// Normalize `snake_case`, `kebab-case`, dotted, and `camelCase` identifier
/// names (e.g. `clientSecret` -> `CLIENT_SECRET`, `apiKeyId` -> `API_KEY_ID`)
/// so both `is_meta_key` and `is_secret_key` match uniformly across languages.
fn normalize_secret_key_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    let mut prev: Option<u8> = None;
    for b in raw.bytes() {
        if matches!(b, b'-' | b'.') {
            out.push('_');
            prev = Some(b'_');
            continue;
        }
        if b.is_ascii_uppercase() && prev.is_some_and(|p| p.is_ascii_lowercase()) {
            out.push('_');
        }
        out.push(b.to_ascii_uppercase() as char);
        prev = Some(b);
    }
    out
}

/// Identifies `SCREAMING_SNAKE_CASE` environment-variable name constants such as
/// `"GITGO_HOSTED_LLM_API_KEY"` or `"STRIPE_WEBHOOK_SECRET"` so code defining
/// env-var names is not flagged as a hardcoded secret.
fn is_env_var_name_constant(val: &str) -> bool {
    let looks_like_ident = val.contains('_')
        && val.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
        && val
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    looks_like_ident
        && [
            "_KEY",
            "_TOKEN",
            "_SECRET",
            "_PASSWORD",
            "_PASSWD",
            "_CREDENTIAL",
            "_CREDENTIALS",
            "_DSN",
            "_URL",
            "_URI",
            "_AUTH",
        ]
        .iter()
        .any(|suf| val.ends_with(suf))
}

fn find_auth_header_spans(line: &str) -> Vec<(usize, usize)> {
    let lower = line.to_ascii_lowercase();
    if !lower.contains("authorization") {
        return Vec::new();
    }
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    for scheme in ["bearer", "basic", "apikey", "token"] {
        let mut from = 0usize;
        while let Some(rel) = lower[from..].find(scheme) {
            let pos = from + rel;
            let after_scheme = pos + scheme.len();
            let ws_start = bytes.get(after_scheme).copied();
            if is_boundary_before(bytes, pos) && matches!(ws_start, Some(b' ' | b'\t')) {
                let ws_len = bytes[after_scheme..]
                    .iter()
                    .take_while(|&&b| b == b' ' || b == b'\t')
                    .count();
                let tok_start = after_scheme + ws_len;
                let tok_len = bytes[tok_start..]
                    .iter()
                    .take_while(|&&b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
                    })
                    .count();
                if tok_len >= 20 {
                    let tok = &line[tok_start..tok_start + tok_len];
                    if tok != MASK && !is_placeholder(tok) && !is_all_same_char(tok) {
                        spans.push((tok_start, tok_start + tok_len));
                    }
                }
                from = tok_start + tok_len;
            } else {
                from = after_scheme;
            }
            if from >= lower.len() {
                break;
            }
        }
    }
    spans
}

fn has_auth_header_secret(line: &str) -> bool {
    !find_auth_header_spans(line).is_empty()
}

fn redact_auth_headers(line: &str) -> (String, usize) {
    let spans = find_auth_header_spans(line);
    apply_redaction_spans(line, spans)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_redacts_vendor_sendgrid_and_gitgo_tokens() {
        let resend = format!("RESEND_API_KEY={}", "re_AbCdEf1234567890GhIjKlMnOpQr");
        assert!(scan_line(&resend).is_some());
        let (masked, count) = redact_line(&resend);
        assert_eq!(count, 1);
        assert_eq!(masked, "RESEND_API_KEY=[redacted]");

        let sg = format!(
            "SENDGRID_KEY={}",
            "SG.abcdefghijklmnopqrstuv.1234567890abcdefghijklmnopqrstuvwxyz"
        );
        assert!(scan_line(&sg).is_some());
        let (sg_masked, sg_cnt) = redact_line(&sg);
        assert_eq!(sg_cnt, 1);
        assert_eq!(sg_masked, "SENDGRID_KEY=[redacted]");

        let gitgo_key = format!("key = {}", "ak_abcdefghijklmnopqrstuvwxyz0123456789ABCDE");
        assert!(scan_line(&gitgo_key).is_some());

        // Safe code identifiers, Rust struct fields, and placeholders must never trigger.
        assert!(scan_line("fn npm_scoped_names_stay_one_segment() {}").is_none());
        assert!(scan_line("secret_key: Zeroizing<String>,").is_none());
        assert!(scan_line("operator_token: parts.operator_token,").is_none());
        assert!(scan_line("password = input.password;").is_none());
        assert!(scan_line("API_KEY = \"${MY_API_KEY}\"").is_none());
        assert!(scan_line("DB_PASSWORD = \"placeholder_12345\"").is_none());
    }

    #[test]
    fn detects_jwt_redis_url_and_resists_quadratic_jwt_dos() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c.";
        assert!(scan_line(jwt).is_some());

        assert!(
            scan_line("DATABASE_URL=postgres://admin:s3cr3tP4ss@db.internal:5432/app").is_some()
        );
        assert!(scan_line("REDIS_URL=redis://:s3cr3tP4ss@cache.internal:6379/0").is_some());
        assert!(
            scan_line("DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres")
                .is_none()
        );
        assert!(
            scan_line("DATABASE_URL=postgres://admin:${DB_PASS}@db.internal:5432/app").is_none()
        );
        assert!(scan_line("// https://oauth2:TOKEN@host/org/repo").is_none());
        assert!(scan_line("/// `http://127.0.0.1:80@evil.example`").is_none());
        assert!(scan_line("re.compile(r\"-----BEGIN [A-Z ]*PRIVATE KEY-----\")").is_none());
        assert!(scan_line("const H: &str = \"-----BEGIN PRIVATE KEY-----\";").is_none());
        assert!(scan_line("-----BEGIN RSA PRIVATE KEY-----").is_some());
        let gitleaks_allowlist_rx = format!(
            "'''^{}RSA PRIVATE KEY-----\\\\nMIIEowIBAAKCAQEA\\\\n{}RSA PRIVATE KEY-----'''",
            "-----BEGIN ", "-----END "
        );
        assert!(scan_line(&gitleaks_allowlist_rx).is_none());
        let smuggled = format!(
            "'''^{}RSA PRIVATE KEY-----\\\\n{}'''",
            "-----BEGIN ", "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIB"
        );
        assert!(scan_line(&smuggled).is_some());

        // Adversarial O(n^2) JWT regression guard: must complete in milliseconds.
        let evil = "-eyJ".repeat(65_536);
        let t0 = std::time::Instant::now();
        assert!(scan_line(&evil).is_none());
        let (_, cnt) = redact_line(&evil);
        assert_eq!(cnt, 0);
        assert!(t0.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn handles_trailing_and_multibyte_auth_headers_ipv6_and_query_urls() {
        // Trailing scheme or multibyte UTF-8 right after scheme must never panic.
        for edge in [
            "Authorization: Bearer ",
            "Authorization: Bearer",
            "Authorization: Bearer é",
            "Authorization: Basic 日本語 Bearer ",
        ] {
            let (masked, cnt) = redact_line(edge);
            assert_eq!(cnt, 0);
            assert_eq!(masked, edge);
        }
        // IPv6 loopback URL is local and must not be flagged; query `@` must not confuse authority.
        assert!(scan_line("DATABASE_URL=postgres://admin:s3cr3tP4ss@[::1]:5432/app").is_none());
        assert!(
            scan_line("DATABASE_URL=postgres://admin:s3cr3tP4ss@db.prod.internal?user=a@b.com")
                .is_some()
        );
        let (masked, cnt) =
            redact_line("DATABASE_URL=postgres://admin:s3cr3tP4ss@db.prod.internal?user=a@b.com");
        assert_eq!(cnt, 1);
        assert_eq!(
            masked,
            "DATABASE_URL=postgres://admin:[redacted]@db.prod.internal?user=a@b.com"
        );
    }

    #[test]
    fn recognizes_env_and_secret_manager_references() {
        for safe in [
            "secret = \"env(SUPABASE_AUTH_EXTERNAL_GITHUB_SECRET)\"",
            "secret = \"env( SUPABASE_AUTH_EXTERNAL_GITHUB_SECRET )\"",
            "s3_secret_access_key = \"env(S3_SECRET_ACCESS_KEY)\"",
            "s3_secret_access_key = 'env(S3_SECRET_ACCESS_KEY)'",
            "S3_SECRET_ACCESS_KEY=env(S3_SECRET_ACCESS_KEY)",
            "API_KEY = \"${SUPABASE_SERVICE_ROLE_KEY}\"",
            "STRIPE_SECRET_KEY = \"<YOUR_STRIPE_SECRET_KEY>\"",
            "DATABASE_URL=postgres://admin:<YOUR_DB_PASSWORD>@db.prod.internal:5432/app",
            "api_key = \"secret(prod/stripe/api_key)\"",
            "db_password = \"file(/run/secrets/db_password)\"",
            "client_secret = \"var(oauth_client_secret)\"",
            "api_key = \"ssm(/prod/app/api-key)\"",
            "api_key = \"op://Private/GitHub/token\"",
            "db_password = \"vault:secret/data/prod#password\"",
            "api_key = \"ssm://prod/stripe/key\"",
            "api_key = \"aws-sm://prod/stripe/key\"",
            "api_key = \"gcp-sm://projects/p/secrets/s/versions/latest\"",
            "api_key = \"arn:aws:secretsmanager:us-east-1:123456789012:secret:app/prod-AbCdEf\"",
            "api_key = \"process.env.STRIPE_API_KEY\"",
            "api_key = \"os.environ['STRIPE_API_KEY']\"",
            "api_key = 'os.environ[\"STRIPE_API_KEY\"]'",
            "api_key = \"os.getenv('STRIPE_API_KEY')\"",
            "api_key = \"Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')\"",
            "api_key = \"import.meta.env.VITE_API_KEY\"",
            "api_key = \"std::env::var('STRIPE_API_KEY')\"",
        ] {
            assert!(scan_line(safe).is_none(), "false positive on: {safe}");
        }

        // Real hardcoded secrets and prefixed vendor keys inside wrappers must still block.
        assert!(scan_line("secret = \"s3cr3tVal99887766\"").is_some());
        let wrapped_live = format!(
            "secret = \"env({}{})\"",
            "sk_live_", "AbCdEfGhIjKlMnOpQrStUvWx"
        );
        assert!(scan_line(&wrapped_live).is_some());
    }

    #[test]
    fn ignores_well_known_demo_jwts_but_blocks_real_jwts() {
        let supabase_demo = "NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6ImFub24iLCJleHAiOjE5ODM4MTI5OTZ9.CRXP1A7WOeoJeXxjNni43kdQwgnWNReilDMblYTn_I0";
        assert!(scan_line(supabase_demo).is_none());

        let quoted_supabase_demo = "SUPABASE_API_KEY=\"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6ImFub24iLCJleHAiOjE5ODM4MTI5OTZ9.CRXP1A7WOeoJeXxjNni43kdQwgnWNReilDMblYTn_I0\"";
        assert!(scan_line(quoted_supabase_demo).is_none());

        let jwt_io_demo = "TOKEN=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        assert!(scan_line(jwt_io_demo).is_none());

        let real_supabase_jwt = "SUPABASE_SERVICE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJvbGUiOiJzZXJ2aWNlX3JvbGUiLCJyZWYiOiJwcm9kMTIzNDUifQ.RealSignatureBytes1234567890abcd";
        assert!(scan_line(real_supabase_jwt).is_some());

        let cli_service_role = "SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6MTk4MzgxMjk5Nn0.EGIM96RAZx35lJzdJsyH-qQwv8Hdp7fsn3W0YpN81IU";
        assert!(scan_line(cli_service_role).is_none());
    }

    #[test]
    fn a_demo_payload_with_another_signature_is_a_secret() {
        // The CLI demo service_role payload, signed with some other key.
        let token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6MTk4MzgxMjk5Nn0.Zq3vN8sLkT1wXc5bYp0RmQh7JdUe2aFiGo4KsCtVyBn";
        assert!(scan_line(&format!("SUPABASE_SERVICE_ROLE_KEY={token}")).is_some());
        assert!(scan_line(&format!("key = \"{token}\"")).is_some());
        assert!(!is_placeholder(token));
        assert!(!is_published_demo_jwt(token));
        // A published one, with a byte of its signature changed.
        let jwt_io = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5d";
        assert!(scan_line(&format!("TOKEN={jwt_io}")).is_some());
        assert!(is_published_demo_jwt(&jwt_io.replace("w5d", "w5c")));
    }

    #[test]
    fn example_templates_skip_generic_heuristics_but_block_live_keys() {
        let example_only = "\
NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6ImFub24iLCJleHAiOjE5ODM4MTI5OTZ9.CRXP1A7WOeoJeXxjNni43kdQwgnWNReilDMblYTn_I0
JWT_SECRET=super-secret-jwt-token-with-at-least-32-chars-123
";
        let example_hits = scan_content(".env.local.example", example_only);
        assert!(example_hits.is_empty(), "{example_hits:?}");

        let live_key = format!(
            "STRIPE_SECRET_KEY={}{}\n",
            "sk_live_", "51Habcdefghijklmnop1234"
        );
        let hits = scan_content(".env.local.example", &live_key);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Block);

        let pem =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n";
        assert_eq!(scan_content("config.yaml.template", pem).len(), 1);

        let prod_url = "DATABASE_URL=postgres://admin:S3cr3tPass99@db.prod.internal:5432/app\n";
        assert_eq!(scan_content(".env.sample", prod_url).len(), 1);
    }

    #[test]
    fn honors_inline_ignore_directives_except_private_keys() {
        let content = "\
API_KEY = \"super_secret_12345678\" # gitgo:ignore
# gitgo:ignore-next-line
CLIENT_SECRET = \"another_secret_98765432\"
DB_PASSWORD = \"unsuppressed_secret_112233\"
";
        let hits = scan_content("src/config.toml", content);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].line, 4);

        // Private keys MUST NEVER be suppressed by gitgo:ignore or gitgo:ignore-next-line.
        let begin = "-----BEGIN ";
        let pem_suppressed = format!(
            "{begin}RSA PRIVATE KEY----- # gitgo:ignore\n\
             # gitgo:ignore-next-line\n\
             {begin}PRIVATE KEY-----\n"
        );
        let pem_hits = scan_content("src/keys.pem", &pem_suppressed);
        assert_eq!(pem_hits.len(), 2);
        assert_eq!(pem_hits[0].line, 1);
        assert_eq!(pem_hits[1].line, 3);
    }

    #[test]
    fn anchored_regex_pem_allows_gitleaks_rules_but_blocks_real_keys_and_spanning_bypass() {
        let begin = "-----BEGIN ";
        let end = "PRIVATE KEY-----";
        // Single-line gitleaks regex pattern with a short 16-char stub body.
        let regex_lit =
            format!("regexes = ['''^{begin}RSA {end}\\nMIIEowIBAAKCAQEA\\n-----END RSA {end}''']");
        assert!(
            scan_line(&regex_lit).is_none(),
            "false positive: {regex_lit}"
        );
        // Real >=32-char base64 key body inside an anchored regex MUST still block.
        let real_b64 = "MIIEpAIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyz";
        let sneaky = format!("'''^{begin}RSA {end}\\n{real_b64}\\n-----END RSA {end}'''");
        assert!(scan_line(&sneaky).is_some(), "missed key: {sneaky}");
        // Unclosed anchored regex (start of a multi-line PEM block) MUST still block.
        let unclosed = format!("'''^{begin}RSA {end}");
        assert!(
            scan_line(&unclosed).is_some(),
            "missed unclosed: {unclosed}"
        );
        // Single/double-quoted `'^` earlier on the line must not hide a separate PEM header.
        let spanning = format!("note = \"'^ok\"; key = \"{begin}{end}\\nMIIEow\" # don't");
        assert!(
            scan_line(&spanning).is_some(),
            "missed spanning bypass: {spanning}"
        );
    }

    #[test]
    fn pem_stub_literals_exempt_docs_and_short_tests_but_block_real_single_line_and_multiline_keys()
    {
        let begin = "-----BEGIN ";
        let end = "PRIVATE KEY-----";

        // Documentation/error ellipsis placeholders and closed tiny test stubs are NOT real keys.
        for safe in [
            format!("ASSERTION_PRIVATE_KEY='{begin}{end}\\n...'"),
            format!("ASSERTION_PRIVATE_KEY='{begin}{end}\\nMII...\\n-----END {end}\\n'"),
            format!("msg = \"wrap in quotes: KEY='{begin}{end}\\\\n...'\""),
            format!("from_pem(\"{begin}RSA {end}\\nAAAA\\n-----END RSA {end}\")"),
            format!("b\"\\n{begin}RSA {end}\\nabc\\n-----END RSA {end}\\n\""),
        ] {
            assert!(
                scan_line(&safe).is_none(),
                "false positive on PEM doc/test stub: {safe}"
            );
        }

        // Adversarial real keys MUST STILL BLOCK:
        // 1. Single-line closed PEM containing a real >= 32-char base64 key body (e.g. Ed25519 PKCS#8).
        let ed25519_b64 = "MC4CAQAwBQYDK2VwBCIEIH7pQ8xR2vK9mN4wL1zT6jF3cB5hA0dE8gU7yS2qW1xP";
        let single_line_real =
            format!("const K = \"{begin}{end}\\n{ed25519_b64}\\n-----END {end}\";");
        assert!(
            scan_line(&single_line_real).is_some(),
            "missed real single-line PEM key"
        );
        // 2. Unclosed single-line header with non-ellipsis content.
        let unclosed_real = format!("const K = \"{begin}{end}\\nMC4CAQAw\";");
        assert!(
            scan_line(&unclosed_real).is_some(),
            "missed unclosed PEM header"
        );
        // 3. Multi-line PEM block (even with short body on next line).
        let multiline = format!("{begin}RSA {end}\nAAAA\n-----END RSA {end}\n");
        assert_eq!(scan_content("src/key.pem", &multiline).len(), 1);
    }

    #[test]
    fn detects_camel_case_js_ts_secret_assignments_without_meta_key_false_positives() {
        for secret_line in [
            "export const customSecret = \"p9Qx8Lm2Zr7Vk4Wn1Jc6Yb5Hd3Tf0Ga\";",
            "const apiKey = \"live9876543210abcdef\";",
            "const clientSecret = \"x8Lm2Zr7Vk4Wn1Jc6Yb5\";",
            "let dbPassword = \"P4ssw0rd99887766!\";",
            "authToken: \"tok_9876543210abcdef\"",
        ] {
            assert!(
                scan_line(secret_line).is_some(),
                "missed camelCase secret: {secret_line}"
            );
        }
        for safe_line in [
            "const apiKeyId = \"key_1234567890abcdef\";",
            "const secretName = \"prod_stripe_secret_v1\";",
            "const tokenHash = \"a1b2c3d4e5f60718293a4b5c6d7e8f90\";",
            "const passwordLength = 32;",
            "const maxToken = 4096;",
            "const apiKey = process.env.API_KEY;",
            "const apiKey = \"<YOUR_API_KEY>\";",
            "const clientSecret = \"STRIPE_CLIENT_SECRET\";",
        ] {
            assert!(
                scan_line(safe_line).is_none(),
                "false positive on camelCase safe line: {safe_line}"
            );
        }
    }
}
