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

/// Maximum non-blank, non-comment subsequent lines inspected after a bare
/// quoted PEM header constant to confirm whether real key material or a
/// matching footer follows.
const SOFT_PEM_LOOKAHEAD_LINES: usize = 4;

/// Maximum blank or pure-comment lines skipped without consuming
/// [`SOFT_PEM_LOOKAHEAD_LINES`], so distant unrelated base64 still expires.
const MAX_SOFT_PEM_SKIP_LINES: usize = 16;

/// Minimum pure-base64 payload length of a quoted chunk line to accumulate
/// toward [`SOFT_PEM_CONFIRM_B64_LEN`].
const SOFT_PEM_CHUNK_MIN_LEN: usize = 8;

/// Maximum consecutive quoted PEM chunk lines buffered before expiring.
const MAX_SOFT_PEM_CHUNKS: usize = 8;

/// Accumulated base64 characters across consecutive quoted PEM chunk lines
/// required to confirm a split PEM private key.
const SOFT_PEM_CONFIRM_B64_LEN: usize = 40;

/// Cap inspected prefix length for placeholder checks so long token runs stay O(1).
const MAX_PLACEHOLDER_CHECK_LEN: usize = 512;

/// Canonical match label for PEM private key headers (never suppressible).
const PEM_PRIVATE_KEY_LABEL: &str = "PEM private key header";

/// Vendor secret prefix rule:
/// `(prefix, min_suffix_len, require_digit, allow_dot, allow_base64, label)`.
#[derive(Debug, Clone, Copy)]
pub struct PrefixRule {
    pub prefix: &'static str,
    pub min_suffix: usize,
    pub require_digit: bool,
    pub allow_dot: bool,
    pub allow_base64: bool,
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
        allow_base64: false,
        label: "Stripe live secret key",
    },
    PrefixRule {
        prefix: "sk_test_",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Stripe test secret key",
    },
    PrefixRule {
        prefix: "rk_live_",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Stripe live restricted key",
    },
    PrefixRule {
        prefix: "rk_test_",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Stripe test restricted key",
    },
    PrefixRule {
        prefix: "whsec_",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        allow_base64: true,
        label: "Stripe webhook secret",
    },
    // Shopify
    PrefixRule {
        prefix: "shpat_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Shopify Admin API access token",
    },
    PrefixRule {
        prefix: "shpca_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Shopify custom app token",
    },
    PrefixRule {
        prefix: "shppa_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Shopify partner API token",
    },
    PrefixRule {
        prefix: "shpss_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Shopify shared secret",
    },
    // GitHub
    PrefixRule {
        prefix: "github_pat_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "GitHub fine-grained PAT",
    },
    PrefixRule {
        prefix: "ghp_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "GitHub personal access token",
    },
    PrefixRule {
        prefix: "gho_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "GitHub OAuth token",
    },
    PrefixRule {
        prefix: "ghu_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "GitHub user-to-server token",
    },
    PrefixRule {
        prefix: "ghs_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "GitHub server-to-server token",
    },
    PrefixRule {
        prefix: "ghr_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "GitHub refresh token",
    },
    // GitLab
    PrefixRule {
        prefix: "glpat-",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "GitLab personal access token",
    },
    PrefixRule {
        prefix: "glrt-",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "GitLab runner token",
    },
    PrefixRule {
        prefix: "gldt-",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "GitLab deploy token",
    },
    // Slack
    PrefixRule {
        prefix: "xoxb-",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        allow_base64: false,
        label: "Slack bot token",
    },
    PrefixRule {
        prefix: "xoxp-",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        allow_base64: false,
        label: "Slack user token",
    },
    PrefixRule {
        prefix: "xoxa-",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        allow_base64: false,
        label: "Slack app token",
    },
    PrefixRule {
        prefix: "xoxr-",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        allow_base64: false,
        label: "Slack refresh token",
    },
    PrefixRule {
        prefix: "xoxs-",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        allow_base64: false,
        label: "Slack session token",
    },
    PrefixRule {
        prefix: "xapp-",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        allow_base64: false,
        label: "Slack app-level token",
    },
    PrefixRule {
        prefix: "xoxe-",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        allow_base64: false,
        label: "Slack config token",
    },
    // AI / Model providers
    PrefixRule {
        prefix: "sk-ant-",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Anthropic API key",
    },
    PrefixRule {
        prefix: "sk-proj-",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "OpenAI project API key",
    },
    PrefixRule {
        prefix: "sk-",
        min_suffix: 32,
        require_digit: true,
        allow_dot: false,
        allow_base64: false,
        label: "OpenAI-style API key",
    },
    PrefixRule {
        prefix: "hf_",
        min_suffix: 20,
        require_digit: true,
        allow_dot: false,
        allow_base64: false,
        label: "HuggingFace token",
    },
    PrefixRule {
        prefix: "ABSK",
        min_suffix: 24,
        require_digit: false,
        allow_dot: false,
        allow_base64: true,
        label: "AWS Bedrock API key",
    },
    // Cloud & Email & Hosting
    PrefixRule {
        prefix: "AKIA",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        allow_base64: false,
        label: "AWS access key ID",
    },
    PrefixRule {
        prefix: "ASIA",
        min_suffix: 16,
        require_digit: true,
        allow_dot: false,
        allow_base64: false,
        label: "AWS temporary access key ID",
    },
    PrefixRule {
        prefix: "AIza",
        min_suffix: 24,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Google API key",
    },
    PrefixRule {
        prefix: "ya29.",
        min_suffix: 24,
        require_digit: false,
        allow_dot: true,
        allow_base64: false,
        label: "Google OAuth access token",
    },
    PrefixRule {
        prefix: "re_",
        min_suffix: 24,
        require_digit: true,
        allow_dot: false,
        allow_base64: false,
        label: "Resend API key",
    },
    PrefixRule {
        prefix: "sb_secret_",
        min_suffix: 22,
        require_digit: true,
        allow_dot: false,
        allow_base64: false,
        label: "Supabase secret key",
    },
    PrefixRule {
        prefix: "SG.",
        min_suffix: 24,
        require_digit: false,
        allow_dot: true,
        allow_base64: false,
        label: "SendGrid API key",
    },
    PrefixRule {
        prefix: "sq0atp-",
        min_suffix: 16,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Square access token",
    },
    PrefixRule {
        prefix: "sq0csp-",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Square OAuth secret",
    },
    PrefixRule {
        prefix: "npm_",
        min_suffix: 20,
        require_digit: true,
        allow_dot: false,
        allow_base64: false,
        label: "npm access token",
    },
    PrefixRule {
        prefix: "pypi-",
        min_suffix: 24,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "PyPI API token",
    },
    PrefixRule {
        prefix: "dop_v1_",
        min_suffix: 24,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "DigitalOcean personal token",
    },
    PrefixRule {
        prefix: "rzp_live_",
        min_suffix: 12,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Razorpay live key",
    },
    PrefixRule {
        prefix: "rzp_test_",
        min_suffix: 12,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Razorpay test key",
    },
    PrefixRule {
        prefix: "dckr_pat_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Docker personal access token",
    },
    PrefixRule {
        prefix: "lin_api_",
        min_suffix: 24,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Linear API key",
    },
    PrefixRule {
        prefix: "sbp_",
        min_suffix: 24,
        require_digit: true,
        allow_dot: false,
        allow_base64: false,
        label: "Supabase access token",
    },
    PrefixRule {
        prefix: "ATATT",
        min_suffix: 24,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Atlassian API token",
    },
    PrefixRule {
        prefix: "cfut_",
        min_suffix: 24,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "Cloudflare API token",
    },
    // GitGo own tokens (session before API key because prefixes overlap)
    PrefixRule {
        prefix: "ak_s_",
        min_suffix: 19,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "GitGo session token",
    },
    PrefixRule {
        prefix: "grt_",
        min_suffix: 20,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
        label: "GitGo runner token",
    },
    PrefixRule {
        prefix: "ak_",
        min_suffix: 37,
        require_digit: false,
        allow_dot: false,
        allow_base64: false,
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

fn is_screaming_snake_env_var(raw: &str) -> bool {
    let inner = strip_matching_quotes(raw.trim());
    if inner.is_empty() || inner.len() > 256 {
        return false;
    }
    let bytes = inner.as_bytes();
    if !bytes[0].is_ascii_uppercase() {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    {
        return false;
    }
    let has_underscore = bytes.contains(&b'_');
    let uppercase_count = bytes.iter().filter(|b| b.is_ascii_uppercase()).count();
    has_underscore || uppercase_count >= 2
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
        if func.eq_ignore_ascii_case("env") {
            if is_screaming_snake_env_var(inner) {
                return true;
            }
        } else if is_ref_func_name(func) && is_ref_inner_ident(inner) {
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
            if prefix == "vault:" && !rest.contains(['/', '#']) {
                continue;
            }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PemHeaderKind {
    None,
    /// Definite private key header (not a bare quoted constant, regex, or stub).
    Strict,
    /// Bare quoted single-line constant (a PEM private-key BEGIN header in quotes),
    /// harmless alone unless followed within a few lines by key body or footer.
    BareQuoted,
}

/// Classify a PEM/PGP private key header (BEGIN [TYPE ]PRIVATE KEY or
/// BEGIN PGP PRIVATE KEY BLOCK) in O(1) per `-----BEGIN ` marker.
fn classify_pem_private_key_header(trimmed: &str) -> PemHeaderKind {
    const BEGIN: &str = "-----BEGIN ";
    const ENDS: &[&str] = &["PRIVATE KEY-----", "PGP PRIVATE KEY BLOCK-----"];
    let mut from = 0usize;
    let mut saw_bare_quoted = false;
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
                    let tail = &trimmed[end_pos..];
                    let same_line_key_material =
                        tail.contains("-----END ") || has_long_base64_run(tail, 24);
                    let bare_quoted_const = matches!(before_ch, Some(b'"' | b'\'' | b'`'))
                        && before_ch == after_ch
                        && !same_line_key_material;
                    if bare_quoted_const {
                        saw_bare_quoted = true;
                    } else if !is_anchored_regex_pem_pattern(trimmed, start)
                        && !is_quoted_pem_stub_literal(trimmed, start, end_pos)
                    {
                        return PemHeaderKind::Strict;
                    }
                }
            }
        }
        from = after_begin;
    }
    if saw_bare_quoted {
        PemHeaderKind::BareQuoted
    } else {
        PemHeaderKind::None
    }
}

/// Matches an actual PEM/PGP private key header (`-----BEGIN [TYPE ]PRIVATE KEY-----`
/// or `-----BEGIN PGP PRIVATE KEY BLOCK-----`) in O(1) per `-----BEGIN ` marker,
/// ignoring regex patterns (e.g. `[A-Z ]*`) and bare quoted header constants
/// with no key material (e.g. `const H = "-----BEGIN PRIVATE KEY-----";`).
fn has_pem_private_key_header(trimmed: &str) -> bool {
    classify_pem_private_key_header(trimmed) == PemHeaderKind::Strict
}

fn has_pem_private_key_footer(trimmed: &str) -> bool {
    const END_PREFIX: &str = "-----END ";
    const ENDS: &[&str] = &["PRIVATE KEY-----", "PGP PRIVATE KEY BLOCK-----"];
    let mut from = 0usize;
    while let Some(rel) = trimmed[from..].find(END_PREFIX) {
        let start = from + rel;
        let after_prefix = start + END_PREFIX.len();
        for &end_marker in ENDS {
            let mut win_end = trimmed.len().min(after_prefix + 32 + end_marker.len());
            while win_end < trimmed.len() && !trimmed.is_char_boundary(win_end) {
                win_end += 1;
            }
            let window = &trimmed[after_prefix..win_end];
            if let Some(end_rel) = window.find(end_marker) {
                let label = &window[..end_rel];
                if label.len() <= 32
                    && label.bytes().all(|b| {
                        b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b' ' | b'-')
                    })
                {
                    return true;
                }
            }
        }
        from = after_prefix;
    }
    false
}

fn is_soft_pem_confirmation(trimmed: &str) -> bool {
    has_long_base64_run(trimmed, SOFT_PEM_CONFIRM_B64_LEN) || has_pem_private_key_footer(trimmed)
}

fn is_simple_pem_lhs(lhs: &str) -> bool {
    let trimmed = lhs.trim();
    !trimmed.is_empty()
        && trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'[' | b']' | b'$' | b' ')
        })
}

fn is_simple_pem_call_prefix(prefix: &str) -> bool {
    let trimmed = prefix.trim();
    trimmed.contains('.')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'$' | b' '))
}

fn strip_pem_stmt_prefix(trimmed: &str) -> &str {
    let mut s = trimmed.trim_start_matches(['+', '.', ' ', '\t']);
    if !matches!(s.as_bytes().first(), Some(b'"' | b'\'' | b'`')) {
        if let Some(pos) = s.find("+=").or_else(|| s.find(".="))
            && is_simple_pem_lhs(&s[..pos])
        {
            s = s[pos + 2..].trim_start();
        } else if let Some(pos) = s.find('(')
            && is_simple_pem_call_prefix(&s[..pos])
        {
            s = s[pos + 1..].trim_start();
        }
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 3
        && matches!(
            [bytes[0].to_ascii_lowercase(), bytes[1].to_ascii_lowercase()],
            [b'b', b'r'] | [b'r', b'b']
        )
        && matches!(bytes[2], b'"' | b'\'' | b'`')
    {
        return &s[2..];
    }
    if bytes.len() >= 2
        && matches!(bytes[0].to_ascii_lowercase(), b'b' | b'r' | b'u')
        && matches!(bytes[1], b'"' | b'\'' | b'`')
    {
        return &s[1..];
    }
    s
}

fn extract_pem_quoted_inner(trimmed: &str) -> Option<&str> {
    let s = strip_pem_stmt_prefix(trimmed);
    let &quote = s.as_bytes().first()?;
    if !matches!(quote, b'"' | b'\'' | b'`') {
        return None;
    }
    let close_rel = find_unescaped_quote(&s[1..], quote)?;
    let rest = s[close_rel + 2..]
        .trim()
        .trim_start_matches([',', ';', '+', '.', ')', '\\', ' ', '\t']);
    if !rest.is_empty() && !is_comment_line(rest) {
        return None;
    }
    Some(&s[1..=close_rel])
}

fn strip_leading_trailing_newline_escapes(mut s: &str) -> &str {
    loop {
        if let Some(stripped) = s
            .strip_prefix("\\\\n")
            .or_else(|| s.strip_prefix("\\\\r"))
            .or_else(|| s.strip_prefix("\\n"))
            .or_else(|| s.strip_prefix("\\r"))
        {
            s = stripped;
        } else if let Some(stripped) = s
            .strip_suffix("\\\\n")
            .or_else(|| s.strip_suffix("\\\\r"))
            .or_else(|| s.strip_suffix("\\n"))
            .or_else(|| s.strip_suffix("\\r"))
        {
            s = stripped;
        } else {
            return s;
        }
    }
}

/// If `trimmed` is a standalone quoted literal (including `+=`, `.=`, or
/// `.push(` / `.append(` accumulation statements and optional `+`/`.`
/// concatenation or trailing comments) whose payload after stripping leading,
/// trailing, and internal `\n`/`\r` escapes is pure base64 (`A-Za-z0-9+/=`),
/// return its base64 character length.
fn quoted_pem_base64_chunk_len(trimmed: &str) -> Option<usize> {
    let inner = strip_leading_trailing_newline_escapes(extract_pem_quoted_inner(trimmed)?);
    let bytes = inner.as_bytes();
    let mut b64_len = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let mut j = i;
            while j < bytes.len() && bytes[j] == b'\\' {
                j += 1;
            }
            if bytes.get(j).is_some_and(|&b| matches!(b, b'n' | b'r')) {
                i = j + 1;
                continue;
            }
            return None;
        }
        if bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'+' | b'/' | b'=') {
            b64_len += 1;
            i += 1;
        } else {
            return None;
        }
    }
    (b64_len > 0).then_some(b64_len)
}

#[derive(Debug, Clone, Copy)]
struct SoftPemState {
    header_line: usize,
    code_left: usize,
    skips_left: usize,
    chunks_left: usize,
    accum_b64: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SoftPemStep {
    Confirmed(usize),
    Pending,
    Expired,
}

impl SoftPemState {
    const fn new(header_line: usize) -> Self {
        Self {
            header_line,
            code_left: SOFT_PEM_LOOKAHEAD_LINES,
            skips_left: MAX_SOFT_PEM_SKIP_LINES,
            chunks_left: MAX_SOFT_PEM_CHUNKS,
            accum_b64: 0,
        }
    }

    fn feed(&mut self, trimmed: &str) -> SoftPemStep {
        if !trimmed.is_empty() && is_soft_pem_confirmation(trimmed) {
            return SoftPemStep::Confirmed(self.header_line);
        }
        if trimmed.is_empty() || is_comment_line(trimmed) {
            if self.skips_left > 0 {
                self.skips_left -= 1;
                return SoftPemStep::Pending;
            }
            self.accum_b64 = 0;
        } else if let Some(chunk_len) = quoted_pem_base64_chunk_len(trimmed)
            && chunk_len >= SOFT_PEM_CHUNK_MIN_LEN
        {
            self.accum_b64 = self.accum_b64.saturating_add(chunk_len);
            if self.accum_b64 >= SOFT_PEM_CONFIRM_B64_LEN {
                return SoftPemStep::Confirmed(self.header_line);
            }
            if self.chunks_left > 0 {
                self.chunks_left -= 1;
                return SoftPemStep::Pending;
            }
        } else {
            self.accum_b64 = 0;
        }
        if self.code_left > 1 {
            self.code_left -= 1;
            SoftPemStep::Pending
        } else {
            SoftPemStep::Expired
        }
    }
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
    // with fewer than 32 total base64 payload characters across segments.
    if has_pem_private_key_footer(inside) && total_pem_base64_payload_len(inside) < 32 {
        return true;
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

fn pem_marker_end(s: &str, start: usize) -> Option<usize> {
    const PREFIXES: &[&str] = &["-----BEGIN ", "-----END "];
    const ENDS: &[&str] = &["PRIVATE KEY-----", "PGP PRIVATE KEY BLOCK-----"];
    let tail = &s[start..];
    let prefix = PREFIXES.iter().copied().find(|p| tail.starts_with(p))?;
    let after = start + prefix.len();
    for &end_marker in ENDS {
        let mut win_end = s.len().min(after + 32 + end_marker.len());
        while win_end < s.len() && !s.is_char_boundary(win_end) {
            win_end += 1;
        }
        let window = &s[after..win_end];
        if let Some(end_rel) = window.find(end_marker) {
            let label = &window[..end_rel];
            if label.len() <= 32
                && label.bytes().all(|b| {
                    b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b' ' | b'-')
                })
            {
                return Some(after + end_rel + end_marker.len());
            }
        }
    }
    None
}

/// Count total base64 payload characters in `s` after skipping valid PEM
/// `BEGIN`/`END` markers and escaped `\n`/`\r`/`\t` sequences, so splitting a
/// real key across short `\n`-separated segments cannot masquerade as a stub.
fn total_pem_base64_payload_len(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut total = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'-'
            && let Some(end) = pem_marker_end(s, i)
        {
            i = end;
            continue;
        }
        if bytes[i] == b'\\' {
            while i < bytes.len() && bytes[i] == b'\\' {
                i += 1;
            }
            if bytes
                .get(i)
                .is_some_and(|&b| matches!(b, b'n' | b'r' | b't'))
            {
                i += 1;
            }
            continue;
        }
        if bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'+' | b'/' | b'=') {
            total += 1;
        }
        i += 1;
    }
    total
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
    total_pem_base64_payload_len(body) < 32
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

fn scan_block_comment_directive(
    line: &str,
    start: usize,
    open_len: usize,
    close: &str,
) -> (bool, usize) {
    let rest = &line[start + open_len..];
    let (body, advance) = match rest.find(close) {
        Some(end) => (&rest[..end], start + open_len + end + close.len()),
        None => (rest, line.len()),
    };
    (contains_directive_token(body, "gitgo:ignore"), advance)
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// True when `quote_pos` (`'`) is immediately preceded by a string literal
/// prefix (`b`, `r`, `f`, `u`, `rb`, `br`, `rf`, `fr`, `E`, `N`,
/// case-insensitive) standing at a non-identifier boundary.
fn is_single_quote_string_prefix(bytes: &[u8], quote_pos: usize) -> bool {
    if quote_pos >= 2 && (quote_pos == 2 || !is_ident_byte(bytes[quote_pos - 3])) {
        let pair = [
            bytes[quote_pos - 2].to_ascii_lowercase(),
            bytes[quote_pos - 1].to_ascii_lowercase(),
        ];
        if matches!(pair, [b'r', b'b' | b'f'] | [b'b' | b'f', b'r']) {
            return true;
        }
    }
    quote_pos >= 1
        && (quote_pos == 1 || !is_ident_byte(bytes[quote_pos - 2]))
        && matches!(
            bytes[quote_pos - 1].to_ascii_lowercase(),
            b'b' | b'r' | b'f' | b'u' | b'e' | b'n'
        )
}

/// Skip a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`)
/// starting at `i` without backslash escaping, in guaranteed O(n) time.
fn skip_rust_raw_string_line(bytes: &[u8], i: usize) -> Option<usize> {
    if i > 0 && is_ident_byte(bytes[i - 1]) {
        return None;
    }
    let r_pos = match bytes.get(i)? {
        b'r' => i,
        b'b' | b'c' if bytes.get(i + 1) == Some(&b'r') => i + 1,
        _ => return None,
    };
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
            j += 1 + h;
            continue;
        }
        j += 1;
    }
    Some(bytes.len())
}

#[derive(Debug, Clone, Copy)]
enum CommentDirectiveStep {
    Found,
    NotFound,
    Advance(usize),
    None,
}

fn check_comment_directive(line: &str, i: usize) -> CommentDirectiveStep {
    let bytes = line.as_bytes();
    let b = bytes[i];
    let at_comment_boundary = i == 0
        || bytes[i - 1].is_ascii_whitespace()
        || matches!(
            bytes[i - 1],
            b'"' | b'\'' | b'`' | b')' | b']' | b'}' | b',' | b';'
        );
    if b == b'/' && bytes.get(i + 1) == Some(&b'*') && at_comment_boundary {
        let (found, advance) = scan_block_comment_directive(line, i, 2, "*/");
        return if found {
            CommentDirectiveStep::Found
        } else {
            CommentDirectiveStep::Advance(advance)
        };
    }
    if bytes[i..].starts_with(b"<!--") && at_comment_boundary {
        let (found, advance) = scan_block_comment_directive(line, i, 4, "-->");
        return if found {
            CommentDirectiveStep::Found
        } else {
            CommentDirectiveStep::Advance(advance)
        };
    }
    if b == b'/' && bytes.get(i + 1) == Some(&b'/') && at_comment_boundary {
        return if contains_directive_token(&line[i + 2..], "gitgo:ignore") {
            CommentDirectiveStep::Found
        } else {
            CommentDirectiveStep::NotFound
        };
    }
    if b == b'#' && at_comment_boundary {
        return if contains_directive_token(&line[i + 1..], "gitgo:ignore") {
            CommentDirectiveStep::Found
        } else {
            CommentDirectiveStep::NotFound
        };
    }
    if b == b'-'
        && bytes.get(i + 1) == Some(&b'-')
        && (i == 0 || bytes[i - 1].is_ascii_whitespace())
        && bytes
            .get(i + 2)
            .is_some_and(|&next| next.is_ascii_whitespace() || next == b'g')
    {
        return if contains_directive_token(&line[i + 2..], "gitgo:ignore") {
            CommentDirectiveStep::Found
        } else {
            CommentDirectiveStep::NotFound
        };
    }
    if b == b';'
        && (i == 0 || bytes[i - 1].is_ascii_whitespace())
        && contains_directive_token(&line[i + 1..], "gitgo:ignore")
        && !line[i + 1..].contains(['=', '"', '\'', '('])
    {
        return CommentDirectiveStep::Found;
    }
    CommentDirectiveStep::None
}

/// Whether `line` contains an inline `gitgo:ignore` directive inside an
/// unquoted comment segment (`#`, `//`, `/* ... */`, `--`, `;`, `<!-- ... -->`),
/// never inside string literals or URLs (not `gitgo:ignore-next-line`).
pub fn has_inline_ignore_directive(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut pending_escape = false;
    let mut no_closing_single_quote = false;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                in_quote = None;
                pending_escape = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' {
            pending_escape = !pending_escape;
            i += 1;
            continue;
        }
        let escaped_byte = pending_escape;
        pending_escape = false;
        if !escaped_byte
            && matches!(b, b'r' | b'b' | b'c')
            && let Some(next_i) = skip_rust_raw_string_line(bytes, i)
        {
            i = next_i;
            continue;
        }
        if matches!(b, b'"' | b'`') {
            in_quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'\'' {
            let after_ident_or_lifetime = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'&' | b'<'))
                && !is_single_quote_string_prefix(bytes, i);
            if !escaped_byte && !after_ident_or_lifetime && !no_closing_single_quote {
                if find_unescaped_quote(&line[i + 1..], b'\'').is_some() {
                    in_quote = Some(b'\'');
                } else {
                    no_closing_single_quote = true;
                }
            }
            i += 1;
            continue;
        }
        match check_comment_directive(line, i) {
            CommentDirectiveStep::Found => return true,
            CommentDirectiveStep::NotFound => return false,
            CommentDirectiveStep::Advance(next_i) => {
                i = next_i;
                continue;
            }
            CommentDirectiveStep::None => {}
        }
        i += 1;
    }
    false
}

/// Whether `line` is a comment containing `gitgo:ignore-next-line`.
pub fn has_ignore_next_line_directive(line: &str) -> bool {
    let trimmed = line.trim();
    is_comment_line(trimmed) && contains_directive_token(trimmed, "gitgo:ignore-next-line")
}

fn pem_finding(path: &str, line: usize) -> Finding {
    Finding {
        rule_code: "sec:secret_content".to_owned(),
        pattern_key: "secret_content".to_owned(),
        severity: Severity::Block,
        path: path.to_owned(),
        line,
        title: "Hardcoded credential, API token, or private key".to_owned(),
        detail: format!("Detected {PEM_PRIVATE_KEY_LABEL} (redacted)."),
    }
}

/// Scan `content` strictly for non-suppressible PEM/PGP private key headers,
/// ignoring inline `gitgo:ignore` directives and path-type heuristics.
pub fn scan_pem_private_keys(path: &str, content: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut soft_pem: Option<SoftPemState> = None;
    for (idx, line) in content.lines().enumerate() {
        if out.len() >= MAX_SECRET_FINDINGS_PER_FILE {
            break;
        }
        let trimmed = line.trim();
        match if trimmed.is_empty() {
            PemHeaderKind::None
        } else {
            classify_pem_private_key_header(trimmed)
        } {
            PemHeaderKind::Strict => {
                soft_pem = None;
                out.push(pem_finding(path, idx + 1));
            }
            PemHeaderKind::BareQuoted => {
                soft_pem = Some(SoftPemState::new(idx + 1));
            }
            PemHeaderKind::None => {
                if let Some(mut state) = soft_pem {
                    match state.feed(trimmed) {
                        SoftPemStep::Confirmed(header_line) => {
                            soft_pem = None;
                            out.push(pem_finding(path, header_line));
                        }
                        SoftPemStep::Pending => soft_pem = Some(state),
                        SoftPemStep::Expired => soft_pem = None,
                    }
                }
            }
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
    let mut soft_pem: Option<SoftPemState> = None;
    for (idx, line) in content.lines().enumerate() {
        let suppress_this = ignore_next || has_inline_ignore_directive(line);
        ignore_next = has_ignore_next_line_directive(line);
        if out.len() >= MAX_SECRET_FINDINGS_PER_FILE {
            break;
        }
        let trimmed = line.trim();
        let pem_kind = if trimmed.is_empty() {
            PemHeaderKind::None
        } else {
            classify_pem_private_key_header(trimmed)
        };
        match pem_kind {
            PemHeaderKind::Strict => soft_pem = None,
            PemHeaderKind::BareQuoted => {
                soft_pem = Some(SoftPemState::new(idx + 1));
            }
            PemHeaderKind::None => {
                if let Some(mut state) = soft_pem {
                    match state.feed(trimmed) {
                        SoftPemStep::Confirmed(header_line) => {
                            soft_pem = None;
                            out.push(pem_finding(path, header_line));
                            continue;
                        }
                        SoftPemStep::Pending => soft_pem = Some(state),
                        SoftPemStep::Expired => soft_pem = None,
                    }
                }
            }
        }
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

fn flush_soft_pem_plain(buf: &mut Vec<(&str, &str)>, out: &mut String, total: &mut usize) {
    for (body, nl) in buf.drain(..) {
        let (redacted, count) = redact_line(body);
        *total += count;
        out.push_str(&redacted);
        out.push_str(nl);
    }
}

fn flush_soft_pem_masked(buf: &mut Vec<(&str, &str)>, out: &mut String) {
    for (_, nl) in buf.drain(..) {
        out.push_str(MASK);
        out.push_str(nl);
    }
}

/// Redact all recognized secrets across multi-line text, preserving line breaks.
pub fn redact_text(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut total = 0usize;
    let mut pem_lines_left = 0usize;
    let mut soft_pem: Option<SoftPemState> = None;
    let mut soft_buf: Vec<(&str, &str)> = Vec::new();
    for line in text.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        let trimmed = body.trim();
        match classify_pem_private_key_header(trimmed) {
            PemHeaderKind::Strict => {
                soft_pem = None;
                flush_soft_pem_plain(&mut soft_buf, &mut out, &mut total);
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
            PemHeaderKind::BareQuoted => {
                flush_soft_pem_plain(&mut soft_buf, &mut out, &mut total);
                pem_lines_left = 0;
                soft_pem = Some(SoftPemState::new(0));
                soft_buf.push((body, nl));
                continue;
            }
            PemHeaderKind::None => {}
        }
        if let Some(mut state) = soft_pem {
            match state.feed(trimmed) {
                SoftPemStep::Confirmed(_) => {
                    soft_pem = None;
                    flush_soft_pem_masked(&mut soft_buf, &mut out);
                    out.push_str(MASK);
                    out.push_str(nl);
                    total += 1;
                    pem_lines_left = if trimmed.contains("-----END ") {
                        0
                    } else {
                        MAX_PEM_BLOCK_LINES
                    };
                    continue;
                }
                SoftPemStep::Pending => {
                    soft_pem = Some(state);
                    soft_buf.push((body, nl));
                    continue;
                }
                SoftPemStep::Expired => {
                    soft_pem = None;
                    flush_soft_pem_plain(&mut soft_buf, &mut out, &mut total);
                }
            }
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
    flush_soft_pem_plain(&mut soft_buf, &mut out, &mut total);
    (out, total)
}

fn looks_like_pem_body_line(trimmed: &str) -> bool {
    if trimmed.is_empty() || quoted_pem_base64_chunk_len(trimmed).is_some() {
        return true;
    }
    let raw_inner = if let Some(quoted) = extract_pem_quoted_inner(trimmed) {
        quoted
    } else {
        let s = trimmed
            .trim_start_matches(['+', '.', ' ', '\t'])
            .trim_end_matches([',', ';', '+', '.', ')', '\\', ' ', '\t']);
        strip_matching_quotes(s).trim_matches(['"', '\'', '`'])
    };
    let inner = strip_leading_trailing_newline_escapes(raw_inner);
    if inner.is_empty() {
        return true;
    }
    // PEM/PGP headers (`Proc-Type:`, `DEK-Info:`, `Version:`, ...) or base64 body lines.
    inner.starts_with("Proc-Type:")
        || inner.starts_with("DEK-Info:")
        || inner.starts_with("Version:")
        || inner.starts_with("Comment:")
        || inner.starts_with("Hash:")
        || inner.starts_with("Charset:")
        || inner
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
    let mut prefixed = PrefixedScanState::default();

    while i < bytes.len() {
        if is_boundary_before(bytes, i) {
            if let Some((run_end, _)) = match_prefixed_secret_at(line, i, &mut prefixed) {
                out.push_str(&line[copied..i]);
                out.push_str(MASK);
                i = run_end;
                copied = i;
                count += 1;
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

fn is_rule_boundary(bytes: &[u8], pos: usize, run_end: usize, rule: &PrefixRule) -> bool {
    if matches!(rule.prefix, "re_" | "SG.") {
        if pos > 0 && matches!(bytes[pos - 1], b'+' | b'/') {
            return false;
        }
        if bytes
            .get(run_end)
            .is_some_and(|&b| matches!(b, b'+' | b'/'))
        {
            return false;
        }
    }
    true
}

fn token_run_len(slice: &[u8], allow_dot: bool, allow_base64: bool) -> usize {
    let mut len = slice
        .iter()
        .take_while(|&&b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'_' | b'-')
                || (allow_dot && b == b'.')
                || (allow_base64 && matches!(b, b'+' | b'/' | b'='))
        })
        .count();
    while allow_dot && len > 0 && slice[len - 1] == b'.' {
        len -= 1;
    }
    len
}

fn long_placeholder_segment_end(
    bytes: &[u8],
    start: usize,
    run_end: usize,
    rule: &PrefixRule,
) -> usize {
    let is_sep = |b: u8| {
        b == b'-'
            || (rule.allow_dot && b == b'.')
            || (rule.allow_base64 && matches!(b, b'+' | b'/' | b'='))
    };
    if start < run_end && is_sep(bytes[start]) {
        return start + 1;
    }
    bytes[start..run_end]
        .iter()
        .position(|&b| is_sep(b))
        .map_or(run_end, |rel| start + rel)
}

fn is_all_same_char(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return true;
    };
    chars.all(|c| c == first)
}

/// Resend keys are `re_` plus mixed-case base62. A suffix made only of lowercase
/// hex is a build or cache hash (for example a `.tsbuildinfo` entry), not a key.
fn rejects_hex_shape(rule: &PrefixRule, suffix: &str) -> bool {
    rule.prefix == "re_"
        && suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// True when `s` contains at least one run of 4+ `x`/`X` placeholder chars and
/// stripping those runs leaves fewer than `min_non_x` other characters.
fn is_x_masked_placeholder(s: &str, min_non_x: usize) -> bool {
    let bytes = s.as_bytes();
    let mut has_x_run = false;
    let mut non_x = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b'x' | b'X') {
            let start = i;
            while i < bytes.len() && bytes[i] == b {
                i += 1;
            }
            let run = i - start;
            if run >= 4 {
                has_x_run = true;
            } else {
                non_x += run;
            }
        } else {
            non_x += 1;
            i += 1;
        }
    }
    has_x_run && non_x < min_non_x
}

/// Placeholder test for prefixed vendor keys. Words such as `"example"` or
/// `"test_only"` count only at the start of the key, AWS `EXAMPLE` tails are
/// scoped strictly to 20-char `AKIA`/`ASIA` keys, and `xxxx`/`XXXX` masking
/// requires either a leading mask or fewer than `rule.min_suffix` non-x chars.
fn is_prefixed_placeholder(rule: &PrefixRule, suffix: &str) -> bool {
    // AWS documentation keys (AKIAIOSFODNN7EXAMPLE) are 20 chars total
    // (`AKIA`/`ASIA` + 16-char suffix ending in uppercase `EXAMPLE`).
    if matches!(rule.prefix, "AKIA" | "ASIA") && suffix.len() == 16 && suffix.ends_with("EXAMPLE") {
        return true;
    }
    let bounded = &suffix[..suffix.len().min(MAX_PLACEHOLDER_CHECK_LEN)];
    if bounded.starts_with("xxxx")
        || bounded.starts_with("XXXX")
        || is_x_masked_placeholder(bounded, rule.min_suffix)
    {
        return true;
    }
    [
        "placeholder",
        "changeme",
        "replace_me",
        "your_",
        "dummy",
        "fake_",
        "test_only",
        "example",
    ]
    .iter()
    .any(|p| strip_ascii_ci_prefix(bounded, p).is_some())
}

/// Monotonic O(n) cache for maximal token runs and their rightmost ASCII digit.
#[derive(Debug, Clone, Copy, Default)]
struct TokenRunCache {
    end: usize,
    last_digit: Option<(usize, Option<usize>)>,
}

impl TokenRunCache {
    fn run_end(
        &mut self,
        bytes: &[u8],
        start: usize,
        allow_dot: bool,
        allow_base64: bool,
    ) -> usize {
        if start < self.end {
            return self.end;
        }
        let end = start + token_run_len(&bytes[start..], allow_dot, allow_base64);
        if end > self.end {
            self.end = end;
            self.last_digit = None;
        }
        end
    }

    fn has_digit(&mut self, bytes: &[u8], start: usize, run_end: usize) -> bool {
        if run_end == self.end {
            if let Some((scanned_from, last)) = self.last_digit
                && start >= scanned_from
            {
                return last.is_some_and(|idx| idx >= start);
            }
            let last = bytes[start..run_end]
                .iter()
                .rposition(u8::is_ascii_digit)
                .map(|rel| start + rel);
            self.last_digit = Some((start, last));
            return last.is_some();
        }
        bytes[start..run_end].iter().any(u8::is_ascii_digit)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct TokenRunCaches {
    plain: TokenRunCache,
    dot: TokenRunCache,
    base64: TokenRunCache,
}

impl TokenRunCaches {
    fn for_rule(&mut self, rule: &PrefixRule) -> &mut TokenRunCache {
        if rule.allow_dot {
            &mut self.dot
        } else if rule.allow_base64 {
            &mut self.base64
        } else {
            &mut self.plain
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrefixedOutcome {
    Secret,
    Ignore,
    NoDigit(usize),
    AllSameOrHex,
    Placeholder { skip_to: Option<usize> },
}

/// Shared prefixed-secret validation used by both [`find_prefixed_secret`] and
/// [`redact_line`] so detection and redaction never diverge.
fn classify_prefixed_candidate(
    line: &str,
    pos: usize,
    rule: &PrefixRule,
    cache: &mut TokenRunCache,
) -> (usize, PrefixedOutcome) {
    let bytes = line.as_bytes();
    let start = pos + rule.prefix.len();
    let run_end = cache.run_end(bytes, start, rule.allow_dot, rule.allow_base64);
    let suffix_len = run_end.saturating_sub(start);
    if suffix_len < rule.min_suffix || !is_rule_boundary(bytes, pos, run_end, rule) {
        return (run_end, PrefixedOutcome::Ignore);
    }
    if rule.require_digit && !cache.has_digit(bytes, start, run_end) {
        return (run_end, PrefixedOutcome::NoDigit(run_end));
    }
    let suffix = &line[start..run_end];
    if is_all_same_char(suffix) || rejects_hex_shape(rule, suffix) {
        return (run_end, PrefixedOutcome::AllSameOrHex);
    }
    if is_prefixed_placeholder(rule, suffix) {
        let skip_to =
            (suffix_len > 256).then(|| long_placeholder_segment_end(bytes, start, run_end, rule));
        return (run_end, PrefixedOutcome::Placeholder { skip_to });
    }
    (run_end, PrefixedOutcome::Secret)
}

#[derive(Debug, Default)]
struct PrefixedScanState {
    caches: TokenRunCaches,
    skip_no_digit_until: usize,
    skip_no_digit_dot_until: usize,
    skip_long_placeholder_until: usize,
}

const fn is_prefixed_first_byte(b: u8) -> bool {
    matches!(
        b,
        b's' | b'r'
            | b'w'
            | b'g'
            | b'x'
            | b'h'
            | b'A'
            | b'y'
            | b'S'
            | b'n'
            | b'p'
            | b'd'
            | b'l'
            | b'c'
            | b'a'
    )
}

/// Evaluate all prefixed secret rules matching at boundary `pos` in
/// longest-prefix-first order. When a longer prefix matches with valid
/// boundary and length and resolves as a placeholder, all-same/hex shape, or
/// missing-digit value, shorter overlapping prefixes at the same `pos`
/// (`sk-ant-`/`sk-proj-` -> `sk-`, `ak_s_` -> `ak_`) are suppressed.
fn match_prefixed_secret_at(
    line: &str,
    pos: usize,
    state: &mut PrefixedScanState,
) -> Option<(usize, &'static str)> {
    let bytes = line.as_bytes();
    if pos < state.skip_long_placeholder_until || !is_prefixed_first_byte(bytes[pos]) {
        return None;
    }
    let mut matched: [Option<&PrefixRule>; 8] = [None; 8];
    let mut matched_len = 0usize;
    for rule in PREFIX_RULES {
        if bytes[pos..].starts_with(rule.prefix.as_bytes()) && matched_len < matched.len() {
            matched[matched_len] = Some(rule);
            matched_len += 1;
        }
    }
    if matched_len == 0 {
        return None;
    }
    let rules = &mut matched[..matched_len];
    if rules.len() > 1 {
        rules.sort_unstable_by_key(|r| std::cmp::Reverse(r.map_or(0, |x| x.prefix.len())));
    }
    let mut suppressed: [&'static str; 8] = [""; 8];
    let mut suppressed_len = 0usize;
    for rule in rules.iter().flatten().copied() {
        if suppressed[..suppressed_len]
            .iter()
            .any(|longer| longer.starts_with(rule.prefix))
        {
            continue;
        }
        let skip_for_rule = if rule.allow_dot {
            state.skip_no_digit_dot_until
        } else {
            state.skip_no_digit_until
        };
        if rule.require_digit && pos < skip_for_rule {
            continue;
        }
        let cache = state.caches.for_rule(rule);
        let (run_end, outcome) = classify_prefixed_candidate(line, pos, rule, cache);
        match outcome {
            PrefixedOutcome::Secret => return Some((run_end, rule.label)),
            PrefixedOutcome::NoDigit(end) => {
                if rule.allow_dot {
                    state.skip_no_digit_dot_until = state.skip_no_digit_dot_until.max(end);
                } else {
                    state.skip_no_digit_until = state.skip_no_digit_until.max(end);
                }
                if suppressed_len < suppressed.len() {
                    suppressed[suppressed_len] = rule.prefix;
                    suppressed_len += 1;
                }
            }
            PrefixedOutcome::AllSameOrHex => {
                if suppressed_len < suppressed.len() {
                    suppressed[suppressed_len] = rule.prefix;
                    suppressed_len += 1;
                }
            }
            PrefixedOutcome::Placeholder { skip_to } => {
                if let Some(segment_end) = skip_to {
                    state.skip_long_placeholder_until =
                        state.skip_long_placeholder_until.max(segment_end);
                }
                if suppressed_len < suppressed.len() {
                    suppressed[suppressed_len] = rule.prefix;
                    suppressed_len += 1;
                }
            }
            PrefixedOutcome::Ignore => {}
        }
    }
    None
}

fn find_prefixed_secret(line: &str) -> Option<&'static str> {
    let bytes = line.as_bytes();
    let mut state = PrefixedScanState::default();
    for pos in 0..bytes.len() {
        if is_boundary_before(bytes, pos)
            && let Some((_, label)) = match_prefixed_secret_at(line, pos, &mut state)
        {
            return Some(label);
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

fn read_jwt_seg(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && is_jwt_seg_byte(bytes[pos]) {
        pos += 1;
    }
    pos
}

/// Guaranteed `O(run_len)` single-pass JWT/JWE scanner returning `(Option<(start, end)>, scanned_end)`.
fn scan_jwt_run(bytes: &[u8], start: usize) -> (Option<(usize, usize)>, usize) {
    let mut pos = start;
    let mut w = [(0usize, 0usize); 3];
    let mut w_len = 0usize;

    while pos < bytes.len() && (is_jwt_seg_byte(bytes[pos]) || bytes[pos] == b'.') {
        let seg_start = pos;
        pos = read_jwt_seg(bytes, pos);
        let seg_end = pos;

        if seg_end > seg_start {
            // Direct-mode 5-segment JWE with empty encrypted key (`eyJ...header..iv.ct.tag`).
            if seg_end - seg_start >= 10
                && bytes[seg_start..seg_end].starts_with(b"eyJ")
                && bytes.get(seg_end..seg_end + 2) == Some(b"..")
            {
                let s2 = seg_end + 2;
                let e2 = read_jwt_seg(bytes, s2);
                if e2 - s2 >= 10 && bytes.get(e2) == Some(&b'.') {
                    let s3 = e2 + 1;
                    let e3 = read_jwt_seg(bytes, s3);
                    if e3 > s3 && bytes.get(e3) == Some(&b'.') {
                        let s4 = e3 + 1;
                        let e4 = read_jwt_seg(bytes, s4);
                        if e4 - s4 >= 10 {
                            return (Some((seg_start, e4)), e4);
                        }
                    }
                }
            }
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
                    && !DEMO_JWTS.iter().any(|d| d.as_bytes() == &bytes[s0..e2])
                {
                    // Extend across segments 4 and 5 when this is a 5-segment JWE.
                    if bytes.get(e2) == Some(&b'.') {
                        let s3 = e2 + 1;
                        let e3 = read_jwt_seg(bytes, s3);
                        if e3 > s3 && bytes.get(e3) == Some(&b'.') {
                            let s4 = e3 + 1;
                            let e4 = read_jwt_seg(bytes, s4);
                            if e4 - s4 >= 10 {
                                return (Some((s0, e4)), e4);
                            }
                        }
                    }
                    return (Some((s0, e2)), e2);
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
/// hardcoded `*_SECRET="..."` / `*_API_KEY=...` assignments (at line start,
/// inside JSON/object literals, function kwargs, or multi-assignment lines)
/// while excluding code type annotations and variable expressions.
pub fn has_odbc_or_env_secret(line: &str) -> bool {
    find_odbc_secret_span(line).is_some() || !find_env_secret_spans(line).is_empty()
}

fn redact_odbc_and_env(line: &str) -> (String, usize) {
    let mut spans = Vec::new();
    if let Some(span) = find_odbc_secret_span(line) {
        spans.push(span);
    }
    spans.extend(find_env_secret_spans(line));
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

fn strip_decl_modifiers(mut body: &str) -> &str {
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
            return body;
        };
        body = rest.trim_start();
    }
}

fn is_secret_key_name(raw_key: &str) -> bool {
    if raw_key.is_empty()
        || raw_key.len() > 128
        || !raw_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return false;
    }
    let key_upper = normalize_secret_key_name(raw_key);
    let is_meta_key = key_upper.starts_with("ENV_")
        || [
            "_ID", "_NAME", "_PATH", "_FILE", "_HOST", "_PORT", "_URL", "_URI", "_HEADER", "_ENV",
            "_VAR", "_LEN", "_LENGTH", "_TTL", "_KEY_ID", "_HASH", "_COUNT",
        ]
        .iter()
        .any(|suf| key_upper.ends_with(suf));
    !is_meta_key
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
        .any(|suf| key_upper.ends_with(suf)))
}

fn validate_secret_value(val: &str, is_quoted: bool, sep: char) -> bool {
    if !is_quoted
        && (val.contains(['<', '>', '(', ')', '[', ']', '{', '}', '.'])
            || val.contains("::")
            || val.contains("=>")
            || (sep == ':' && !val.bytes().any(|b| b.is_ascii_digit())))
    {
        return false;
    }
    if val.len() < 8
        || val == MASK
        || val.contains(char::is_whitespace)
        || val.contains("://")
        || is_placeholder(val)
        || is_all_same_char(val)
        || is_all_same_char_prefixed_value(val)
        || is_env_var_name_constant(val)
    {
        return false;
    }
    let has_alpha = val.bytes().any(|b| b.is_ascii_alphabetic());
    let has_digit = val.bytes().any(|b| b.is_ascii_digit());
    has_alpha && (has_digit || (is_quoted && val.len() >= 16))
}

fn find_closing_quote(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let q = bytes[open_idx];
    let mut i = open_idx + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == q {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Extracts a secret value span right after `sep_idx` (`=` or `:`) if valid,
/// returning `(val_start, val_end, next_cursor)`.
fn extract_secret_rhs(
    line: &str,
    sep_idx: usize,
    sep: char,
    allow_unquoted: bool,
) -> Option<(usize, usize, usize)> {
    let bytes = line.as_bytes();
    let mut rhs_start = sep_idx + 1;
    while rhs_start < bytes.len() && matches!(bytes[rhs_start], b' ' | b'\t') {
        rhs_start += 1;
    }
    if rhs_start >= bytes.len() {
        return None;
    }
    let first = bytes[rhs_start];
    if first == b'"' || first == b'\'' {
        let close_idx = find_closing_quote(bytes, rhs_start)?;
        // Verify the token right after the closing quote is a valid expression boundary
        // (not concatenation `+`, comparison `==`/`!=`, or another unseparated literal).
        let after = line[close_idx + 1..].trim_start_matches([' ', '\t']);
        let boundary_ok = after.is_empty()
            || after.starts_with([',', ';', '}', ')', ']', '#', '.', '!'])
            || after.starts_with("//")
            || after.starts_with("/*")
            || after.starts_with("||")
            || after.starts_with("??")
            || after.starts_with("as ")
            || after.starts_with("if ")
            || after.starts_with("or ")
            || after.starts_with("and ");
        if !boundary_ok {
            return None;
        }
        let val = &line[rhs_start + 1..close_idx];
        if !validate_secret_value(val, true, sep) {
            return None;
        }
        return Some((rhs_start + 1, close_idx, close_idx + 1));
    }
    if !allow_unquoted {
        return None;
    }
    let mut end = rhs_start;
    while end < bytes.len() {
        let b = bytes[end];
        if matches!(b, b',' | b';' | b'}' | b')' | b']' | b'#')
            || (b == b'/' && bytes.get(end + 1) == Some(&b'/'))
        {
            break;
        }
        end += 1;
    }
    let raw = line[rhs_start..end].trim_end_matches([' ', '\t']);
    if raw.is_empty() || !validate_secret_value(raw, false, sep) {
        return None;
    }
    Some((rhs_start, rhs_start + raw.len(), end))
}

/// Find every hardcoded generic key/value secret span on `line`, covering
/// line-start assignments, single-line JSON/object literals (`{"api_key": "..."}`),
/// function kwargs (`Client(client_secret="...")`), and multi-assignment lines
/// (`a = 1; secret_key = "..."`). Runs in a single linear pass.
#[allow(
    clippy::too_many_lines,
    reason = "single-pass linear scanner over line-start, JSON, kwarg, and multi-assignment secret spans"
)]
fn find_env_secret_spans(line: &str) -> Vec<(usize, usize)> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    let mut seg_start = 0usize;
    let mut depth = 0usize;
    let mut at_line_start = true;
    let mut last_quoted_key: Option<(usize, usize)> = None;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        // Stop at unquoted inline comments (`#` or `//`).
        if b == b'#' || (b == b'/' && bytes.get(i + 1) == Some(&b'/')) {
            break;
        }
        // Skip quoted strings while remembering a standalone quoted token as a
        // potential JSON/dict key immediately preceding `:`.
        if b == b'"' || b == b'\'' {
            let Some(close_idx) = find_closing_quote(bytes, i) else {
                break;
            };
            if line[seg_start..i].trim().is_empty() {
                last_quoted_key = Some((i + 1, close_idx));
            } else {
                last_quoted_key = None;
            }
            i = close_idx + 1;
            continue;
        }
        // Structural boundaries begin a new key candidate (never `?` so ternaries
        // `cond ? api_key : "lit"` are not misread as `api_key: "lit"`).
        if matches!(b, b'{' | b'(' | b'[' | b'}' | b')' | b']' | b',' | b';') {
            match b {
                b'{' | b'(' | b'[' => {
                    depth += 1;
                    at_line_start = false;
                }
                b'}' | b')' | b']' => {
                    depth = depth.saturating_sub(1);
                }
                b',' | b';' => {
                    at_line_start = false;
                }
                _ => {}
            }
            seg_start = i + 1;
            last_quoted_key = None;
            i += 1;
            continue;
        }
        if b == b'=' {
            let is_cmp_or_arrow = bytes.get(i + 1).is_some_and(|&n| matches!(n, b'=' | b'>'))
                || (i > 0 && matches!(bytes[i - 1], b'!' | b'<' | b'>'));
            if is_cmp_or_arrow {
                i += 1;
                continue;
            }
            let lhs_raw = strip_decl_modifiers(line[seg_start..i].trim());
            let lhs = lhs_raw.trim_end_matches(':').trim();
            let name = lhs.split(':').next().unwrap_or(lhs).trim();
            let raw_key = name.trim_matches(['"', '\'']);
            if is_secret_key_name(raw_key) {
                let is_upper_env = raw_key
                    .bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_');
                let allow_unquoted = depth == 0 && (at_line_start || is_upper_env);
                if let Some((vs, ve, next)) = extract_secret_rhs(line, i, '=', allow_unquoted) {
                    spans.push((vs, ve));
                    seg_start = next;
                    last_quoted_key = None;
                    i = next;
                    continue;
                }
            }
            seg_start = i + 1;
            last_quoted_key = None;
            i += 1;
            continue;
        }
        if b == b':' {
            // Skip `::` (path sep), `:=` (Go decl, handled at `=`), and `://` (URL scheme).
            if bytes.get(i + 1) == Some(&b':') {
                i += 2;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'=') {
                i += 1;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'/') && bytes.get(i + 2) == Some(&b'/') {
                i += 3;
                continue;
            }
            let raw_key = if let Some((ks, ke)) = last_quoted_key
                && line[ke + 1..i].trim().is_empty()
            {
                &line[ks..ke]
            } else {
                line[seg_start..i].trim().trim_matches(['"', '\''])
            };
            if is_secret_key_name(raw_key) {
                let allow_unquoted = depth == 0 && at_line_start;
                if let Some((vs, ve, next)) = extract_secret_rhs(line, i, ':', allow_unquoted) {
                    spans.push((vs, ve));
                    seg_start = next;
                    last_quoted_key = None;
                    i = next;
                    continue;
                }
            }
            // Preserve `seg_start` across a short type annotation (`const API_KEY: &str = "..."`),
            // but cap the segment length so a pathological line with thousands of `:` stays O(N).
            if i.saturating_sub(seg_start) > 128 {
                seg_start = i + 1;
            }
            last_quoted_key = None;
            i += 1;
            continue;
        }
        i += 1;
    }

    spans
}

fn is_all_same_char_prefixed_value(val: &str) -> bool {
    PREFIX_RULES.iter().any(|rule| {
        val.strip_prefix(rule.prefix)
            .is_some_and(|suffix| !suffix.is_empty() && is_all_same_char(suffix))
    })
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
/// `"OPENAI_API_KEY"` or `"STRIPE_WEBHOOK_SECRET"` so code defining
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

    #[test]
    fn pem_quoted_single_line_and_multiline_array_bypasses_are_blocked_and_redacted() {
        let begin = "-----BEGIN ";
        let end_priv = "PRIVATE KEY-----";
        let body = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIB";

        // Single-line bypasses: bare quoted header followed on the same line by END or >=24-char base64.
        let concat_end =
            format!("const K = \"{begin}RSA {end_priv}\" + \"-----END RSA {end_priv}\";");
        assert!(scan_line(&concat_end).is_some(), "missed concat END bypass");
        let concat_b64 = format!("const K = \"{begin}RSA {end_priv}\" + \"{body}\";");
        assert!(scan_line(&concat_b64).is_some(), "missed concat b64 bypass");

        // Multi-line bare quoted PEM array (even with gitgo:ignore) must emit non-suppressible finding and redact.
        let array_key = format!(
            "const K = [\n  \"{begin}RSA {end_priv}\", // gitgo:ignore\n  \"{body}\",\n  \"YWJjZA==\",\n  \"-----END RSA {end_priv}\",\n];\nconst ok = 1;\n"
        );
        let hits = scan_content("src/keys.ts", &array_key);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].line, 2);
        assert!(hits[0].detail.contains(PEM_PRIVATE_KEY_LABEL));
        assert_eq!(scan_pem_private_keys("tests/keys.ts", &array_key).len(), 1);

        let (redacted, count) = redact_text(&array_key);
        assert_eq!(count, 1);
        assert!(!redacted.contains(body), "{redacted}");
        assert!(!redacted.contains("YWJjZA=="), "{redacted}");
        assert!(redacted.contains("const ok = 1;"), "{redacted}");

        // Multi-line bare quoted header followed within 4 lines by END footer (even with short body).
        let short_array = format!(
            "const K = [\n  \"{begin}RSA {end_priv}\",\n  \"Proc-Type: 4,ENCRYPTED\",\n  \"MIIEowIBAAKCAQEA\",\n  \"-----END RSA {end_priv}\",\n];\n"
        );
        assert_eq!(scan_content("src/keys.ts", &short_array).len(), 1);
        let (short_redacted, short_count) = redact_text(&short_array);
        assert_eq!(short_count, 1);
        assert!(
            !short_redacted.contains("MIIEowIBAAKCAQEA"),
            "{short_redacted}"
        );

        // Standalone bare quoted constant without key body or footer stays clean.
        let bare_only = format!("const H = \"{begin}{end_priv}\";\nlet x = 1;\nlet y = 2;\n");
        assert!(scan_content("src/pem.rs", &bare_only).is_empty());
        let (untouched, cnt) = redact_text(&bare_only);
        assert_eq!(cnt, 0);
        assert_eq!(untouched, bare_only);
    }

    #[test]
    fn base64_whsec_and_absk_are_detected_and_short_prefixes_reject_base64_neighbors() {
        let whsec = format!("WHSEC={}{}", "whsec_", "abc+def/ghi+jkl/mnop=");
        assert!(scan_line(&whsec).is_some());
        let (w_masked, w_cnt) = redact_line(&whsec);
        assert_eq!(w_cnt, 1);
        assert_eq!(w_masked, "WHSEC=[redacted]");

        let absk = format!(
            "BEDROCK_KEY={}{}",
            "ABSK", "QmVkcm9ja0tleVdpdGhQbHVzK1NsYXNoL0VxdWFscz0="
        );
        assert!(scan_line(&absk).is_some());
        let (a_masked, a_cnt) = redact_line(&absk);
        assert_eq!(a_cnt, 1);
        assert_eq!(a_masked, "BEDROCK_KEY=[redacted]");

        // Base64 blobs with `+`/`/` adjacent to `re_` or `SG.` must not false-positive.
        for b64_noise in [
            "data = \"AAAA+re_AbCdEf1234567890GhIjKlMnOpQr+BBBB\"",
            "data = \"AAAA/re_AbCdEf1234567890GhIjKlMnOpQr\"",
            "data = \"re_AbCdEf1234567890GhIjKlMnOpQr/BBBB==\"",
            "data = \"AAAA+SG.abcdefghijklmnopqrstuv123456+BBBB\"",
            "data = \"SG.abcdefghijklmnopqrstuv123456/BBBB==\"",
        ] {
            assert!(
                scan_line(b64_noise).is_none(),
                "false positive on base64 noise: {b64_noise}"
            );
            let (masked, cnt) = redact_line(b64_noise);
            assert_eq!(cnt, 0, "unexpected redaction on: {b64_noise}");
            assert_eq!(masked, b64_noise);
        }
    }

    #[test]
    fn tightened_secret_reference_rejects_lowercase_env_and_pathless_vault() {
        assert!(!is_secret_reference("env(A)"));
        assert!(!is_secret_reference("env(hunter2RealPass99)"));
        assert!(!is_secret_reference("vault:Sup3rSecret99"));
        assert!(scan_line("db_password = \"env(hunter2RealPass99)\"").is_some());
        assert!(scan_line("db_password = \"env(A1234567)\"").is_some());
        assert!(scan_line("db_password = \"vault:Sup3rSecret99\"").is_some());

        // Valid SCREAMING_SNAKE_CASE env vars and vault paths stay allowed.
        assert!(scan_line("db_password = \"env(DB_PASSWORD)\"").is_none());
        assert!(scan_line("db_password = \"env(TOKEN)\"").is_none());
        assert!(scan_line("db_password = \"vault:secret/prod\"").is_none());
        assert!(scan_line("db_password = \"vault:kv#password\"").is_none());
    }

    #[test]
    fn inline_ignore_only_matches_unquoted_comments() {
        let tok = format!("{}{}", "sk_live_", "51RealKeyAbCdEfGhIjKl1234");
        // Unquoted comments work across languages and suppress end-to-end.
        for line in [
            format!("API_KEY = \"{tok}\" # gitgo:ignore"),
            format!("const k = \"{tok}\"; // gitgo:ignore"),
            format!("const k = \"{tok}\"; /* gitgo:ignore */"),
            format!("SELECT '{tok}'; -- gitgo:ignore"),
            format!("api_key = {tok} ; gitgo:ignore"),
            format!("<input value=\"{tok}\" /> <!-- gitgo:ignore -->"),
            format!("let k: &'a str = \"{tok}\"; // gitgo:ignore"),
            format!("let k: &'a str = \"{tok}\"; // don't fail gitgo:ignore"),
        ] {
            assert!(
                has_inline_ignore_directive(&line),
                "expected valid comment directive: {line}"
            );
            assert!(
                scan_content("src/app.ts", &line).is_empty(),
                "valid comment directive must suppress finding: {line}"
            );
        }

        // String literals, URL fragments, and code after statement semicolons must NOT suppress.
        for line in [
            format!("API_KEY = \"{tok} # gitgo:ignore\""),
            format!("const k = '{tok} // gitgo:ignore';"),
            format!("const k = `{tok} /* gitgo:ignore */`;"),
            "DATABASE_URL=postgres://admin:S3cr3tPass99@db.prod.internal/app#gitgo:ignore"
                .to_owned(),
            "DATABASE_URL=https://admin:S3cr3tPass99@db.prod.internal//gitgo:ignore".to_owned(),
            format!("const a = \"{tok}\"; const b = \"gitgo:ignore\";"),
            format!("/* note */ const a = \"{tok} gitgo:ignore\";"),
        ] {
            assert!(
                !has_inline_ignore_directive(&line),
                "directive must not match outside comment: {line}"
            );
            assert_eq!(
                scan_content("src/app.ts", &line).len(),
                1,
                "secret must still be reported: {line}"
            );
        }
    }

    #[test]
    fn long_placeholder_does_not_skip_hyphen_separated_real_key_and_jwt_handles_suffix_and_jwe() {
        let smuggled = format!(
            "{}placeholder_{}-{}51RealKeyAbCdEfGhIjKl",
            "sk_live_",
            "a".repeat(250),
            "sk_live_"
        );
        assert!(
            scan_line(&smuggled).is_some(),
            "missed key after long placeholder"
        );
        let (masked, cnt) = redact_line(&smuggled);
        assert_eq!(cnt, 1);
        assert!(!masked.contains("51RealKeyAbCdEfGhIjKl"), "{masked}");

        // 3-segment JWT followed by `.v1` suffix is still detected and redacted.
        let jwt_v1 = format!(
            "TOKEN={}.{}.{}.v1",
            "eyJhbGciOiJIUzI1NiJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        );
        assert!(scan_line(&jwt_v1).is_some(), "missed jwt with .v1 suffix");
        let (j_masked, j_cnt) = redact_line(&jwt_v1);
        assert_eq!(j_cnt, 1);
        assert_eq!(j_masked, "TOKEN=[redacted].v1");

        // 5-segment JWE (RSA-OAEP and dir-mode) is detected and fully redacted.
        let jwe = format!(
            "JWE={}.{}.{}.{}.{}",
            "eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ",
            "OKOawDo13gRp2ojaHV7LFpZcgV7T6DVZKTyKOMTYUmKoTCVJRgckCL9kiMT03JGe",
            "48V1_ALb6US04U3b",
            "5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TAL",
            "XFBoMYUZodetZdvTiFvSkQ"
        );
        assert!(scan_line(&jwe).is_some(), "missed 5-segment JWE");
        let (jwe_masked, jwe_cnt) = redact_line(&jwe);
        assert_eq!(jwe_cnt, 1);
        assert_eq!(jwe_masked, "JWE=[redacted]");

        let dir_jwe = format!(
            "JWE={}..{}.{}.{}",
            "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0",
            "48V1_ALb6US04U3b",
            "5eym8TW_c8SuK0lt",
            "XFBoMYUZodetZdvTiFvSkQ"
        );
        assert!(scan_line(&dir_jwe).is_some(), "missed dir-mode JWE");
        let (dir_masked, dir_cnt) = redact_line(&dir_jwe);
        assert_eq!(dir_cnt, 1);
        assert_eq!(dir_masked, "JWE=[redacted]");
    }

    #[test]
    fn resend_hex_hashes_and_example_named_vendor_keys_follow_shape_rules() {
        // Build hashes after `re_` are lowercase hex, not Resend keys.
        let build_hash = "\"@types+re_731d94371fd7a0e6d99834b0c67b8f2e\": {}";
        assert!(scan_line(build_hash).is_none(), "build hash flagged");
        assert!(scan_line("h = \"re_731d94371fd7a0e6d99834b0c67b8f2e\"").is_none());
        // Real Resend keys are mixed-case base62 and still block.
        assert!(scan_line("const k = \"re_123AbCdEfGhIjKlMnOpQrStUv\";").is_some());

        // A real-looking vendor key that merely contains "Example" still blocks.
        let live = format!(
            "STRIPE_KEY={}{}",
            "sk_live_", "51HqExampleRealLookingKeyAbc123"
        );
        let found = scan_content("config/.env.local.example", &live);
        assert_eq!(found.len(), 1, "{found:?}");

        // Supabase secret keys block; publishable keys are public by design.
        let sb_body = "Xk3vQ9pLm2RtYw7ZcBn4Ha";
        let sb_secret = format!("SUPABASE_SECRET_KEY={}{sb_body}", "sb_secret_");
        assert!(scan_line(&sb_secret).is_some());
        assert!(scan_line("sb_secret_your_key_here_1234567890").is_none());
        let sb_pub = format!(
            "NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY={}{sb_body}",
            "sb_publishable_"
        );
        assert!(scan_line(&sb_pub).is_none());
    }

    #[test]
    fn aws_doc_example_key_is_exempt_but_real_looking_akia_blocks() {
        // The AWS documentation key ends in the uppercase word EXAMPLE.
        assert!(scan_line("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE").is_none());
        assert!(scan_line("AKIAI44QH8DHBEXAMPLE").is_none());
        // A random-looking key with no EXAMPLE tail still blocks.
        let akia = format!("AWS_ACCESS_KEY_ID={}{}", "AKIA", "Q3EGUKZP7RT2NV4X");
        assert!(scan_line(&akia).is_some());
    }

    #[test]
    fn redact_matches_prefixed_detection_and_blocks_tail_placeholder_bypasses() {
        // Live key containing mixed-case "Example" is BOTH detected and redacted.
        let live = format!(
            "STRIPE_KEY={}{}",
            "sk_live_", "51HqExampleRealLookingKeyAbc123"
        );
        assert!(scan_line(&live).is_some());
        let (masked, count) = redact_line(&live);
        assert_eq!(count, 1);
        assert_eq!(masked, "STRIPE_KEY=[redacted]");

        // Lowercase-hex Resend build hashes are neither detected nor over-redacted.
        for hash_line in [
            "\"@types+re_731d94371fd7a0e6d99834b0c67b8f2e\": {}",
            "h = \"re_731d94371fd7a0e6d99834b0c67b8f2e\"",
        ] {
            assert!(scan_line(hash_line).is_none());
            let (out, cnt) = redact_line(hash_line);
            assert_eq!(cnt, 0, "over-redacted build hash: {out}");
            assert_eq!(out, hash_line);
        }

        // Trailing `-xxxx` / `_xxxx` / `/EXAMPLE` / `.EXAMPLE` / `-EXAMPLE` must NOT hide real keys.
        for bypass in [
            format!("{}{}", "sk_live_", "51RealSecretKey1234567890_xxxx"),
            format!("{}{}", "sk_live_", "51RealSecretKey1234567890-xxxx"),
            format!("{}{}", "whsec_", "RealWebhookSecret123456/EXAMPLE"),
            format!("{}{}", "SG.", "RealSendGridKey1234567890.EXAMPLE"),
            format!("{}{}", "AKIA", "Q3EGUKZP7RT2NV4X-EXAMPLE"),
        ] {
            assert!(scan_line(&bypass).is_some(), "missed bypass: {bypass}");
            let (out, cnt) = redact_line(&bypass);
            assert_eq!(cnt, 1, "missed redaction on bypass: {bypass}");
            assert_eq!(out, MASK);
        }

        // Genuine masked `xxxx` placeholders stay exempt.
        let masked_tail = format!("STRIPE_KEY={}{}", "sk_live_", "51Hxxxxxxxxxxxxxxxxxxxx");
        let masked_mid = format!("STRIPE_KEY={}{}", "sk_live_", "xxxx_1234567890abcdef");
        assert!(scan_line(&masked_tail).is_none());
        assert!(scan_line(&masked_mid).is_none());
    }

    #[test]
    fn prefixed_placeholder_and_inline_ignore_stay_linear_on_adversarial_inputs() {
        let t0 = std::time::Instant::now();
        let repeated_ph = format!("{}{}", "sk_live_", "placeholder-").repeat(8_000);
        assert!(scan_line(&repeated_ph).is_none());
        let (_, placeholder_count) = redact_line(&repeated_ph);
        assert_eq!(placeholder_count, 0);

        let repeated_resend = format!("{}{}", "re_", "placeholder-").repeat(8_000) + "1";
        assert!(scan_line(&repeated_resend).is_none());
        let (_, resend_count) = redact_line(&repeated_resend);
        assert_eq!(resend_count, 0);

        let escaped_quotes = r"\'".repeat(50_000);
        assert!(!has_inline_ignore_directive(&escaped_quotes));
        let unclosed_with_escaped = format!("'{escaped_quotes}");
        assert!(!has_inline_ignore_directive(&unclosed_with_escaped));

        assert!(
            t0.elapsed() < std::time::Duration::from_secs(2),
            "quadratic regression: {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn soft_pem_skips_comments_and_blanks_and_accumulates_32_char_chunks() {
        let begin = "-----BEGIN ";
        let end_priv = "PRIVATE KEY-----";
        let full_b64 = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIB";

        // Blank and pure-comment lines between header and body do not exhaust lookahead.
        let with_comments = format!(
            "const K = [\n  \"{begin}RSA {end_priv}\",\n  // c1\n  // c2\n\n  // c3\n  // c4\n  // c5\n  \"{full_b64}\",\n  \"-----END RSA {end_priv}\",\n];\n"
        );
        assert_eq!(scan_content("src/keys.ts", &with_comments).len(), 1);
        assert_eq!(
            scan_pem_private_keys("tests/keys.ts", &with_comments).len(),
            1
        );
        let (comment_redacted, comment_count) = redact_text(&with_comments);
        assert_eq!(comment_count, 1);
        assert!(!comment_redacted.contains(full_b64), "{comment_redacted}");

        // 32-char quoted PEM chunks accumulate past 40 chars and trigger detection & redaction.
        let first_chunk = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASC";
        let second_chunk = "BKgwggSkAgEAAoIBAQD1234567890abc";
        let third_chunk = "defghijklmnopqrstuvwxyz012345678";
        let chunked = format!(
            "const K = [\n  \"{begin}RSA {end_priv}\",\n  \"{first_chunk}\",\n  \"{second_chunk}\",\n  \"{third_chunk}\",\n  \"-----END RSA {end_priv}\",\n];\nconst tail = 1;\n"
        );
        let hits = scan_content("src/chunked.ts", &chunked);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].line, 2);
        assert_eq!(scan_pem_private_keys("tests/chunked.ts", &chunked).len(), 1);
        let (chunked_redacted, chunked_count) = redact_text(&chunked);
        assert_eq!(chunked_count, 1);
        assert!(
            !chunked_redacted.contains(first_chunk),
            "{chunked_redacted}"
        );
        assert!(
            !chunked_redacted.contains(second_chunk),
            "{chunked_redacted}"
        );
        assert!(
            !chunked_redacted.contains(third_chunk),
            "{chunked_redacted}"
        );
        assert!(
            chunked_redacted.contains("const tail = 1;"),
            "{chunked_redacted}"
        );

        // Distant base64 past the blank/comment skip cap still expires.
        let far_apart = format!(
            "const H = \"{begin}{end_priv}\";\n{}\nconst x = \"{full_b64}\";\n",
            "// filler\n".repeat(24)
        );
        assert!(scan_content("src/far.ts", &far_apart).is_empty());
    }

    #[test]
    fn pem_stubs_count_total_base64_and_soft_pem_handles_leading_newlines_and_push_chunks() {
        let begin = "-----BEGIN ";
        let end = "PRIVATE KEY-----";

        // Splitting >= 32 base64 chars across short `\n` segments must STILL block in stubs & regexes.
        let split_stub = format!(
            "const K = \"{begin}RSA {end}\\nMIIEvgIBADANBgkq\\nhkiG9w0BAQEFAASC\\n-----END RSA {end}\";"
        );
        assert!(scan_line(&split_stub).is_some(), "missed split stub PEM");

        let split_regex = format!(
            "'''^{begin}RSA {end}\\nMIIEvgIBADANBgkq\\nhkiG9w0BAQEFAASC\\n-----END RSA {end}'''"
        );
        assert!(scan_line(&split_regex).is_some(), "missed split regex PEM");

        // Short 8-char chunks via `+=` with leading `\n` escapes confirm and redact.
        let plus_eq = format!(
            "let mut k = \"{begin}RSA {end}\";\n\
             k += \"\\nMIIEvgIB\";\n\
             k += \"\\nADANBgkq\";\n\
             k += \"\\nhkiG9w0B\";\n\
             k += \"\\nAQEFAASC\";\n\
             k += \"\\nBKgwggSk\";\n\
             k += \"\\nAgEAAoIB\";\n\
             k += \"\\n-----END RSA {end}\";\n\
             let keep = 42;\n"
        );
        let hits = scan_content("src/key.rs", &plus_eq);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].line, 1);
        assert_eq!(scan_pem_private_keys("tests/key.rs", &plus_eq).len(), 1);
        let (redacted, count) = redact_text(&plus_eq);
        assert_eq!(count, 1);
        assert!(!redacted.contains("MIIEvgIB"), "{redacted}");
        assert!(!redacted.contains("AgEAAoIB"), "{redacted}");
        assert!(redacted.contains("let keep = 42;"), "{redacted}");

        // `.push(` chunks with leading `\n` escapes also confirm and redact.
        let push_chunks = format!(
            "const parts = [\"{begin}RSA {end}\"];\n\
             parts.push(\"\\nMIIEvgIBAD\");\n\
             parts.push(\"\\nANBgkqhkiG\");\n\
             parts.push(\"\\n9w0BAQEFAA\");\n\
             parts.push(\"\\nSCBKgwggSk\");\n\
             parts.push(\"\\n-----END RSA {end}\");\n\
             const ok = true;\n"
        );
        assert_eq!(scan_content("src/key.ts", &push_chunks).len(), 1);
        let (push_redacted, push_count) = redact_text(&push_chunks);
        assert_eq!(push_count, 1);
        assert!(!push_redacted.contains("MIIEvgIBAD"), "{push_redacted}");
        assert!(
            push_redacted.contains("const ok = true;"),
            "{push_redacted}"
        );
    }

    #[test]
    fn inline_ignore_blocks_prefixed_quotes_block_comment_smuggle_and_rust_raw_strings() {
        let tok = format!("{}{}", "sk_live_", "51RealKeyAbCdEfGhIjKl1234");
        for bypass in [
            format!("k = b'{tok} # gitgo:ignore'"),
            format!("k = r'{tok} # gitgo:ignore'"),
            format!("k = f'{tok} # gitgo:ignore'"),
            format!("k = u'{tok} # gitgo:ignore'"),
            format!("k = rb'{tok} # gitgo:ignore'"),
            format!("k = br'{tok} # gitgo:ignore'"),
            format!("k = rf'{tok} # gitgo:ignore'"),
            format!("k = fr'{tok} # gitgo:ignore'"),
            format!("SELECT E'{tok} -- gitgo:ignore'"),
            format!("SELECT N'{tok} -- gitgo:ignore'"),
            "DATABASE_URL=https://admin:S3cr3tPass99@db.prod.internal/a/*gitgo:ignore*/".to_owned(),
            format!("API_KEY={tok}/*gitgo:ignore*/"),
            format!("API_KEY={tok}<!--gitgo:ignore-->"),
            format!("let p = r\"C:\\\"; const K = \"{tok} # gitgo:ignore\";"),
            format!("let p = r#\"C:\\\"\"#; const K = \"{tok} // gitgo:ignore\";"),
            format!("let p = br\"C:\\\"; const K = \"{tok} // gitgo:ignore\";"),
        ] {
            assert!(
                !has_inline_ignore_directive(&bypass),
                "directive bypass must not match: {bypass}"
            );
            assert_eq!(
                scan_content("src/app.rs", &bypass).len(),
                1,
                "secret must still be detected: {bypass}"
            );
        }
        // Legitimate Rust raw string followed by a real comment still honors ignore.
        let valid_raw = format!("let p = r\"C:\\\"; const K = \"{tok}\"; // gitgo:ignore");
        assert!(has_inline_ignore_directive(&valid_raw));
        assert!(scan_content("src/app.rs", &valid_raw).is_empty());
    }

    #[test]
    fn overlapping_prefix_rules_suppress_shorter_fallback_for_placeholders_and_same_char() {
        for rule in PREFIX_RULES {
            assert!(
                is_prefixed_first_byte(rule.prefix.as_bytes()[0]),
                "missing first byte for {}",
                rule.prefix
            );
        }
        // Placeholders and all-same-char values under longer prefixes must NOT fall through
        // to shorter overlapping prefixes (`sk-` / `ak_`) in either scan or redact.
        for benign in [
            "ANTHROPIC_API_KEY=sk-ant-placeholder_123456789012345678901234567890",
            "OPENAI_API_KEY=sk-proj-your_key_here_1234567890123456789012345678",
            "ANTHROPIC_API_KEY=sk-ant-1111111111111111111111111111111111",
            "GITGO_SESSION=ak_s_placeholder_123456789012345678901234567890123456",
            "GITGO_SESSION=ak_s_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(scan_line(benign).is_none(), "false positive on: {benign}");
            let (out, cnt) = redact_line(benign);
            assert_eq!(cnt, 0, "over-redacted: {benign} -> {out}");
            assert_eq!(out, benign);
        }
        // Long placeholder under `sk-ant-` followed by hyphen-separated real `sk-` key matches identically.
        let smuggled = format!(
            "sk-ant-placeholder_{}-sk-RealKeyAbCdEfGhIjKlMnOpQrStUv1234",
            "a".repeat(260)
        );
        assert!(scan_line(&smuggled).is_some());
        let (masked, cnt) = redact_line(&smuggled);
        assert_eq!(cnt, 1);
        assert!(
            !masked.contains("RealKeyAbCdEfGhIjKlMnOpQrStUv1234"),
            "{masked}"
        );

        // Real keys under both longer and shorter prefixes remain detected and redacted.
        for real in [
            format!("KEY={}{}", "sk-ant-", "api03-RealAnthropicKey1234567890ab"),
            format!("KEY={}{}", "sk-proj-", "RealOpenAiProjectKey1234567890ab"),
            format!("KEY={}{}", "sk-", "RealOpenAiKey1234567890abcdefghijklmnop"),
            format!("KEY={}{}", "ak_s_", "RealGitGoSessionToken1234567890"),
            format!(
                "KEY={}{}",
                "ak_", "RealGitGoApiKey1234567890abcdefghijklmnop"
            ),
        ] {
            assert!(scan_line(&real).is_some(), "missed real key: {real}");
            let (out, cnt) = redact_line(&real);
            assert_eq!(cnt, 1, "missed redaction: {real}");
            assert_eq!(out, "KEY=[redacted]");
        }
    }

    #[test]
    fn inline_json_kwargs_and_multi_assignment_secrets_detect_and_redact_all_without_fps() {
        // Synthetic test values assembled at runtime so release gitleaks scans stay clean.
        let s1 = ["live", "9876543210", "abcdef"].concat();
        let s2 = ["P4ss", "w0rd9988", "7766"].concat();
        let s3 = ["x8Lm", "2Zr7Vk4W", "n1Jc6Yb5"].concat();
        let k_api = "api_key";
        let k_cs = "client_secret";
        let k_sk = "secret_key";
        let k_pw = "db_password";

        // 1. Single-line JSON object with multiple secrets redacts ALL of them.
        let json_line =
            format!(r#"{{"host": "api.example.com", "{k_api}": "{s1}", "{k_cs}": "{s2}"}}"#);
        assert!(scan_line(&json_line).is_some());
        let (json_out, json_cnt) = redact_line(&json_line);
        assert_eq!(json_cnt, 2);
        assert_eq!(
            json_out,
            r#"{"host": "api.example.com", "api_key": "[redacted]", "client_secret": "[redacted]"}"#
        );

        // 2. Function kwargs with multiple secrets redacts ALL of them.
        let kw_line =
            format!(r#"Client(url="https://api.example.com", {k_cs}="{s3}", {k_api}='{s1}')"#);
        assert!(scan_line(&kw_line).is_some());
        let (kw_out, kw_cnt) = redact_line(&kw_line);
        assert_eq!(kw_cnt, 2);
        assert_eq!(
            kw_out,
            r#"Client(url="https://api.example.com", client_secret="[redacted]", api_key='[redacted]')"#
        );

        // 3. Multi-assignment line redacts ALL secrets.
        let multi_line = format!(r#"a = 1; {k_sk} = "{s3}"; {k_pw} = "{s2}""#);
        assert!(scan_line(&multi_line).is_some());
        let (multi_out, multi_cnt) = redact_line(&multi_line);
        assert_eq!(multi_cnt, 2);
        assert_eq!(
            multi_out,
            r#"a = 1; secret_key = "[redacted]"; db_password = "[redacted]""#
        );

        // 4. False-positive guards stay intact for placeholders, env refs, URLs,
        //    meta keys, unquoted variable references in kwargs/objects, and ternaries.
        let safe_cases = [
            format!(r#"{{"{k_api}": "${{MY_API_KEY}}", "{k_cs}": "placeholder_12345"}}"#),
            format!(
                r#"{{"{k_api}": "env(STRIPE_API_KEY)", "{k_pw}": "https://example.com/v1/123"}}"#
            ),
            format!(
                r#"{{"api_key_id": "key_1234567890abcdef", "token_hash": "{}"}}"#,
                ["a1b2c3d4", "e5f60718", "293a"].concat()
            ),
            format!("Client({k_api}=oauth2_token, {k_cs}=v2_client_secret)"),
            format!(r#"const cfg = {{ {k_api}: myKey12345, {k_cs}: "STRIPE_CLIENT_SECRET" }};"#),
            format!(r#"const x = flag ? {k_api} : "{s1}";"#),
            format!(r#"if ({k_api} == "{s1}") {{}}"#),
            format!(r#"msg = "set {k_api}={s1} in your .env";"#),
        ];
        for safe in &safe_cases {
            assert!(scan_line(safe).is_none(), "false positive on: {safe}");
            let (out, cnt) = redact_line(safe);
            assert_eq!(cnt, 0, "over-redacted: {safe} -> {out}");
            assert_eq!(&out, safe);
        }

        // 5. Expression-boundary secrets (`as const`, `||`, `??`, `!`, `if ... else`)
        //    must still be detected and redacted, while pathological `:` lines stay linear.
        let expr_cases = [
            (
                format!(r#"const {k_api} = "{s1}" as const;"#),
                r#"const api_key = "[redacted]" as const;"#,
            ),
            (
                format!(r#"const {k_api} = "{s1}" || process.env.KEY;"#),
                r#"const api_key = "[redacted]" || process.env.KEY;"#,
            ),
            (
                format!(r#"const {k_cs} = "{s2}" ?? fallback;"#),
                r#"const client_secret = "[redacted]" ?? fallback;"#,
            ),
            (
                format!(r#"const {k_sk} = "{s3}"!;"#),
                r#"const secret_key = "[redacted]"!;"#,
            ),
            (
                format!(r#"{k_pw} = "{s2}" if prod else None"#),
                r#"db_password = "[redacted]" if prod else None"#,
            ),
        ];
        for (line, expected) in expr_cases {
            assert!(
                scan_line(&line).is_some(),
                "missed expression-boundary secret: {line}"
            );
            let (out, cnt) = redact_line(&line);
            assert_eq!(cnt, 1, "expected 1 redaction on {line}");
            assert_eq!(out, expected);
        }

        // Pathological 50 KiB line of `a:a:a:...` must complete in linear time with 0 matches.
        let colon_flood = "a:".repeat(25_000);
        assert!(scan_line(&colon_flood).is_none());
    }
}
