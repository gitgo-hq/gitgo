//! Masks secrets in source text before it goes to a model. Line breaks and
//! line count are kept, so line numbers in the model's answer still point at
//! the original file.

/// Prefixes of vendor keys and tokens. The token after the prefix (letters,
/// digits, `_` and `-`) is masked.
const PREFIXES: &[&str] = &[
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "whsec_",
    "pk_live_",
    "pk_test_",
    "shpat_",
    "shpca_",
    "shppa_",
    "shpss_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "sk-ant-",
    "sk-proj-",
    "AKIA",
    "ASIA",
    "ABSK",
    "AIza",
    "re_",
    "SG.",
    "sq0atp-",
    "sq0csp-",
    "EAAA",
    "npm_",
    "pypi-",
    "hf_",
    "dop_v1_",
    "rzp_live_",
    "rzp_test_",
    "sk-",
    "ya29.",
    "xapp-",
    "xoxe-",
    "key-",
    "glrt-",
    "gldt-",
    "dckr_pat_",
    "lin_api_",
    "sbp_",
    "ATATT",
    "cfut_",
    "gsk_",
    "xai-",
    "hvs.",
    "hvb.",
    "dapi",
    "PMAK-",
    "glc_",
    "glsa_",
    "NRAK-",
    "AGE-SECRET-KEY-1",
    // GitGo's own: session tokens before API keys, whose prefix they share.
    "ak_s_",
    "grt_",
    "ak_",
];

/// Prefixes common enough in ordinary words or names that the token after
/// them must be long (legacy `sk-` keys run 48 characters, `xai-` keys 80,
/// Databricks tokens 32, Vault and Grafana tokens more).
const LONG_PREFIXES: &[(&str, usize)] = &[
    ("sk-", 32),
    ("xai-", 40),
    ("dapi", 32),
    ("hvs.", 24),
    ("hvb.", 24),
    ("glc_", 32),
    ("glsa_", 32),
    ("ABSK", 24),
    ("re_", 24),
    ("cfut_", 24),
];

/// Unambiguous high-specificity vendor prefixes whose random secrets may
/// contain no digits and must still be masked, when [`NO_DIGIT_MIN`] long.
const NO_DIGIT_PREFIXES: &[&str] = &[
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "whsec_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "sk-ant-",
    "sk-proj-",
    "AGE-SECRET-KEY-1",
    "ABSK",
    "cfut_",
];

/// Shortest token after a [`NO_DIGIT_PREFIXES`] prefix with no digit, so
/// names such as `ghs_installation_token` or `sk_live_mode_enabled` stay.
const NO_DIGIT_MIN: usize = 20;

/// Vendor prefixes whose payloads use standard base64 (`+`, `/`, `=`) in
/// addition to regular token characters.
const BASE64_PREFIXES: &[&str] = &["whsec_", "ABSK", "EAAA", "glc_"];

/// Maximum body lines masked after a private-key header, so a header whose
/// block never ends can never wipe the rest of a file to EOF.
const MAX_PEM_BLOCK_LINES: usize = 256;

/// Maximum pre-body preamble lines (armored headers, blank/empty-string lines,
/// or comment lines) allowed to keep a [`Pem::Soft`] block alive.
const MAX_PEM_SOFT_PRE_BODY_LINES: usize = 8;

/// A run of this many base64 characters on a line is key body.
const PEM_BODY_RUN: usize = 40;

/// GitGo's own credentials: session tokens (`ak_s_`), runner tokens
/// (`grt_`) and API keys (`ak_`), each the prefix and 43 base64url
/// characters, with the shortest token after the prefix taken for one
/// (24, 24 and 40 with the prefix), so a name such as `ak_count` or
/// `grt_x` stays. Random base64url need not hold a digit, so none is
/// required.
const GITGO_PREFIXES: &[(&str, usize)] = &[("ak_s_", 19), ("grt_", 20), ("ak_", 37)];

/// What a masked token becomes.
pub const MASK: &str = "[redacted]";

/// `text` with keys, tokens, JWTs, private-key blocks, URL passwords,
/// webhook URLs, `Bearer`, `Basic`, `Token`, `ApiKey`, `Digest` and
/// `AWS4-HMAC-SHA256` credentials, values assigned to secret-looking names
/// (also when the value starts on the next line), and the data of
/// Kubernetes Secrets masked.
pub fn redact(text: &str) -> String {
    let secret_docs = kube_secret_docs(text);
    let mut doc = 0;
    let mut out = String::with_capacity(text.len());
    let mut pem = Pem::Off;
    let mut carry = Carry::None;
    for line in text.split_inclusive('\n') {
        let (body, newline) = match line.strip_suffix('\n') {
            Some(body) => (body, "\n"),
            None => (line, ""),
        };
        if doc_separator(body) {
            doc += 1;
            carry = Carry::None;
        }
        if pem_line(body, &mut pem) {
            carry = Carry::None;
            out.push_str(MASK);
            out.push_str(newline);
            continue;
        }
        let secret_doc = secret_docs.get(doc).copied().unwrap_or(false);
        let (masked, next) = redact_carried(body, carry, secret_doc);
        carry = next;
        out.push_str(&masked);
        out.push_str(newline);
    }
    out
}

/// The private-key block a line is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pem {
    Off,
    /// Every line up to and with `-----END`, at most `left` more.
    Strict {
        left: usize,
    },
    /// After a header in a string that closes on its line, or in prose:
    /// lines that look like key body, at most `left` more. `body`: one did.
    /// `pre_body`: remaining preamble lines allowed before key body starts.
    Soft {
        left: usize,
        body: bool,
        pre_body: usize,
    },
}

fn is_pgp_armored_header_line(body: &str) -> bool {
    body.contains("Version:")
        || body.contains("Comment:")
        || body.contains("Hash:")
        || body.contains("Charset:")
}

fn is_pem_blank_or_empty_string_line(body: &str) -> bool {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return true;
    }
    let s = trimmed.trim_end_matches([',', ';', '+', '.', ')', '\\', ' ', '\t']);
    let Some(q_off) = string_literal_quote_offset(s) else {
        return false;
    };
    let quoted = s[q_off..].trim_end_matches('#');
    let mut inner = quoted.trim_matches(QUOTES);
    if inner.len() == quoted.len() {
        return false;
    }
    while let Some(rest) = inner
        .strip_suffix("\\n")
        .or_else(|| inner.strip_suffix("\\r"))
    {
        inner = rest;
    }
    inner.trim().is_empty()
}

fn is_pem_comment_line(body: &str) -> bool {
    let trimmed = body.trim_start();
    trimmed.starts_with('#')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("--")
        || trimmed.starts_with(';')
        || trimmed.starts_with("<!--")
}

/// True when `body` is masked as part of a private key, given the block
/// the lines before opened. `pem` becomes the block after it.
fn pem_line(body: &str, pem: &mut Pem) -> bool {
    if let Some((mask, next)) = pem_header(body) {
        *pem = next;
        return mask;
    }
    match *pem {
        Pem::Strict { left } if left > 0 => {
            *pem = if body.contains("-----END") {
                Pem::Off
            } else {
                Pem::Strict { left: left - 1 }
            };
            true
        }
        Pem::Soft {
            left,
            body: seen,
            pre_body,
        } if left > 0 => {
            let end = body.contains("-----END");
            let key = base64_run(body) >= PEM_BODY_RUN
                || body.contains("Proc-Type:")
                || body.contains("DEK-Info:")
                || (seen && pem_tail(body));
            if key {
                *pem = if end {
                    Pem::Off
                } else {
                    Pem::Soft {
                        left: left - 1,
                        body: true,
                        pre_body: 0,
                    }
                };
                return true;
            }
            if end {
                *pem = Pem::Off;
                // An `-----END` straight after a bare header constant holds no key.
                return seen;
            }
            if !seen
                && pre_body > 0
                && (is_pgp_armored_header_line(body)
                    || is_pem_blank_or_empty_string_line(body)
                    || is_pem_comment_line(body))
            {
                *pem = Pem::Soft {
                    left: left - 1,
                    body: false,
                    pre_body: pre_body - 1,
                };
                return false;
            }
            *pem = Pem::Off;
            false
        }
        _ => {
            *pem = Pem::Off;
            false
        }
    }
}

fn has_unclosed_quote(prefix: &str, quote: u8) -> bool {
    let bytes = prefix.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else if matches!(b, b'"' | b'\'' | b'`') && !stray_quote(prefix, i) {
            in_quote = Some(b);
        }
        i += 1;
    }
    in_quote == Some(quote)
}

/// For a line with a private-key header: whether the line is masked, and
/// the block it opens. A key that ends on the line (`-----END` after the
/// header) masks the line only. A header in a string that closes on the
/// line (`"-----BEGIN PRIVATE KEY-----",`, `"…-----\n" .`) or in prose
/// opens a soft block, and the line stays unless it holds key body. Any
/// other header masks every line up to `-----END`.
fn pem_header(body: &str) -> Option<(bool, Pem)> {
    let (first_end, start, end) = pem_private_key_headers(body)?;
    if body[end..].contains("-----END") {
        return Some((true, Pem::Off));
    }
    let key_body = base64_run(body) >= PEM_BODY_RUN;
    let (_, open_quote) = strip_trailing_open_quote(&body[..start]);
    let soft = if let Some(q) = open_quote {
        u8::try_from(q).is_ok_and(|q| closing_quote(body, end - 1, q, false).is_some())
    } else {
        let rest = body[end..].trim_start();
        if let Some(q) = rest
            .as_bytes()
            .first()
            .copied()
            .filter(|b| matches!(b, b'"' | b'\'' | b'`'))
        {
            !key_body && has_unclosed_quote(&body[..start], q)
        } else {
            !key_body
                && !rest.is_empty()
                && !rest.starts_with(['\\', '<', '%', '&', '"', '\'', '`'])
        }
    };
    let mask = !soft || key_body || body[first_end..].contains("-----END");
    let next = if soft {
        Pem::Soft {
            left: MAX_PEM_BLOCK_LINES,
            body: key_body,
            pre_body: if key_body {
                0
            } else {
                MAX_PEM_SOFT_PRE_BODY_LINES
            },
        }
    } else {
        Pem::Strict {
            left: MAX_PEM_BLOCK_LINES,
        }
    };
    Some((mask, next))
}

fn base64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

/// The length of the longest run of base64 characters in `text`.
fn base64_run(text: &str) -> usize {
    text.as_bytes()
        .split(|b| !base64_byte(*b))
        .map(<[u8]>::len)
        .max()
        .unwrap_or(0)
}

/// A short last line of key body in a string (`"Wq3d8fz0YXo=",`,
/// `"Wq3d8fz0YXo=\n" .`), or a string of escapes only (`"\n" .`).
fn pem_tail(body: &str) -> bool {
    let s = body
        .trim()
        .trim_end_matches([',', ';', '+', '.', ')', '\\', ' ', '\t']);
    let s = &s[string_literal_quote_offset(s).unwrap_or(0)..];
    let mut inner = s.trim_matches(QUOTES);
    let quoted = inner.len() < s.len();
    while let Some(rest) = inner
        .strip_suffix("\\n")
        .or_else(|| inner.strip_suffix("\\r"))
    {
        inner = rest;
    }
    if inner.is_empty() {
        return quoted;
    }
    inner.bytes().all(base64_byte)
}

/// The first and last `-----BEGIN … PRIVATE KEY-----` headers in `line`:
/// the end of the first, and the start and end of the last. A header may
/// follow anything, a word too: `\n` and `\u000a` escapes end in one.
fn pem_private_key_headers(line: &str) -> Option<(usize, usize, usize)> {
    let mut found: Option<(usize, usize, usize)> = None;
    let mut from = 0;
    while let Some((start, end)) = find_pem_private_key_header(line, from) {
        let first_end = found.map_or(end, |(first_end, _, _)| first_end);
        found = Some((first_end, start, end));
        from = end;
    }
    found
}

fn find_pem_private_key_header(line: &str, mut from: usize) -> Option<(usize, usize)> {
    const BEGIN: &str = "-----BEGIN ";
    const ENDS: &[&str] = &["PRIVATE KEY-----", "PGP PRIVATE KEY BLOCK-----"];
    while let Some(rel) = line[from..].find(BEGIN) {
        let start = from + rel;
        let after_begin = start + BEGIN.len();
        for &end_marker in ENDS {
            let mut win_end = line.len().min(after_begin + 32 + end_marker.len());
            while win_end < line.len() && !line.is_char_boundary(win_end) {
                win_end += 1;
            }
            let window = &line[after_begin..win_end];
            if let Some(end_rel) = window.find(end_marker) {
                let label = &window[..end_rel];
                if label.len() <= 32
                    && label.bytes().all(|b| {
                        b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b' ' | b'-')
                    })
                {
                    let end = after_begin + end_rel + end_marker.len();
                    return Some((start, end));
                }
            }
        }
        from = after_begin;
    }
    None
}

fn strip_trailing_open_quote(prefix: &str) -> (&str, Option<char>) {
    if let Some(rest) = prefix.strip_suffix("\"\"\"") {
        return (strip_trailing_py_string_prefix(rest), Some('"'));
    }
    if let Some(rest) = prefix.strip_suffix("'''") {
        return (strip_trailing_py_string_prefix(rest), Some('\''));
    }
    if let Some(rest) = prefix.strip_suffix('"') {
        return (strip_trailing_py_string_prefix(rest), Some('"'));
    }
    if let Some(rest) = prefix.strip_suffix('\'') {
        return (strip_trailing_py_string_prefix(rest), Some('\''));
    }
    if let Some(rest) = prefix.strip_suffix('`') {
        return (rest, Some('`'));
    }
    (prefix, None)
}

fn is_py_string_prefix_2(a: u8, b: u8) -> bool {
    matches!(
        (a.to_ascii_lowercase(), b.to_ascii_lowercase()),
        (b'r', b'b' | b'f') | (b'b' | b'f', b'r')
    )
}

fn rust_raw_string_quote_offset(bytes: &[u8]) -> Option<usize> {
    let r_pos = match bytes.first()? {
        b'r' => 0,
        b'b' | b'c' if bytes.get(1) == Some(&b'r') => 1,
        _ => return None,
    };
    let mut i = r_pos + 1;
    let mut hashes = 0usize;
    while bytes.get(i) == Some(&b'#') {
        hashes += 1;
        i += 1;
    }
    if bytes.get(i) == Some(&b'"') && (hashes > 0 || r_pos == 1) {
        Some(i)
    } else {
        None
    }
}

/// Returns the byte length of an optional Python string prefix (`r`, `b`, `f`,
/// `u`, `rb`, `br`, `rf`, `fr`, case-insensitive) or Rust raw string prefix
/// (`r#+`, `br#+`, `cr#+`, `cr`) before an opening quote in `s`, or `None` if
/// `s` does not start with a string literal.
fn string_literal_quote_offset(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let is_quote = |b: u8| matches!(b, b'"' | b'\'' | b'`');
    if bytes.first().copied().is_some_and(is_quote) {
        return Some(0);
    }
    if let Some(off) = rust_raw_string_quote_offset(bytes) {
        return Some(off);
    }
    if bytes.len() >= 3 && is_py_string_prefix_2(bytes[0], bytes[1]) && is_quote(bytes[2]) {
        return Some(2);
    }
    if bytes.len() >= 2
        && matches!(bytes[0].to_ascii_lowercase(), b'r' | b'b' | b'f' | b'u')
        && is_quote(bytes[1])
    {
        return Some(1);
    }
    None
}

/// Strips a standalone trailing Python string prefix (`r`, `b`, `f`, `u`, `rb`,
/// `br`, `rf`, `fr`, case-insensitive) or Rust raw string prefix (`r#+`,
/// `br#+`, `cr#+`, `cr`) right before an opening quote.
fn strip_trailing_py_string_prefix(s: &str) -> &str {
    let no_hashes = s.trim_end_matches('#');
    if no_hashes.len() < s.len()
        && let Some(before_r) = no_hashes.strip_suffix('r')
    {
        let before_raw = before_r.strip_suffix(['b', 'c']).unwrap_or(before_r);
        if before_raw
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
        {
            return before_raw;
        }
    }
    if let Some(before_cr) = s.strip_suffix("cr")
        && before_cr
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
    {
        return before_cr;
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && is_py_string_prefix_2(bytes[bytes.len() - 2], bytes[bytes.len() - 1]) {
        let before = bytes.len() - 2;
        if s[..before]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
        {
            return &s[..before];
        }
    }
    if let Some(&last) = bytes.last()
        && matches!(last.to_ascii_lowercase(), b'r' | b'b' | b'f' | b'u')
    {
        let before = bytes.len() - 1;
        if s[..before]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
        {
            return &s[..before];
        }
    }
    s
}

/// What a line leaves open for the lines after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Carry {
    None,
    /// A secret name ends the line (`SESSION_SECRET =`, `"password":`):
    /// its value is on the next line, indented past `indent`. `bare` when
    /// the line holds only the name, as in YAML, so the value need not be
    /// quoted. `joined` when the line ended in `\`, so the value may sit at
    /// any indent. `name`: what the value is masked after
    /// ([`carried_name`]).
    Value {
        indent: usize,
        bare: bool,
        joined: bool,
        name: &'static str,
    },
    /// `API_SECRET = (`: the quoted lines after it, indented past `indent`.
    Paren {
        indent: usize,
    },
    /// A YAML block scalar under a secret name (`password: |`, `api_key: >-`):
    /// every line indented past `indent`.
    Block {
        indent: usize,
    },
    /// `data:` or `stringData:` of a Kubernetes Secret (`"data": {` in
    /// JSON): the value of every line indented past `indent`.
    SecretData {
        indent: usize,
    },
}

/// `body` masked, given what the line before left open, and what this
/// line leaves open.
fn redact_carried(body: &str, carry: Carry, secret_doc: bool) -> (String, Carry) {
    let lead = body.len() - body.trim_start_matches([' ', '\t']).len();
    let content = body[lead..].trim_end();
    if content.is_empty() && carry != Carry::None {
        return (body.to_owned(), carry);
    }
    match carry {
        Carry::Block { indent } if lead > indent => return (mask_whole_line(body, lead), carry),
        Carry::SecretData { indent } if lead > indent => {
            return (mask_data_value(body, lead), carry);
        }
        Carry::Paren { indent }
            if lead > indent && string_literal_quote_offset(content).is_some() =>
        {
            return (redact_value_line(body, lead, VALUE_LEAD), carry);
        }
        Carry::Value {
            indent,
            bare,
            joined,
            name,
        } if (joined || lead > indent)
            && (string_literal_quote_offset(content).is_some()
                || (bare && !content.contains(char::is_whitespace) && !content.ends_with(':'))) =>
        {
            // `"abc" +` or `b"abc" +`: the value goes on to the next line.
            let is_quoted = string_literal_quote_offset(content).is_some();
            let more = is_quoted && content.ends_with(['+', '\\', '.']);
            let next = if more { carry } else { Carry::None };
            return (redact_value_line(body, lead, name), next);
        }
        _ => {}
    }
    // `kubectl apply` keeps the whole Secret, data too, in an annotation.
    let masked = if secret_doc && content.contains(LAST_APPLIED) && block_header(content).is_none()
    {
        mask_data_value(body, lead)
    } else {
        redact_line(body)
    };
    (masked, carry_after(body, lead, secret_doc))
}

/// The annotation `kubectl apply` keeps the last object it applied in.
const LAST_APPLIED: &str = "last-applied-configuration";

/// What `body` leaves open: a secret name whose value starts on the next
/// line, or a Secret's `data:`.
fn carry_after(body: &str, lead: usize, secret_doc: bool) -> Carry {
    let line = body.trim_end();
    // `SECRET_KEY = \`: the value is on the next line.
    let (line, joined) = match line.strip_suffix('\\') {
        Some(rest) => (rest.trim_end(), true),
        None => (line, false),
    };
    let Some(last) = line.chars().next_back() else {
        return Carry::None;
    };
    // The column of the name, past a YAML list dash.
    let indent = lead + if body[lead..].starts_with("- ") { 2 } else { 0 };
    if secret_doc {
        let key = line.get(indent..).unwrap_or_default();
        let key = key.split(" #").next().unwrap_or_default().trim_end();
        if secret_data_key(key) {
            return Carry::SecretData { indent };
        }
        if key.contains(LAST_APPLIED) && block_header(key).is_some() {
            return Carry::Block { indent };
        }
    }
    let lower = line.to_ascii_lowercase();
    let value = |before: &str, bare: bool| {
        carried_name(before).map_or(Carry::None, |name| Carry::Value {
            indent,
            bare,
            joined,
            name,
        })
    };
    // `#define API_SECRET \`
    if joined && let Some(name) = define_name(&lower) {
        return value(&format!("{name}="), false);
    }
    if !matches!(last, '=' | ':' | '>' | '(' | '|' | '-' | '+') && !last.is_ascii_digit() {
        return Carry::None;
    }
    if lower.ends_with("=>") || lower.ends_with(['=', ':']) {
        return value(&lower, bare_name(lower.get(indent..).unwrap_or_default()));
    }
    if let Some(before) = lower.strip_suffix('(') {
        return if assigned_to_secret(before) {
            Carry::Paren { indent }
        } else {
            Carry::None
        };
    }
    match block_header(&lower) {
        Some(before) if assigned_to_secret(before) => Carry::Block { indent },
        _ => Carry::None,
    }
}

/// True for the key of a Secret's data: `data:`, `stringData:`, and in
/// JSON `"data": {`.
fn secret_data_key(key: &str) -> bool {
    let json = key.trim_end_matches([' ', '\t', '{']);
    matches!(
        (key, json),
        ("data:" | "stringData:", _) | (_, "\"data\":" | "\"stringData\":")
    ) && !key.ends_with('}')
}

/// What a value on the line after `before` (lower case) is masked after,
/// as if it were on the name's own line: [`VALUE_LEAD`] for a secret name;
/// for a name that holds one (`SECRET_KEY`, `token_type`) or ends in `key`,
/// a name of that kind, so the value needs what it would there.
fn carried_name(before: &str) -> Option<&'static str> {
    let name = assigned_name(before)?;
    if secret_name(name) {
        Some(VALUE_LEAD)
    } else if NAMES.iter().any(|n| name.contains(n)) {
        Some("secret_key=")
    } else if names_key(name) {
        Some("key=")
    } else {
        None
    }
}

/// The name of a C `#define` in `line`.
fn define_name(line: &str) -> Option<&str> {
    let rest = line.trim_start().strip_prefix('#')?.trim_start();
    let name = rest.strip_prefix("define")?;
    let name = name.strip_prefix([' ', '\t'])?.trim();
    (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then_some(name)
}

/// The text before a YAML block scalar indicator that ends `line` (`|`,
/// `>`, `|-`, `>+`, `|2`), after a space.
fn block_header(line: &str) -> Option<&str> {
    let head = line.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '-' | '+'));
    if line.len() - head.len() > 2 {
        return None;
    }
    let before = head.strip_suffix(['|', '>'])?;
    before.ends_with([' ', '\t']).then_some(before)
}

/// True when `line` (lower case, from the name on) holds only a name and
/// its operator: `password:`, `"api_key":`, `export TOKEN=`.
fn bare_name(line: &str) -> bool {
    let name = line.trim_end().trim_end_matches(['=', ':', '>']).trim_end();
    let name = name.strip_prefix("export ").unwrap_or(name);
    let name = name.trim_matches(['"', '\'']);
    !name.is_empty() && name.chars().all(config_name_char)
}

/// What a value on its own line is masked as if it followed.
const VALUE_LEAD: &str = "password=";

/// A value that starts its own line, masked as if assigned to `name` (a
/// name and its `=`) on the same line.
fn redact_value_line(body: &str, lead: usize, name: &str) -> String {
    let prefix_len = string_literal_quote_offset(&body[lead..]).unwrap_or(0);
    let val_start = lead + prefix_len;
    let masked = redact_line(&format!("{name}{}", &body[val_start..]));
    match masked.strip_prefix(name) {
        Some(rest) => format!("{}{rest}", &body[..val_start]),
        None => redact_line(body),
    }
}

/// `body` with everything after its indentation masked.
fn mask_whole_line(body: &str, lead: usize) -> String {
    format!("{}{MASK}{}", &body[..lead], &body[body.trim_end().len()..])
}

/// A line under a Secret's `data:`: the value after `key: ` masked, or the
/// whole line when it is part of a value from the lines above. A quoted
/// value keeps its quotes and what follows: `"password": "[redacted]",`.
fn mask_data_value(body: &str, lead: usize) -> String {
    let end = body.trim_end().len();
    let content = &body[lead..end];
    if content.starts_with('#') || content.ends_with(':') {
        return body.to_owned();
    }
    let Some(colon) = content.find(": ") else {
        return mask_whole_line(body, lead);
    };
    let value = lead + colon + 2;
    if let Some(quote) = body[value..end]
        .bytes()
        .next()
        .filter(|b| matches!(b, b'"' | b'\''))
        && let Some(close) = closing_quote(body, value, quote, quote == b'\'')
    {
        return format!("{}{MASK}{}", &body[..=value], &body[close..]);
    }
    format!("{}{MASK}{}", &body[..value], &body[end..])
}

/// True for a YAML document separator.
fn doc_separator(line: &str) -> bool {
    line.trim_end() == "---" || line.starts_with("--- ")
}

/// Per YAML document of `text`, whether it is a Kubernetes Secret (a
/// `kind: Secret` line, or `"kind": "Secret"` in JSON).
fn kube_secret_docs(text: &str) -> Vec<bool> {
    let mut docs = vec![false];
    if !text.contains("Secret") {
        return docs;
    }
    for line in text.split('\n') {
        if doc_separator(line) {
            docs.push(false);
            continue;
        }
        let item = line.trim_start();
        let item = item.strip_prefix("- ").unwrap_or(item);
        // `kind: Secret`, and in JSON `"kind": "Secret",`.
        let Some(kind) = item
            .strip_prefix("kind:")
            .or_else(|| item.strip_prefix("\"kind\":"))
        else {
            continue;
        };
        let kind = kind.split(" #").next().unwrap_or_default().trim();
        let kind = kind.strip_suffix(',').unwrap_or(kind).trim_end();
        if kind.trim_matches(['"', '\'']) == "Secret"
            && let Some(last) = docs.last_mut()
        {
            *last = true;
        }
    }
    docs
}

fn token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

fn redact_line(line: &str) -> String {
    let masked = mask_prefixed(line);
    let masked = mask_telegram(&masked);
    let masked = mask_webhooks(&masked);
    let masked = mask_jwts(&masked);
    let masked = mask_userinfo(&masked);
    let masked = mask_auth_schemes(&masked);
    let masked = mask_more_auth_schemes(&masked);
    let masked = mask_assignments(&masked);
    let masked = mask_unquoted(&masked);
    mask_config_value(&masked)
}

/// Names that sound secret. A value assigned to one is masked.
const NAMES: &[&str] = &[
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "api-key",
    "token",
    "private_key",
    "private-key",
    "access_key",
    "client_secret",
    "credential",
    "authorization",
    "passphrase",
    "mnemonic",
    "seed_phrase",
    "seedphrase",
    "recovery_phrase",
];

/// Short endings that make a name secret only at its end: `DB_PASS`,
/// `MYSQL_PWD`, `TWILIO_AUTH`, `STRIPE_SK`.
const ENDINGS: &[&str] = &[
    "_pass", "-pass", "_pwd", "-pwd", "_auth", "-auth", "_sk", "-sk",
];

/// Names that are secret only as the whole name (or after a `.`): `pass`,
/// `$pwd`, `this.pass`. As endings they would take in `bypass`.
const WHOLE_NAMES: &[&str] = &["pass", "pwd"];

/// True when `name` (lower case) is a seed: `seed`, `wallet_seed`. A seed
/// counts only as a quoted string of 16 or more characters, since
/// `seed = 42` and short test seeds are common.
fn seed_name(name: &str) -> bool {
    name.rsplit('.').next() == Some("seed") || name.ends_with("_seed") || name.ends_with("-seed")
}

/// [`NAMES`] and `key`, which counts only at the end of a name.
const NAMES_AND_KEY: [&str; NAMES.len() + 1] = {
    let mut all = ["key"; NAMES.len() + 1];
    let mut i = 0;
    while i < NAMES.len() {
        all[i] = NAMES[i];
        i += 1;
    }
    all
};

/// True when `name` (lower case) ends in a word from [`NAMES`] or
/// [`ENDINGS`], or is one of [`WHOLE_NAMES`]: `password`, `db_password`,
/// `apitoken`, `spring.datasource.password`, `db_pass`, `pass`, not
/// `secret_ttl`, `token_type`, `auth_mode` or `bypass`.
fn secret_name(name: &str) -> bool {
    NAMES.iter().chain(ENDINGS).any(|n| name.ends_with(n))
        || name
            .rsplit('.')
            .next()
            .is_some_and(|last| WHOLE_NAMES.contains(&last))
}

/// The name `before` (lower case, the text before a value) assigns the
/// value to: `db_password` in `db_password = `, `"password": `,
/// `'password' => `, `connect(password=`; `API_TOKEN` in `API_TOKEN := `.
/// Comparisons (`==`, `!=`, `<=`, `>=`) and paths (`::`) are not
/// assignments.
fn assigned_name(before: &str) -> Option<&str> {
    let rest = before.trim_end_matches([' ', '\t']);
    let rest = if let Some(rest) = rest.strip_suffix("=>") {
        rest
    } else if let Some(rest) = rest.strip_suffix(":=") {
        rest
    } else {
        let rest = rest.strip_suffix(['=', ':'])?;
        if rest.ends_with(['=', '!', '<', '>', ':']) {
            return None;
        }
        rest
    };
    let rest = rest.trim_end_matches([' ', '\t']);
    let rest = rest.strip_suffix(QUOTES).unwrap_or(rest);
    // The quote of `\"password\":` inside a string.
    let rest = rest.strip_suffix('\\').unwrap_or(rest);
    let name = rest.trim_end_matches(config_name_char);
    Some(&rest[name.len()..])
}

/// True when `before` (lower case) assigns the value after it to a secret
/// name ([`assigned_name`], [`secret_name`]).
fn assigned_to_secret(before: &str) -> bool {
    assigned_name(before).is_some_and(secret_name)
}

/// Characters of a config key: `spring.datasource.password`, `DB-PASSWORD`.
fn config_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// Values that are words of a type or a literal, not a secret:
/// `password: string`, `api_key: SecretStr`, `password: true`.
const NOT_SECRETS: &[&str] = &[
    "true",
    "false",
    "yes",
    "no",
    "null",
    "none",
    "nil",
    "undefined",
    "required",
    "optional",
    "string",
    "str",
    "bytes",
    "secretstr",
    "secretbytes",
    "boolean",
    "bool",
    "number",
    "integer",
    "int",
    "object",
    "unknown",
    "any",
];

/// Masks the value of a line that sets a secret name in a config file,
/// whatever the value looks like: `password: correcthorsebattery`,
/// `export API_TOKEN=opensesame`, `spring.datasource.password=letmein`,
/// `- POSTGRES_PASSWORD=postgres`. [`mask_unquoted`] needs a digit, because
/// in code `token = refreshed_token` is a variable; here the name starts the
/// line and the value is all the rest of it, up to a `#` comment. Six or
/// more characters; references (`$X`, `%(x)s`, `<x>`, `@x`, YAML `*x`,
/// `&x`, `!tag`, `|`, `>`), calls, member chains (`config.key`), paths
/// (`PWD=/home/ann`) and type and literal words stay.
fn mask_config_value(line: &str) -> String {
    let mut i = line.len() - line.trim_start_matches([' ', '\t']).len();
    for lead in ["export ", "- "] {
        if line[i..].starts_with(lead) {
            i += lead.len();
            break;
        }
    }
    i += usize::from(line[i..].starts_with(['"', '\'']));
    let name_len = line[i..].len() - line[i..].trim_start_matches(config_name_char).len();
    if !secret_name(&line[i..i + name_len].to_ascii_lowercase()) {
        return line.to_owned();
    }
    i += name_len;
    i += usize::from(line[i..].starts_with(['"', '\'']));
    i += line[i..].len() - line[i..].trim_start_matches([' ', '\t']).len();
    if !line[i..].starts_with(['=', ':']) || line[i + 1..].starts_with(['=', ':']) {
        return line.to_owned();
    }
    i += 1;
    i += line[i..].len() - line[i..].trim_start_matches([' ', '\t']).len();
    let len = line[i..]
        .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '#'))
        .unwrap_or(line.len() - i);
    let rest = &line[i + len..];
    let ends_line = rest.trim().is_empty()
        || (rest.starts_with([' ', '\t']) && rest.trim_start().starts_with('#'));
    // A stray closing quote stays outside the mask.
    let value = line[i..i + len].trim_end_matches(['"', '\'']);
    let tail = &line[i + value.len()..];
    let secret = ends_line
        && value.len() >= 6
        && string_literal_quote_offset(value).is_none()
        && !value.starts_with([
            '"', '\'', '$', '%', '<', '@', '*', '&', '!', '|', '>', '=', '~',
        ])
        && !value.contains(['(', ')', '[', ']', '{', '}', '.'])
        && !value.contains("://")
        && (!value.starts_with('/') || slash_key(value))
        && !NOT_SECRETS.contains(&value.to_ascii_lowercase().as_str());
    if !secret {
        return line.to_owned();
    }
    let mut out = String::with_capacity(line.len());
    out.push_str(&line[..i]);
    out.push_str(MASK);
    out.push_str(tail);
    out
}

/// True when `window` (lower case) names a key: an identifier that ends in
/// `key` (`key`, `MAILGUN_KEY`, `AccountKey`), not `keyboard` or `keys`.
fn names_key(window: &str) -> bool {
    window.match_indices("key").any(|(at, _)| {
        !window[at + 3..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
    })
}

/// A value given to a name ending in `key` looks like one: 16 or more
/// characters with a digit or base64 padding, and no dots (which event and
/// cache key names have).
fn key_like(value: &str) -> bool {
    value.len() >= 16
        && (value.bytes().any(|b| b.is_ascii_digit()) || value.ends_with('='))
        && !value.contains(['.', ' '])
}

/// Characters of a token that may follow `Bearer` or sit in a JWT.
fn credential_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '~' | '+' | '/' | '=')
}

/// Masks Telegram bot tokens: 8 or more digits, `:AA` and 33 or more token
/// characters, also inside a `/bot<token>/` URL.
fn mask_telegram(line: &str) -> String {
    if !line.contains(":AA") {
        return line.to_owned();
    }
    let mut out = String::with_capacity(line.len());
    let mut at = 0;
    for (colon, _) in line.match_indices(":AA") {
        if colon < at {
            continue;
        }
        let before = &line[at..colon];
        let digits = before.len() - before.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let secret = colon + 1;
        let len = line[secret..]
            .find(|c: char| !token_char(c))
            .unwrap_or(line.len() - secret);
        if digits >= 8 && len >= 35 {
            out.push_str(&line[at..colon - digits]);
            out.push_str(MASK);
            at = secret + len;
        }
    }
    out.push_str(&line[at..]);
    out
}

/// Webhook URLs whose path is the credential, up to the path.
const WEBHOOKS: &[&str] = &[
    "hooks.slack.com/services/",
    "hooks.slack.com/workflows/",
    "hooks.slack.com/triggers/",
    "discord.com/api/webhooks/",
    "discordapp.com/api/webhooks/",
    "webhook.office.com/webhookb2/",
];

/// Masks the path of a Slack, Discord or Teams webhook URL (8 or more
/// characters); the host stays.
fn mask_webhooks(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    if !lower.contains("hook") {
        return line.to_owned();
    }
    let mut out = String::with_capacity(line.len());
    let mut at = 0;
    for (start, len) in occurrences(&lower, WEBHOOKS) {
        let path = start + len;
        if start < at {
            continue;
        }
        let run = line[path..]
            .find(|c: char| !token_char(c) && !matches!(c, '/' | '@'))
            .unwrap_or(line.len() - path);
        if run >= 8 {
            out.push_str(&line[at..path]);
            out.push_str(MASK);
            at = path + run;
        }
    }
    out.push_str(&line[at..]);
    out
}

/// Masks JSON Web Tokens: `eyJ…` with two dots, 20 or more characters.
/// After a short prefix and a dot (Mapbox `sk.eyJ…`, which has one dot of
/// its own) the prefix is masked too.
fn mask_jwts(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(at) = rest.find("eyJ") {
        out.push_str(&rest[..at]);
        let starts_token = out.chars().next_back().is_none_or(|c| !credential_char(c));
        let len = rest[at..]
            .find(|c: char| !credential_char(c))
            .unwrap_or(rest.len() - at);
        let token = &rest[at..at + len];
        let dots = token.matches('.').count();
        if starts_token && len >= 20 && dots >= 2 {
            out.push_str(MASK);
        } else if let Some(lead) = dot_prefix(&out).filter(|_| len >= 20 && dots >= 1) {
            out.truncate(out.len() - lead);
            out.push_str(MASK);
        } else {
            out.push_str(token);
        }
        rest = &rest[at + len..];
    }
    out.push_str(rest);
    out
}

/// The length of a short prefix and a dot that end `text` and start a
/// token: `sk.` in `'sk.`, not `data.` in `metadata.`.
fn dot_prefix(text: &str) -> Option<usize> {
    let before = text.strip_suffix('.')?;
    let word = before.len()
        - before
            .trim_end_matches(|c: char| c.is_ascii_alphanumeric())
            .len();
    let starts_token = before[..before.len() - word]
        .chars()
        .next_back()
        .is_none_or(|c| !credential_char(c));
    ((1..=4).contains(&word) && starts_token).then_some(word + 1)
}

/// Masks credentials in a URL's userinfo: `postgres://user:pass@host`,
/// `https://<token>@host`, and `https://<token>:@host`.
fn mask_userinfo(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(at) = rest.find("://") {
        let start = at + 3;
        out.push_str(&rest[..start]);
        let authority_len = rest[start..]
            .find(|c: char| {
                matches!(
                    c,
                    '/' | '?' | '#' | '"' | '\'' | '`' | ' ' | '\t' | '>' | ')'
                )
            })
            .unwrap_or(rest.len() - start);
        let authority = &rest[start..start + authority_len];
        match authority.rfind('@') {
            Some(at_sign) if at_sign > 0 => {
                let userinfo = &authority[..at_sign];
                if let Some(colon) = userinfo.find(':') {
                    let user = &userinfo[..colon];
                    let pass = &userinfo[colon + 1..];
                    if pass.is_empty() && user.len() >= 8 {
                        // `https://<token>:@host` (empty password, token in username slot).
                        out.push_str(MASK);
                        out.push(':');
                    } else {
                        out.push_str(&authority[..=colon]);
                        out.push_str(MASK);
                    }
                    out.push_str(&authority[at_sign..]);
                } else if userinfo.len() >= 12
                    && (userinfo.bytes().any(|b| b.is_ascii_digit())
                        || userinfo.contains(['_', '-']))
                {
                    // `https://<token>@host` (token in username slot without `:`).
                    out.push_str(MASK);
                    out.push_str(&authority[at_sign..]);
                } else {
                    out.push_str(authority);
                }
            }
            _ => out.push_str(authority),
        }
        rest = &rest[start + authority_len..];
    }
    out.push_str(rest);
    out
}

/// Where each of `needles` starts in `haystack`, as (offset, needle length),
/// by offset and then length. One pass per needle, so callers that walk a
/// line from match to match stay linear; none of the needles used here can
/// overlap itself, so non-overlapping matches are all of them.
fn occurrences(haystack: &str, needles: &[&str]) -> Vec<(usize, usize)> {
    let mut found: Vec<(usize, usize)> = needles
        .iter()
        .flat_map(|n| haystack.match_indices(n).map(|(at, _)| (at, n.len())))
        .collect();
    found.sort_unstable();
    found
}

/// The first of `found` at or after `from`, moving `next` past the ones
/// before it. `from` never decreases between calls.
fn next_from(found: &[(usize, usize)], next: &mut usize, from: usize) -> Option<(usize, usize)> {
    while found.get(*next).is_some_and(|(at, _)| *at < from) {
        *next += 1;
    }
    found.get(*next).copied()
}

/// The first match of `find` at or after a position, for positions that
/// never decrease: a later position at or before the last match gets that
/// match again, so each part of a line is searched once.
struct Ahead<F> {
    find: F,
    at: Option<usize>,
}

impl<F: Fn(&str) -> Option<usize>> Ahead<F> {
    const fn new(find: F) -> Self {
        Self { find, at: None }
    }

    /// The offset of the first match in `line` at or after `from`, or the
    /// line's length when there is none.
    fn first_from(&mut self, line: &str, from: usize) -> usize {
        match self.at {
            Some(at) if from <= at => at,
            _ => {
                let at = from + (self.find)(&line[from..]).unwrap_or(line.len() - from);
                self.at = Some(at);
                at
            }
        }
    }
}

/// Masks the credential after `Bearer ` or `Basic ` (8 or more characters).
fn mask_auth_schemes(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    if !lower.contains("bearer ") && !lower.contains("basic ") {
        return line.to_owned();
    }
    let schemes = occurrences(&lower, &["bearer ", "basic "]);
    let mut next = 0;
    let mut out = String::with_capacity(line.len());
    let mut at = 0;
    while let Some((found, scheme)) = next_from(&schemes, &mut next, at) {
        let start = found + scheme;
        let skipped = line[start..].len() - line[start..].trim_start_matches(' ').len();
        let value = start + skipped;
        let len = line[value..]
            .find(|c: char| !credential_char(c))
            .unwrap_or(line.len() - value);
        out.push_str(&line[at..value]);
        if len >= 8 && !line[value..value + len].starts_with('$') {
            out.push_str(MASK);
        } else {
            out.push_str(&line[value..value + len]);
        }
        at = value + len;
    }
    out.push_str(&line[at..]);
    out
}

/// Masks the credential after `Token ` or `ApiKey ` (16 or more characters
/// with a digit, since `token` is also a word), and the `response=` of a
/// `Digest` header and the `Signature=` of an `AWS4-HMAC-SHA256` one (8 or
/// more characters).
fn mask_more_auth_schemes(line: &str) -> String {
    const WORDS: &[&str] = &["token ", "apikey ", "api-key "];
    const SIGNED: &[&str] = &["digest ", "aws4-hmac-sha256 "];
    let lower = line.to_ascii_lowercase();
    if !WORDS.iter().chain(SIGNED).any(|s| lower.contains(s)) {
        return line.to_owned();
    }
    // (offset, length, is a `response=` or `Signature=` parameter)
    let mut found: Vec<(usize, usize, bool)> = occurrences(&lower, WORDS)
        .into_iter()
        .map(|(at, len)| (at, len, false))
        .collect();
    if let Some(after) = SIGNED
        .iter()
        .filter_map(|s| lower.find(s).map(|at| at + s.len()))
        .min()
    {
        found.extend(
            occurrences(&lower[after..], &["response=", "signature="])
                .into_iter()
                .map(|(at, len)| (after + at, len, true)),
        );
        found.sort_unstable();
    }
    let mut out = String::with_capacity(line.len());
    let mut at = 0;
    for (start, len, param) in found {
        if start < at {
            continue;
        }
        let mut value = start + len;
        if param {
            value += usize::from(line[value..].starts_with('"'));
        } else {
            value += line[value..].len() - line[value..].trim_start_matches(' ').len();
        }
        let len = line[value..]
            .find(|c: char| !credential_char(c))
            .unwrap_or(line.len() - value);
        let token = &line[value..value + len];
        let secret = if param {
            len >= 8
        } else {
            len >= 16
                && token.starts_with(|c: char| c.is_ascii_alphanumeric())
                && token.bytes().any(|b| b.is_ascii_digit())
        };
        out.push_str(&line[at..value]);
        out.push_str(if secret { MASK } else { token });
        at = value + len;
    }
    out.push_str(&line[at..]);
    out
}

/// Masks an unquoted value assigned to a secret-looking name:
/// `STRIPE_SECRET=3f9a…`, `password: hunter22`. The value must hold a
/// digit and no brackets, so calls and member chains
/// (`token = get_token(1)`, `api_key: config.key`) stay.
///
/// Names are taken in order and every search below starts at or after the
/// previous one, so each searches the line once through [`Ahead`]: a name
/// inside a long identifier or value no longer scans the rest of it again.
fn mask_unquoted(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    if !NAMES.iter().any(|n| lower.contains(n)) && !names_key(&lower) {
        return line.to_owned();
    }
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let blank = |s: &str| s.find(|c: char| !matches!(c, ' ' | '\t'));
    let mut name_end = Ahead::new(|s: &str| s.find(|c: char| !ident(c)));
    let mut quotes_end = Ahead::new(|s: &str| s.find(|c: char| !matches!(c, '"' | '\'')));
    let mut op_at = Ahead::new(blank);
    let mut value_at = Ahead::new(blank);
    let mut value_end =
        Ahead::new(|s: &str| s.find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '#')));
    let mut digit = Ahead::new(|s: &str| s.find(|c: char| c.is_ascii_digit()));
    let mut bracket = Ahead::new(|s: &str| s.find(['(', ')', '[', ']', '{', '}']));
    let mut dot = Ahead::new(|s: &str| s.find('.'));
    let mut scheme = Ahead::new(|s: &str| s.find("://"));
    let names = occurrences(&lower, &NAMES_AND_KEY);
    let mut next = 0;
    let mut out = String::with_capacity(line.len());
    let mut at = 0;
    let mut search = 0;
    while let Some((found, name_len)) = next_from(&names, &mut next, search) {
        // `key` counts only at the end of a name.
        let weak = lower[found..].starts_with("key")
            && !NAMES.iter().any(|n| lower[found..].starts_with(n));
        if weak
            && lower[found + 3..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
        {
            search = found + 3;
            continue;
        }
        // The rest of the name (`_KEY`), a closing quote, spaces, then `=`
        // or `:` (not `==` or `::`), then spaces.
        let mut i = name_end.first_from(line, found + name_len);
        i = quotes_end.first_from(line, i);
        i = op_at.first_from(line, i);
        let op = line[i..].chars().next();
        let doubled = line[i..].starts_with("==") || line[i..].starts_with("::");
        search = (found + name_len).min(line.len());
        if !matches!(op, Some('=' | ':')) || doubled {
            continue;
        }
        i += 1;
        if line[i..].starts_with('=') {
            // `:=`
            i += 1;
        }
        i = value_at.first_from(line, i);
        let end = value_end.first_from(line, i);
        let len = end - i;
        let value = &line[i..end];
        let has_digit = digit.first_from(line, i) < end;
        let has_dot = dot.first_from(line, i) < end;
        let has_bracket = bracket.first_from(line, i) < end;
        let has_scheme = scheme.first_from(line, i) + 3 <= end;
        // `key_like(value)`, without searching the value again (it never
        // holds a space).
        let key_like = len >= 16 && (has_digit || value.ends_with('=')) && !has_dot;
        let secret = len >= 8
            && (has_digit || (weak && value.ends_with('=')))
            && (!weak || key_like)
            // Quoted values (backtick strings too) are `mask_assignments`'.
            && !value.starts_with(['"', '\'', '`', '$', '%', '<', '@'])
            && !has_bracket
            && !has_scheme;
        if secret {
            out.push_str(&line[at..i]);
            out.push_str(MASK);
            at = end;
            search = at;
        }
    }
    out.push_str(&line[at..]);
    out
}

/// Masks every token that starts with a known prefix and runs at least 8
/// more characters with a digit among them (names such as `npm_config_x`
/// have none; keys do), or no digit after [`NO_DIGIT_PREFIXES`] and
/// [`GITGO_PREFIXES`] when long enough.
fn mask_prefixed(line: &str) -> String {
    static MATCHER: std::sync::LazyLock<aho_corasick::AhoCorasick> =
        std::sync::LazyLock::new(|| {
            aho_corasick::AhoCorasick::builder()
                .match_kind(aho_corasick::MatchKind::LeftmostFirst)
                .build(PREFIXES)
                .expect("static PREFIXES build")
        });

    let matcher = &*MATCHER;
    let Some(first) = matcher.find(line) else {
        return line.to_owned();
    };
    let mut out = String::with_capacity(line.len());
    let mut copied = 0usize;
    let mut cursor = first.start();
    while cursor < line.len() {
        let Some(m) = matcher.find(&line[cursor..]) else {
            break;
        };
        let start = cursor + m.start();
        let end_prefix = cursor + m.end();
        let prefix = PREFIXES[m.pattern().as_usize()];
        let after = &line[end_prefix..];
        let starts_token = line[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !token_char(c));
        let allow_b64 = BASE64_PREFIXES.contains(&prefix);
        let len = after
            .find(|c: char| {
                !token_char(c) && c != '.' && !(allow_b64 && matches!(c, '+' | '/' | '='))
            })
            .unwrap_or(after.len());
        let gitgo = GITGO_PREFIXES.iter().find(|(p, _)| *p == prefix);
        let min = gitgo
            .or_else(|| LONG_PREFIXES.iter().find(|(p, _)| *p == prefix))
            .map_or(8, |(_, min)| *min);
        let has_digit = after[..len].bytes().any(|b| b.is_ascii_digit());
        let min = if has_digit || gitgo.is_some() {
            Some(min)
        } else if NO_DIGIT_PREFIXES.contains(&prefix) {
            Some(min.max(NO_DIGIT_MIN))
        } else {
            None
        };
        let aws_key = matches!(prefix, "AKIA" | "ASIA")
            && len == 16
            && after[..len]
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
        if starts_token && (min.is_some_and(|min| len >= min) || aws_key) {
            out.push_str(&line[copied..start]);
            out.push_str(MASK);
            copied = end_prefix + len;
            cursor = copied;
        } else {
            // Advance one character past this non-matching prefix start so
            // overlapping later prefixes are still examined.
            let step = line[start..].chars().next().map_or(1, char::len_utf8);
            cursor = start + step;
        }
    }
    out.push_str(&line[copied..]);
    out
}

/// The characters that open and close a string: quotes and the backtick of
/// a template literal.
const QUOTES: [char; 3] = ['"', '\'', '`'];

/// True when the byte at `at` follows an odd number of backslashes.
fn escaped(line: &str, at: usize) -> bool {
    line.as_bytes()[..at]
        .iter()
        .rev()
        .take_while(|b| **b == b'\\')
        .count()
        % 2
        == 1
}

/// The offset of the `quote` that closes a string opened at `open`. With
/// `raw` it is the next `quote`; else the next one a backslash does not
/// escape. `None` when the string does not close on this line.
fn closing_quote(line: &str, open: usize, quote: u8, raw: bool) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = open + 1;
    while let Some(b) = bytes.get(i) {
        match *b {
            b if b == quote => return Some(i),
            b'\\' if !raw => i += 2,
            _ => i += 1,
        }
    }
    None
}

/// True when the quote at `open` follows a letter or digit that is not a
/// string prefix (`r"`, `f'`, `rb"`): an apostrophe (`don't`) or an inch
/// mark (`5"`) in prose, not the start of a string.
fn stray_quote(line: &str, open: usize) -> bool {
    let before = &line[..open];
    let word = &before[before.trim_end_matches(|c: char| c.is_alphanumeric()).len()..];
    if word.is_empty() {
        return false;
    }
    let prefix = (word.len() <= 2 && word.chars().all(|c| "rbfuRBFU".contains(c)))
        || (line.as_bytes()[open] == b'"' && matches!(word, "c" | "cr"));
    !prefix
}

/// A value that starts with `/` and is a base64 key, not a path:
/// base64 characters only, and a run between slashes of 12 or more with a
/// digit, an upper and a lower case letter.
fn slash_key(value: &str) -> bool {
    value.len() >= 16
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        && value.split('/').any(|run| {
            run.len() >= 12
                && run.bytes().any(|b| b.is_ascii_digit())
                && run.bytes().any(|b| b.is_ascii_uppercase())
                && run.bytes().any(|b| b.is_ascii_lowercase())
        })
}

/// Masks a quoted value of 16 or more characters, without spaces, that
/// follows a name that sounds secret within 40 bytes: `api_key = "…"`,
/// `"password": "…"`, `SECRET: '…'`; and one of 6 or more assigned to such
/// a name: `db_password = "S3cr3tP@ss"` (`prod.tfvars`), spaces allowed
/// (`"correct horse battery staple"`). A seed name ([`seed_name`]) takes a
/// string of 16 or more. Strings use `"`,
/// `'` or backticks; a backslash-escaped quote does not end one, a quote
/// that never closes is passed over, and an apostrophe in prose does not
/// swallow the quote that opens a secret ([`stray_quote`]). URLs, paths and `${…}`
/// templates stay; a value that starts with `/` counts only when it is
/// base64 ([`slash_key`]).
fn mask_assignments(line: &str) -> String {
    mask_strings(line, false)
}

/// [`mask_assignments`]. `nested`: `line` is the inside of a string, where
/// `\"` delimits a string of its own (`"{\"password\":\"…\"}"`).
fn mask_strings(line: &str, nested: bool) -> String {
    let lower = line.to_ascii_lowercase();
    if !NAMES
        .iter()
        .chain(ENDINGS)
        .chain(WHOLE_NAMES)
        .chain(&["seed"])
        .any(|n| lower.contains(n))
        && !names_key(&lower)
    {
        return line.to_owned();
    }
    let mut out = String::with_capacity(line.len());
    let mut at = 0;
    let mut search = 0;
    // Per quote character: no closing quote after the last failed search,
    // counting every one (`raw`) or only unescaped ones. A later quote of
    // that kind cannot close either, so each failure scans the line once.
    let mut no_raw_close = [false; QUOTES.len()];
    let mut no_close = [false; QUOTES.len()];
    while let Some(found) = line[search..].find(QUOTES) {
        let open = search + found;
        search = open + 1;
        let quote = line.as_bytes()[open];
        let kind = QUOTES
            .iter()
            .position(|q| *q == char::from(quote))
            .unwrap_or(0);
        // An escaped quote outside a string, and any quote in a nested
        // one, opens a string that the next such quote closes.
        let backslash = escaped(line, open);
        let raw = nested || backslash;
        if no_raw_close[kind] || (!raw && no_close[kind]) {
            continue;
        }
        let Some(close) = closing_quote(line, open, quote, raw) else {
            no_close[kind] = true;
            no_raw_close[kind] |= raw;
            continue;
        };
        let inside = &line[open + 1..close];
        let value = if raw {
            inside.strip_suffix('\\').unwrap_or(inside)
        } else {
            inside
        };
        let before_raw = &lower[..open - usize::from(backslash)];
        let before = if backslash {
            before_raw
        } else {
            strip_trailing_py_string_prefix(before_raw)
        };
        let from = (open.saturating_sub(40)..open)
            .find(|i| lower.is_char_boundary(*i))
            .unwrap_or(open);
        let window = &lower[from..open];
        let name = assigned_name(before);
        let assigned = name.is_some_and(secret_name);
        let seed = !assigned && name.is_some_and(seed_name);
        // A value with spaces (a passphrase or seed phrase) counts only
        // when assigned straight to the name, and not when it talks about
        // a password ("Enter your password").
        let lower_value = &lower[open + 1..open + 1 + value.len()];
        let words = !value.contains(' ')
            || ((assigned || seed)
                && !lower_value.contains("password")
                && !lower_value.contains("passphrase"));
        // Already masked in part (`"Bearer [redacted]"`) stays as it is.
        let plain = words
            && !value.contains("${")
            && !value.contains("://")
            && !value.contains(MASK)
            && (!value.starts_with('/') || slash_key(value));
        let secret_value = plain && (value.len() >= 16 || (value.len() >= 6 && assigned));
        // The window is searched only for a value that could be a secret.
        let names_in_window = || NAMES.iter().any(|n| window.contains(n));
        let secret = (secret_value && (assigned || seed || names_in_window()))
            || (key_like(value) && !assigned && !names_in_window() && names_key(window));
        // `don't log: db_password = 'x…'`: the apostrophe paired with the
        // quote that opens the secret. That quote opens a string again.
        let reopen = !secret
            && quote != b'`'
            && stray_quote(line, open)
            && assigned_to_secret(&lower[..open + 1 + value.len()]);
        out.push_str(&line[at..=open]);
        if secret {
            out.push_str(MASK);
        } else if value.contains(QUOTES) {
            // A JSON or form body in one string: `'{"password":"…"}'`.
            out.push_str(&mask_strings(value, true));
        } else {
            out.push_str(value);
        }
        if reopen {
            out.push_str(&line[open + 1 + value.len()..close]);
            at = close;
            search = close;
            continue;
        }
        out.push_str(&line[open + 1 + value.len()..=close]);
        at = close + 1;
        search = at;
    }
    out.push_str(&line[at..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GitGo's own API keys (`ak_`), session tokens (`ak_s_`) and runner
    /// tokens (`grt_`); short names with those prefixes stay.
    #[test]
    fn masks_gitgo_tokens_and_keeps_short_names() {
        let body = "Q2xpZW50U2VjcmV0X2FiY2RlZmdoaWprbG1ub3Bxcn0";
        assert_eq!(body.len(), 43);
        // One in about 1,400 tokens has no digit.
        let letters = "AbCdEfGhIjKlMnOpQrStUvWxYz_-AbCdEfGhIjKlMnO";
        assert_eq!(letters.len(), 43);
        for prefix in ["ak_", "ak_s_", "grt_"] {
            for token in [body, letters] {
                let src = format!("export GITGO_X {prefix}{token} done");
                assert_eq!(redact(&src), format!("export GITGO_X {MASK} done"), "{src}");
            }
        }
        for name in [
            "ak_count",
            "grt_x",
            "ak_s_total",
            "let ak_count = grt_x + 1;",
        ] {
            assert_eq!(redact(name), name);
        }
    }

    #[test]
    fn masks_keys_and_keeps_lines() {
        let begin = "-----BEGIN ";
        let end = "-----END ";
        let src = format!(
            "key := \"sk_live_51Habcdefghijklmnop\"\n\
             client = Stripe::Client.new('rk_test_abcdefgh12345678')\n\
             x = 1\n\
             {begin}RSA PRIVATE KEY-----\n\
             MIIEow\n\
             {end}RSA PRIVATE KEY-----\n\
             shop.token = \"shpat_0123456789abcdef\"\n\
             API_KEY = \"abcdefghijklmnopqrstuvwxyz012345\"\n\
             url = \"/v1/invoices/upcoming\"\n\
             desk_live_x = 1"
        );
        let out = redact(&src);
        assert_eq!(out.lines().count(), src.lines().count());
        assert!(!out.contains("sk_live_51"), "{out}");
        assert!(!out.contains("rk_test_abc"), "{out}");
        assert!(!out.contains("MIIEow"), "{out}");
        assert!(!out.contains("shpat_0123"), "{out}");
        assert!(!out.contains("abcdefghijklmnopqrstuvwxyz"), "{out}");
        assert!(out.contains("Stripe::Client.new('[redacted]')"), "{out}");
        assert!(out.contains("url = \"/v1/invoices/upcoming\""), "{out}");
        assert!(out.contains("desk_live_x = 1"), "{out}");
        assert!(out.ends_with("desk_live_x = 1"));
    }

    #[test]
    fn masks_unquoted_values_auth_headers_jwts_and_url_passwords() {
        let cases = [
            (
                "SHOPIFY_API_SECRET=3f9a8b7c6d5e4f3a",
                "SHOPIFY_API_SECRET=[redacted]",
            ),
            ("  password: hunter22", "  password: [redacted]"),
            ("ENV_TOKEN := ab12cd34ef", "ENV_TOKEN := [redacted]"),
            (
                "headers = {\"Authorization\": \"Bearer eyJhbGciOi.eyJzdWIi.c2lnbmF0dXJl\"}",
                "headers = {\"Authorization\": \"Bearer [redacted]\"}",
            ),
            (
                "curl -H 'Authorization: Basic dXNlcjpwYXNzMTIz'",
                "curl -H 'Authorization: Basic [redacted]'",
            ),
            (
                "DATABASE_URL=postgres://app:s3cretpass@db:5432/app",
                "DATABASE_URL=postgres://app:[redacted]@db:5432/app",
            ),
            (
                "jwt = eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123def",
                "jwt = [redacted]",
            ),
        ];
        for (src, want) in cases {
            assert_eq!(redact(src), want, "{src}");
        }
    }

    #[test]
    fn masks_more_key_formats() {
        let cases = [
            (
                "OPENAI_KEY = \"sk-abcDEF0123456789abcDEF0123456789abcDEF0123UV12\"",
                "OPENAI_KEY = \"[redacted]\"",
            ),
            (
                "conn = \"DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=Zm9vYmFyMTIzNDU2Nzg5MGFiY2RlZg==;EndpointSuffix=core.windows.net\"",
                "conn = \"DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=[redacted];EndpointSuffix=core.windows.net\"",
            ),
            (
                "Endpoint=sb://acme.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=Zm9vYmFyYmF6cXV4cXV1eA=",
                "Endpoint=sb://acme.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=[redacted]",
            ),
            (
                "MAILGUN_KEY = \"key-3ax6xnjp29jd6fds4gc373sgvjxteol0\"",
                "MAILGUN_KEY = \"[redacted]\"",
            ),
            (
                "token: \"ya29.a0AfH6SMBx1234abcd-EFGH_5678\"",
                "token: \"[redacted]\"",
            ),
            (
                "SLACK = \"xapp-1-A0123BCDEF4-1234567890123-abc\"",
                "SLACK = \"[redacted]\"",
            ),
            (
                "const key = \"a8f5f167f44f4964e6c998dee827110c\"",
                "const key = \"[redacted]\"",
            ),
        ];
        for (src, want) in cases {
            assert_eq!(redact(src), want, "{src}");
        }
        // Names that only contain `key`, and key names holding names.
        for src in [
            "keyboard = \"a8f5f167f44f4964e6c998dee827110c\"",
            "\"key\": \"customer.subscription.updated\"",
            "cache_key = \"user_profile_settings\"",
            "let keys = load(2)",
            "sk-learn is a library",
        ] {
            assert_eq!(redact(src), src);
        }
    }

    #[test]
    fn code_around_secret_names_stays() {
        for src in [
            "token = get_token(1)",
            "api_key: config.stripe_key",
            "if token == expected_token2 {",
            "password = ENV['PASSWORD_2']",
            "secret_ttl = 30",
            "Authorization: Bearer ${TOKEN}",
            "https://api.stripe.com/v1/invoices",
            "user@example.com",
        ] {
            assert_eq!(redact(src), src);
        }
    }

    #[test]
    fn short_and_mid_word_prefixes_stay() {
        assert_eq!(redact("let sk_test_ = 1"), "let sk_test_ = 1");
        assert_eq!(redact("task_live_abcdefghijk"), "task_live_abcdefghijk");
        assert_eq!(
            redact("token = \"${STRIPE_TOKEN_FROM_ENV}\""),
            "token = \"${STRIPE_TOKEN_FROM_ENV}\""
        );
        assert_eq!(redact("npm_config_registry_url"), "npm_config_registry_url");
        let url = "token_url = \"https://connect.stripe.com/oauth/token\"";
        assert_eq!(redact(url), url);
        assert_eq!(
            redact("{\"password\": \"correcthorsebatterystaple\"}"),
            "{\"password\": \"[redacted]\"}"
        );
    }

    /// Short quoted values and unquoted values without a digit, as they sit
    /// in `prod.tfvars`, YAML, `.properties` and Compose files.
    #[test]
    fn short_and_unquoted_config_secrets_are_masked() {
        let cases = [
            (
                "db_password = \"S3cr3tP@ss\"",
                "db_password = \"[redacted]\"",
            ),
            (
                "admin_password = \"hunter22\"",
                "admin_password = \"[redacted]\"",
            ),
            ("  api_token = \"tk-7Hq2\"", "  api_token = \"[redacted]\""),
            ("'password' => 'Tr0ub4dor'", "'password' => '[redacted]'"),
            (
                "conn = connect(password=\"hunter22\")",
                "conn = connect(password=\"[redacted]\")",
            ),
            ("password: correcthorsebattery", "password: [redacted]"),
            ("  api_token: opensesameplease", "  api_token: [redacted]"),
            (
                "spring.datasource.password=letmeinplease",
                "spring.datasource.password=[redacted]",
            ),
            (
                "export GITHUB_TOKEN=opensesame",
                "export GITHUB_TOKEN=[redacted]",
            ),
            (
                "  - POSTGRES_PASSWORD=postgres",
                "  - POSTGRES_PASSWORD=[redacted]",
            ),
            (
                "client_secret: SuperSecretValue  # rotate monthly",
                "client_secret: [redacted]  # rotate monthly",
            ),
        ];
        for (src, want) in cases {
            assert_eq!(redact(src), want, "{src}");
        }
        for src in [
            "password: string",
            "    api_key: SecretStr",
            "token: token,",
            "password: true",
            "if password == \"hunter22\" {",
            "token_type = \"bearer\"",
            "secretName: my-db-secret",
            "Password: Enter your password below",
            "token = refresh(token)",
            "password: ${{ secrets.DB_PASSWORD }}",
            "token: *default_token",
            "secret: |",
            "password: \"\"",
        ] {
            assert_eq!(redact(src), src);
        }
    }

    /// A stray quote after a config value is not part of the secret: it
    /// stays outside the mask.
    #[test]
    fn config_values_keep_a_trailing_quote() {
        for (src, want) in [
            ("password: correcthorse\"", "password: [redacted]\""),
            (
                "export DB_PASSWORD=opensesame'",
                "export DB_PASSWORD=[redacted]'",
            ),
            (
                "client_secret: SuperSecretValue\"  # rotate",
                "client_secret: [redacted]\"  # rotate",
            ),
        ] {
            assert_eq!(redact(src), want, "{src}");
        }
    }

    /// A JSON body kept in one quoted string still has its own names.
    #[test]
    fn secrets_inside_quoted_json_are_masked() {
        for (src, want) in [
            (
                "body = '{\"password\":\"hunter22\"}'",
                "body = '{\"password\":\"[redacted]\"}'",
            ),
            (
                "data = '{\"client_secret\":\"a8f5f167f44f4964e6c998dee827110c\"}'",
                "data = '{\"client_secret\":\"[redacted]\"}'",
            ),
            (
                "fetch(url, { body: '{\"user\": \"ann\", \"password\": \"hunter22\"}' })",
                "fetch(url, { body: '{\"user\": \"ann\", \"password\": \"[redacted]\"}' })",
            ),
        ] {
            assert_eq!(redact(src), want, "{src}");
        }
    }

    /// Short endings of secret names: `_PASS`, `_PWD`, `_AUTH`, `_SK`.
    #[test]
    fn short_secret_name_endings_are_masked() {
        for (src, want) in [
            ("DB_PASS = \"hunter22\"", "DB_PASS = \"[redacted]\""),
            ("MYSQL_PWD=opensesame", "MYSQL_PWD=[redacted]"),
            ("export DB_PASS=letmein99", "export DB_PASS=[redacted]"),
            ("TWILIO_AUTH: \"a1b2c3d4e5\"", "TWILIO_AUTH: \"[redacted]\""),
            ("STRIPE_SK = 'abcdefgh1234'", "STRIPE_SK = '[redacted]'"),
            (
                "connect(db_pwd=\"hunter22\")",
                "connect(db_pwd=\"[redacted]\")",
            ),
        ] {
            assert_eq!(redact(src), want, "{src}");
        }
    }

    /// A JWT straight after a short prefix and a dot (Mapbox `sk.eyJ…`).
    #[test]
    fn jwts_after_a_dot_are_masked() {
        for (src, want) in [
            (
                "map.init('sk.eyJ1IjoiZmFrZSIsImEiOiJjazEyMyJ9.FAKEsignature00')",
                "map.init('[redacted]')",
            ),
            (
                "const t = x.eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123def;",
                "const t = [redacted];",
            ),
        ] {
            assert_eq!(redact(src), want, "{src}");
        }
    }

    #[test]
    fn secret_look_alikes_stay() {
        for src in [
            "password_field = \"password\"",
            "auth_mode = \"basic\"",
            "oauth = \"github\"",
            "is_skipped = True",
            "const s = '{\"type\":\"card\",\"currency\":\"usd\"}'",
            "import data.eyJson",
        ] {
            assert_eq!(redact(src), src);
        }
    }

    /// An apostrophe or other quote with no partner earlier on the line
    /// used to stop all quoted-value masking for the rest of it.
    #[test]
    fn an_unmatched_quote_does_not_stop_masking() {
        for (src, want) in [
            (
                "// don't log: db_password = \"RealPassword123\"",
                "// don't log: db_password = \"[redacted]\"",
            ),
            (
                "x = 'it; api_key = \"a8f5f167f44f4964e6c998dee827110c\"",
                "x = 'it; api_key = \"[redacted]\"",
            ),
            (
                "print(\"oops); password = 'Tr0ub4dor&3x'",
                "print(\"oops); password = '[redacted]'",
            ),
        ] {
            assert_eq!(redact(src), want, "{src}");
        }
    }

    /// An apostrophe or inch mark earlier on the line, in the same quote
    /// character as the secret, used to pair with the secret's opening
    /// quote and leave the secret outside any string.
    #[test]
    fn a_stray_quote_of_the_same_kind_does_not_hide_the_secret() {
        for (src, want) in [
            (
                "// don't log: db_password = 'RealPassword123'",
                "// don't log: db_password = '[redacted]'",
            ),
            (
                "echo 5\" tall; api_token = \"abcd1234efgh5678\"",
                "echo 5\" tall; api_token = \"[redacted]\"",
            ),
            (
                "# it's the admin_password: 'Tr0ub4dor&3x'",
                "# it's the admin_password: '[redacted]'",
            ),
        ] {
            assert_eq!(redact(src), want, "{src}");
        }
        for src in [
            "x = 'a' + 'b'",
            "if password == 'literal-name'",
            "label = 'password: ' + 'another string here'",
            "prompt = 'password: ' + user_name",
            "'token' => 'short'",
            "s = f'password = ' + 'x'",
            "don't set password = here",
        ] {
            assert_eq!(redact(src), src);
        }
    }

    /// A backslash-escaped quote inside a string does not end it.
    #[test]
    fn escaped_quotes_stay_inside_the_string() {
        for (src, want) in [
            (
                "db_password = \"pa\\\"ss1234word\"",
                "db_password = \"[redacted]\"",
            ),
            (
                "api_key = 'abc\\'defghijklmnop1234'; next = \"x\"",
                "api_key = '[redacted]'; next = \"x\"",
            ),
            (
                "body = \"{\\\"password\\\":\\\"hunter22\\\"}\"",
                "body = \"{\\\"password\\\":\\\"[redacted]\\\"}\"",
            ),
        ] {
            assert_eq!(redact(src), want, "{src}");
        }
    }

    /// Backtick template literals are strings too.
    #[test]
    fn backtick_strings_are_masked() {
        for (src, want) in [
            (
                "const apiToken = `a8f5f167f44f4964e6c998dee827110c`;",
                "const apiToken = `[redacted]`;",
            ),
            (
                "const db_password = `S3cr3tP@ss`",
                "const db_password = `[redacted]`",
            ),
        ] {
            assert_eq!(redact(src), want, "{src}");
        }
    }

    /// Base64 can start with `/`: such a value is a key when it is
    /// otherwise key-like. Paths, URLs and `${…}` stay.
    #[test]
    fn slash_leading_keys_are_masked_and_paths_stay() {
        for (src, want) in [
            (
                "client_secret = \"/8Hx9kq2LmN0pQ4rS6tU8vW0yZ2aB4cD6eF8gH0=\"",
                "client_secret = \"[redacted]\"",
            ),
            (
                "aws_secret_access_key: '/Kq7mZ3pXw9Rt2Vb8Nc4Hy6Jd1Lf5Gs0Ae'",
                "aws_secret_access_key: '[redacted]'",
            ),
        ] {
            assert_eq!(redact(src), want, "{src}");
        }
        for src in [
            "secret_path = \"/etc/ssl/private/server.key\"",
            "token_url = \"/oauth2/token/refresh\"",
            "password_file = \"/run/secrets/db_password_2024\"",
            "api_key_route = `/api/V2/keys/rotate`",
            "token_url = `https://auth.example.com/oauth2/token`",
            "const api_token = `${prefix}-${process.env.TOKEN_ID}`;",
            "password = \"${DB_PASSWORD_FROM_ENVIRONMENT}\"",
            "secret = '/home/deploy/.config/app/secret1'",
        ] {
            assert_eq!(redact(src), src);
        }
    }

    /// `Token`, `ApiKey`, `Digest` and `AWS4-HMAC-SHA256` credentials.
    #[test]
    fn more_auth_schemes_are_masked() {
        for (src, want) in [
            (
                "headers = {'Authorization': 'Token 9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b'}",
                "headers = {'Authorization': 'Token [redacted]'}",
            ),
            (
                "curl -H \"Authorization: ApiKey VnVhQ2ZHY0JDZGJrUW0tZTVhT3g6dWkybHAyYXhUTm1zeWFrdzl0dk5udw==\"",
                "curl -H \"Authorization: ApiKey [redacted]\"",
            ),
            (
                "Authorization: Digest username=\"ann\", realm=\"api\", nonce=\"abc\", response=\"6629fae49393a05397450978507c4ef1\"",
                "Authorization: Digest username=\"ann\", realm=\"api\", nonce=\"abc\", response=\"[redacted]\"",
            ),
            (
                "auth = 'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024'",
                "auth = 'AWS4-HMAC-SHA256 Credential=[redacted], SignedHeaders=host;x-amz-date, Signature=[redacted]'",
            ),
        ] {
            assert_eq!(redact(src), want, "{src}");
        }
        for src in [
            "token = refresh(token)",
            "// the token expires after one hour",
            "let token =abc",
            "a digest of the changes",
        ] {
            assert_eq!(redact(src), src);
        }
    }

    #[test]
    fn many_unmatched_and_escaped_quotes_redact_in_linear_time() {
        let limit = std::time::Duration::from_secs(3);
        for line in [
            format!("password {}", "\\\"".repeat(100_000)),
            format!("password \"{}", "\\'\\`".repeat(60_000)),
            format!("token {}", "'\"`".repeat(60_000)),
            format!("Digest {}", "response=x ".repeat(60_000)),
        ] {
            let input = line.clone();
            let out = within(limit, move || redact(&input));
            assert_eq!(out.len(), line.len());
        }
    }

    /// Runs `f` on another thread and fails when it takes longer than
    /// `limit`, instead of hanging the test run on a slow input.
    fn within<T: Send + 'static>(
        limit: std::time::Duration,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(limit)
            .unwrap_or_else(|_| panic!("did not finish within {limit:?}"))
    }

    #[test]
    fn long_lines_with_many_secret_names_redact_in_linear_time() {
        // One-line JSON with 20,000 `token` keys, and a 1 MB header dump with
        // 100,000 `Bearer` values: no value is a secret. Each match used to
        // search the rest of the line again for every other name.
        let limit = std::time::Duration::from_secs(3);
        let json = format!("{{{}}}", "\"token\": 1, ".repeat(20_000));
        let out = within(limit, {
            let json = json.clone();
            move || mask_unquoted(&json)
        });
        assert_eq!(out, json);
        let headers = "Bearer x, ".repeat(100_000);
        let out = within(limit, {
            let headers = headers.clone();
            move || mask_auth_schemes(&headers)
        });
        assert_eq!(out, headers);
    }

    #[test]
    fn names_inside_long_identifiers_and_values_redact_in_linear_time() {
        // Thousands of names inside one identifier, before one run of quotes
        // or spaces, or inside one long value. Each name used to scan the
        // rest of its identifier, quotes, spaces and value again.
        let limit = std::time::Duration::from_secs(3);
        let lines = [
            ("identifier", format!("{}: x", "token".repeat(50_000))),
            (
                "quotes",
                format!("{}{}: x", "token".repeat(20_000), "'".repeat(100_000)),
            ),
            (
                "spaces",
                format!("{}{}: x", "token".repeat(20_000), " ".repeat(100_000)),
            ),
            ("value", "token:x".repeat(40_000)),
            ("scheme", format!("{}://", "token:x1".repeat(30_000))),
            ("key", format!("{}.", "key:x1".repeat(40_000))),
        ];
        let mut slow = Vec::new();
        for (case, line) in lines {
            let (tx, rx) = std::sync::mpsc::channel();
            let input = line.clone();
            std::thread::spawn(move || {
                let _ = tx.send(mask_unquoted(&input));
            });
            match rx.recv_timeout(limit) {
                Ok(out) => assert!(out == line, "{case}: {}", &out[..80]),
                Err(_) => slow.push(case),
            }
        }
        assert!(slow.is_empty(), "slower than {limit:?}: {slow:?}");
    }

    /// `mask_unquoted` and `mask_auth_schemes` as they were before they
    /// searched each line once, to check the rewrite masks the same text.
    mod reference {
        use super::super::{MASK, NAMES, credential_char, key_like, names_key};

        pub(super) fn mask_auth_schemes(line: &str) -> String {
            let lower = line.to_ascii_lowercase();
            if !lower.contains("bearer ") && !lower.contains("basic ") {
                return line.to_owned();
            }
            let mut out = String::with_capacity(line.len());
            let mut at = 0;
            while let Some((found, scheme)) = ["bearer ", "basic "]
                .iter()
                .filter_map(|s| lower[at..].find(s).map(|i| (at + i, s.len())))
                .min()
            {
                let start = found + scheme;
                let skipped = line[start..].len() - line[start..].trim_start_matches(' ').len();
                let value = start + skipped;
                let len = line[value..]
                    .find(|c: char| !credential_char(c))
                    .unwrap_or(line.len() - value);
                out.push_str(&line[at..value]);
                if len >= 8 && !line[value..value + len].starts_with('$') {
                    out.push_str(MASK);
                } else {
                    out.push_str(&line[value..value + len]);
                }
                at = value + len;
            }
            out.push_str(&line[at..]);
            out
        }

        pub(super) fn mask_unquoted(line: &str) -> String {
            let lower = line.to_ascii_lowercase();
            if !NAMES.iter().any(|n| lower.contains(n)) && !names_key(&lower) {
                return line.to_owned();
            }
            let ident = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
            let mut out = String::with_capacity(line.len());
            let mut at = 0;
            let mut search = 0;
            while let Some((found, name_len)) = NAMES
                .iter()
                .chain(std::iter::once(&"key"))
                .filter_map(|n| lower[search..].find(n).map(|i| (search + i, n.len())))
                .min()
            {
                let weak = lower[found..].starts_with("key")
                    && !NAMES.iter().any(|n| lower[found..].starts_with(n));
                if weak
                    && lower[found + 3..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphanumeric())
                {
                    search = found + 3;
                    continue;
                }
                let mut i = found + name_len;
                i += line[i..].len() - line[i..].trim_start_matches(ident).len();
                i += line[i..].len() - line[i..].trim_start_matches(['"', '\'']).len();
                i += line[i..].len() - line[i..].trim_start_matches([' ', '\t']).len();
                let op = line[i..].chars().next();
                let doubled = line[i..].starts_with("==") || line[i..].starts_with("::");
                search = (found + name_len).min(line.len());
                if !matches!(op, Some('=' | ':')) || doubled {
                    continue;
                }
                i += 1;
                if line[i..].starts_with('=') {
                    i += 1;
                }
                i += line[i..].len() - line[i..].trim_start_matches([' ', '\t']).len();
                let len = line[i..]
                    .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '#'))
                    .unwrap_or(line.len() - i);
                let value = &line[i..i + len];
                let secret = len >= 8
                    && (value.bytes().any(|b| b.is_ascii_digit())
                        || (weak && value.ends_with('=')))
                    && (!weak || key_like(value))
                    && !value.starts_with(['"', '\'', '`', '$', '%', '<', '@'])
                    && !value.contains(['(', ')', '[', ']', '{', '}'])
                    && !value.contains("://");
                if secret {
                    out.push_str(&line[at..i]);
                    out.push_str(MASK);
                    at = i + len;
                    search = at;
                }
            }
            out.push_str(&line[at..]);
            out
        }
    }

    #[test]
    fn masking_passes_match_the_earlier_implementation() {
        const PARTS: &[&str] = &[
            "token",
            "TOKEN",
            "Token",
            "Bearer ",
            "bearer  ",
            "basic ",
            "BASIC ",
            "key",
            "_KEY",
            "Key",
            "api_key",
            "apikey",
            "api-key",
            "secret",
            "client_secret",
            "password",
            "passwd",
            "credential",
            "authorization",
            "private_key",
            "access_key",
            "=",
            ":",
            "==",
            "::",
            ":=",
            " ",
            "\t",
            "\"",
            "'",
            "abc123def456",
            "x",
            "hunter22",
            "$VAR",
            "(1)",
            ",",
            ";",
            "#",
            "Zm9vYmFyMTIzNDU2Nzg5MGFi==",
            "keyboard",
            "keys",
            "é",
            "ü",
            "a8f5f167f44f4964e6c998dee827110c",
            "config.key",
            "${T}",
            "://",
            "@",
            "-",
            "_",
        ];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..50_000 {
            let mut line = String::new();
            for _ in 0..(next() % 14) {
                line.push_str(PARTS[usize::try_from(next() % PARTS.len() as u64).unwrap_or(0)]);
            }
            assert_eq!(
                mask_unquoted(&line),
                reference::mask_unquoted(&line),
                "{line:?}"
            );
            assert_eq!(
                mask_auth_schemes(&line),
                reference::mask_auth_schemes(&line),
                "{line:?}"
            );
        }
    }

    #[test]
    fn digitless_aws_access_key_ids_are_redacted() {
        // Dynamically assembled so static secret scanners do not trip on test fixtures.
        for prefix in ["AKIA", "ASIA"] {
            let token = format!("{prefix}IOSFODNNXEXAMPLE");
            let line = format!("const id = \"{token}\";");
            assert_eq!(redact(&line), "const id = \"[redacted]\";", "{prefix}");
        }
        // Short identifiers starting with AKIA without digits are not keys.
        assert_eq!(redact("const x = AKIA_FOO;"), "const x = AKIA_FOO;");
    }

    /// A value on the line after its secret name: wrapped assignments,
    /// YAML block scalars and values, Python parentheses.
    #[test]
    fn values_on_the_next_line_are_masked() {
        for (src, want) in [
            (
                "const SESSION_SECRET =\n  \"f3a9c2e1d4b5a697\";\nconst x = 1;",
                "const SESSION_SECRET =\n  \"[redacted]\";\nconst x = 1;",
            ),
            (
                "db:\n  password: >-\n    correct horse\n\n    battery staple\n  user: bob\n",
                "db:\n  password: >-\n    [redacted]\n\n    [redacted]\n  user: bob\n",
            ),
            (
                "- private_key: |\n    abc\n  name: x",
                "- private_key: |\n    [redacted]\n  name: x",
            ),
            (
                "API_SECRET = (\n    \"abcdef0123\"\n    \"456789abcd\"\n)\nx = \"abcdef0123\"",
                "API_SECRET = (\n    \"[redacted]\"\n    \"[redacted]\"\n)\nx = \"abcdef0123\"",
            ),
            (
                "{\n  \"password\":\n    \"hunter22\",\n  \"user\": \"ann\"\n}",
                "{\n  \"password\":\n    \"[redacted]\",\n  \"user\": \"ann\"\n}",
            ),
            (
                "db:\n  password:\n    hunter22pass\n  host: localhost",
                "db:\n  password:\n    [redacted]\n  host: localhost",
            ),
            (
                "$token =\n  'abcdefgh' .\n  'ijklmnop';",
                "$token =\n  '[redacted]' .\n  '[redacted]';",
            ),
        ] {
            assert_eq!(redact(src), want, "{src}");
        }
        for src in [
            "if token:\n    return token_value\n",
            "if not password:\n    continue\n",
            "const token =\n  await getToken(1);",
            "password:\n  dev: hunter22\n",
            "secret: |",
            "token:\nother: \"abcdefghijklmnopqr\"",
            "class Password:\n    \"\"\"A password policy.\"\"\"\n",
        ] {
            assert_eq!(redact(src), src);
        }
    }

    /// Quoted values with spaces, and names such as `passphrase`, `pass`,
    /// `pwd`, `mnemonic` and `seed`.
    #[test]
    fn passphrases_and_more_names_are_masked() {
        for (src, want) in [
            (
                "DB_PASSWORD=\"correct horse battery staple\"",
                "DB_PASSWORD=\"[redacted]\"",
            ),
            (
                "passphrase = 'open sesame now'",
                "passphrase = '[redacted]'",
            ),
            ("const pass = \"hunter22\";", "const pass = \"[redacted]\";"),
            ("$pwd = 'hunter22';", "$pwd = '[redacted]';"),
            ("this.pass = \"hunter22\"", "this.pass = \"[redacted]\""),
            ("pass: hunter22", "pass: [redacted]"),
            (
                "mnemonic: \"test test test test test test test test test test test junk\"",
                "mnemonic: \"[redacted]\"",
            ),
            (
                "SEED_PHRASE = \"abandon ability able about above absent\"",
                "SEED_PHRASE = \"[redacted]\"",
            ),
            (
                "wallet_seed = \"a1b2c3d4e5f6a7b8c9d0\"",
                "wallet_seed = \"[redacted]\"",
            ),
            (
                "seed = \"legal winner thank year wave sausage\"",
                "seed = \"[redacted]\"",
            ),
        ] {
            assert_eq!(redact(src), want, "{src}");
        }
        for src in [
            "seed = 42",
            "seed: 1234567",
            "random_seed = \"fixture\"",
            "np.random.seed(12345678)",
            "bypass = \"abcdefgh12\"",
            "compass_heading = \"north-north-west\"",
            "PWD=/home/user/project",
            "pwd = os.getcwd()",
            "\"password\": \"Enter your password\"",
            "label = \"Password must have 8 characters\"",
            "seeds = [\"abcdefghijklmnopqrstuvwxyz\"]",
        ] {
            assert_eq!(redact(src), src);
        }
    }

    /// More vendor prefixes, Telegram bot tokens and webhook URLs. Built at
    /// run time so secret scanners do not flag the fixtures.
    #[test]
    fn more_vendor_tokens_and_webhooks_are_masked() {
        let body = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2w3X4y5Z6";
        for prefix in [
            "gsk_",
            "xai-",
            "hvs.",
            "dapi",
            "PMAK-",
            "glc_",
            "glsa_",
            "NRAK-",
            "AGE-SECRET-KEY-1",
        ] {
            let src = format!("x({prefix}{body})");
            assert_eq!(redact(&src), "x([redacted])", "{src}");
        }
        for src in [
            "xai-grok-2-latest",
            "dapi_v2_handler",
            "glc_config_2",
            "use hvs.client",
        ] {
            assert_eq!(redact(src), src);
        }
        let telegram = format!("{}:{}", "1234567890", "AAEhBP0av18bWjm3QGWqBKJkzFfpgVr-xyz");
        assert_eq!(
            redact(&format!("BOT = \"{telegram}\"")),
            "BOT = \"[redacted]\""
        );
        assert_eq!(
            redact(&format!(
                "url = f\"https://api.telegram.org/bot{telegram}/sendMessage\""
            )),
            "url = f\"https://api.telegram.org/bot[redacted]/sendMessage\""
        );
        assert_eq!(redact("time 12:AAB"), "time 12:AAB");
        let slack = format!(
            "https://hooks.slack.com/services/{}/{}/{}",
            "T0123ABCD", "B0456EFGH", "abcdEFGHijklMNOPqrstUVWX"
        );
        assert_eq!(
            redact(&format!("notify({slack:?})")),
            "notify(\"https://hooks.slack.com/services/[redacted]\")"
        );
        let discord = format!(
            "https://discord.com/api/webhooks/{}/{}",
            "112233445566778899", "Ab-Cd_EfGhIjKlMnOpQrStUvWxYz0123456789"
        );
        assert_eq!(
            redact(&discord),
            "https://discord.com/api/webhooks/[redacted]"
        );
        assert_eq!(
            redact(&discord.replace("discord.com", "discordapp.com")),
            "https://discordapp.com/api/webhooks/[redacted]"
        );
        let docs = "See https://discord.com/api/webhooks/ for details";
        assert_eq!(redact(docs), docs);
    }

    /// Every value under `data:` and `stringData:` of a Kubernetes Secret;
    /// other kinds in the same file stay.
    #[test]
    fn kubernetes_secret_data_is_masked() {
        let src = "apiVersion: v1\n\
                   kind: Secret\n\
                   metadata:\n  name: db\n\
                   type: Opaque\n\
                   data:\n  username: YWRtaW4=\n  password: MWYyZDFlMmU2N2Rm\n\
                   stringData:\n  config.yaml: |\n    apiUrl: https://x\n    level: debug\n\
                   ---\n\
                   apiVersion: v1\n\
                   kind: ConfigMap\n\
                   data:\n  mode: production\n";
        let want = "apiVersion: v1\n\
                    kind: Secret\n\
                    metadata:\n  name: db\n\
                    type: Opaque\n\
                    data:\n  username: [redacted]\n  password: [redacted]\n\
                    stringData:\n  config.yaml: [redacted]\n    apiUrl: [redacted]\n    level: [redacted]\n\
                    ---\n\
                    apiVersion: v1\n\
                    kind: ConfigMap\n\
                    data:\n  mode: production\n";
        assert_eq!(redact(src), want);
        let list = "kind: List\nitems:\n- kind: \"Secret\"\n  data:\n    token: dG9rZW4=\n  type: Opaque\n";
        assert_eq!(
            redact(list),
            "kind: List\nitems:\n- kind: \"Secret\"\n  data:\n    token: [redacted]\n  type: Opaque\n"
        );
    }

    #[test]
    fn masks_digitless_high_specificity_vendor_prefixes() {
        let letters = "AbCdEfGhIjKlMnOpQrStUvWxYz";
        for prefix in [
            "sk_live_",
            "sk_test_",
            "rk_live_",
            "rk_test_",
            "whsec_",
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "github_pat_",
            "glpat-",
            "sk-ant-",
            "sk-proj-",
            "AGE-SECRET-KEY-1",
        ] {
            let src = format!("const k = \"{prefix}{letters}\";");
            assert_eq!(redact(&src), "const k = \"[redacted]\";", "{prefix}");
        }
    }

    #[test]
    fn masks_base64_chars_in_whsec_and_bedrock_absk_prefixes() {
        let whsec = format!("const w = \"{}{}\";", "whsec_", "abc+def/ghi+jkl/mnop=");
        assert_eq!(redact(&whsec), "const w = \"[redacted]\";");

        let absk = format!(
            "const b = \"{}{}\";",
            "ABSK", "QmVkcm9ja0tleVdpdGhQbHVzK1NsYXNoL0VxdWFscz0="
        );
        assert_eq!(redact(&absk), "const b = \"[redacted]\";");

        // Short identifiers starting with ABSK stay intact.
        assert_eq!(redact("const x = ABSK_SHORT;"), "const x = ABSK_SHORT;");
    }

    #[test]
    fn pem_header_in_code_does_not_truncate_and_unclosed_pem_is_capped() {
        use std::fmt::Write as _;

        let begin = "-----BEGIN ";
        let end = "-----END ";
        let code_check = format!(
            "if s.contains(\"{begin}PRIVATE KEY-----\") {{\n\
             \x20   return validate(s);\n\
             }}\n\
             const after = \"still here\";\n"
        );
        assert_eq!(redact(&code_check), code_check);

        let const_marker = format!(
            "const H = \"{begin}PRIVATE KEY-----\";\n\
             let next_line = 42;\n"
        );
        assert_eq!(redact(&const_marker), const_marker);

        // YAML / indented PEM blocks still get masked cleanly.
        let yaml_pem = format!(
            "private_key: \"{begin}RSA PRIVATE KEY-----\n\
             \x20 MIIEowIBAAKCAQEA\n\
             \x20 {end}RSA PRIVATE KEY-----\"\n\
             host: prod.internal\n"
        );
        let yaml_out = redact(&yaml_pem);
        assert!(!yaml_out.contains("MIIEow"));
        assert!(yaml_out.contains("host: prod.internal"));

        // An unclosed real PEM header is capped at MAX_PEM_BLOCK_LINES and never wipes to EOF.
        let mut unclosed = format!("{begin}RSA PRIVATE KEY-----\n");
        for i in 0..300 {
            let _ = writeln!(unclosed, "line_{i}");
        }
        let redacted = redact(&unclosed);
        let lines: Vec<&str> = redacted.lines().collect();
        assert_eq!(lines.len(), 301);
        assert_eq!(lines[0], MASK);
        assert_eq!(lines[MAX_PEM_BLOCK_LINES], MASK);
        assert_eq!(lines[MAX_PEM_BLOCK_LINES + 1], "line_256");
        assert_eq!(lines[300], "line_299");
    }

    #[test]
    fn python_string_prefixes_are_masked_in_carry_paren_and_value() {
        let paren = "\
API_SECRET = (
    r\"abcdef0123\"
    b'456789abcd'
    rf\"secretpart99\"
    BR'anotherpart1'
    U\"finalpart999\"
)
x = \"abcdef0123\"";
        let want_paren = "\
API_SECRET = (
    r\"[redacted]\"
    b'[redacted]'
    rf\"[redacted]\"
    BR'[redacted]'
    U\"[redacted]\"
)
x = \"abcdef0123\"";
        assert_eq!(redact(paren), want_paren);

        let carried_val = "\
SESSION_SECRET =
    b\"f3a9c2e1d4b5a697\" +
    fr\"9876543210abcdef\"
other = 1";
        let want_val = "\
SESSION_SECRET =
    b\"[redacted]\" +
    fr\"[redacted]\"
other = 1";
        assert_eq!(redact(carried_val), want_val);

        // Single-line Python prefixed strings also preserve their prefix.
        assert_eq!(
            redact("db_password = r\"hunter22\""),
            "db_password = r\"[redacted]\""
        );
    }

    /// `@BEGIN@`, `@END@`, `@BODY@` and `@TAIL@` in `template` filled in
    /// with an RSA key's header, footer, a full body line and a short last
    /// one. Built at run time so secret scanners do not flag the fixtures.
    fn pem(template: &str) -> String {
        template
            .replace("@BEGIN@", &format!("-----BEGIN {} KEY-----", "RSA PRIVATE"))
            .replace("@END@", &format!("-----END {} KEY-----", "RSA PRIVATE"))
            .replace("@BODY@", &"QUJDREVG".repeat(8))
            .replace("@TAIL@", "YWJjZA==")
    }

    /// A private key in code: after `(`, `=>`, `>`, a backtick, `b"""`,
    /// `return`, split over string literals or array items, or on one line.
    #[test]
    fn private_keys_in_code_are_masked() {
        for (src, want) in [
            (
                "var k = []byte(`@BEGIN@\n@BODY@\n@TAIL@\n@END@`)\nfunc main() {}",
                "[redacted]\n[redacted]\n[redacted]\n[redacted]\nfunc main() {}",
            ),
            (
                "k = load_pem_private_key(b\"\"\"@BEGIN@\n@BODY@\n@END@\"\"\", None)\nx = 1",
                "[redacted]\n[redacted]\n[redacted]\nx = 1",
            ),
            (
                "const k = crypto.createPrivateKey(`@BEGIN@\n@BODY@\n@END@`);\nrun(k);",
                "[redacted]\n[redacted]\n[redacted]\nrun(k);",
            ),
            (
                "$c = [\n    'private_key' => \"@BEGIN@\\n\" .\n        \"@BODY@\\n\" .\n        \"@TAIL@\\n\" .\n        \"@END@\\n\",\n    'region' => 'eu',\n];",
                "$c = [\n    'private_key' => \"[redacted]\" .\n[redacted]\n[redacted]\n[redacted]\n    'region' => 'eu',\n];",
            ),
            (
                "PRIVATE_KEY = \"@BEGIN@\\n\" \\\n  \"@BODY@\\n\" \\\n  \"@END@\\n\"\nputs 1",
                "PRIVATE_KEY = \"[redacted]\" \\\n[redacted]\n[redacted]\nputs 1",
            ),
            (
                "def key():\n    return \"\"\"@BEGIN@\n@BODY@\n@END@\"\"\"\nprint(key())",
                "def key():\n[redacted]\n[redacted]\n[redacted]\nprint(key())",
            ),
            (
                "<config>\n  <key>@BEGIN@\n@BODY@\n@END@</key>\n  <region>eu</region>\n</config>",
                "<config>\n[redacted]\n[redacted]\n[redacted]\n  <region>eu</region>\n</config>",
            ),
            (
                "LINES = [\n    \"@BEGIN@\",\n    \"@BODY@\",\n    \"@BODY@\",\n    \"@TAIL@\",\n    \"@END@\",\n]\ndone = True",
                "LINES = [\n    \"@BEGIN@\",\n[redacted]\n[redacted]\n[redacted]\n[redacted]\n]\ndone = True",
            ),
            (
                "k = os.environ.get(\"K\", \"@BEGIN@\\n@BODY@\\n@END@\\n\")\nx = 1",
                "[redacted]\nx = 1",
            ),
            // After `\n` in a string: a word character before the header.
            (
                "\"pem\": \"-----END CERTIFICATE-----\\n@BEGIN@\\n@BODY@\\n@END@\\n\",\n\"ok\": 1",
                "[redacted]\n\"ok\": 1",
            ),
            // Encrypted, split over string literals.
            (
                "k = \"@BEGIN@\\n\" +\n  \"Proc-Type: 4,ENCRYPTED\\n\" +\n  \"DEK-Info: AES-128-CBC,ABCDEF\\n\" +\n  \"\\n\" +\n  \"@BODY@\\n\" +\n  \"@END@\\n\";\nuse(k);",
                "k = \"@BEGIN@\\n\" +\n[redacted]\n[redacted]\n[redacted]\n[redacted]\n[redacted]\nuse(k);",
            ),
        ] {
            let (src, want) = (pem(src), pem(want));
            let out = redact(&src);
            assert_eq!(out, want, "{src}");
            assert!(!out.contains("QUJD") && !out.contains("YWJj"), "{src}");
        }
    }

    /// A header used as a constant, in a check or in prose opens no block
    /// that wipes the code after it.
    #[test]
    fn private_key_markers_in_code_keep_the_code() {
        for src in [
            "const H = \"@BEGIN@\";\nlet next_line = 42;\nfn parse() {}",
            "const BEGIN: &str = \"@BEGIN@\";\nconst END: &str = \"@END@\";\nfn parse() {}",
            "if s.starts_with(\"@BEGIN@\") {\n    return parse(s);\n}",
            "let body = pem.strip_prefix(\"@BEGIN@\\n\")?;\nlet n = body.len();",
            "// Expects a @BEGIN@ header.\nfn parse() {}",
        ] {
            let src = pem(src);
            assert_eq!(redact(&src), src);
        }
    }

    /// A value after a name that ends its line in `\`.
    #[test]
    fn values_after_a_backslash_continuation_are_masked() {
        for (src, want) in [
            (
                "SECRET_KEY = \\\n    \"django-insecure-k3y9abcdefghijklmnop\"\nDEBUG = True",
                "SECRET_KEY = \\\n    \"[redacted]\"\nDEBUG = True",
            ),
            (
                "export DB_PASSWORD=\\\n  hunter22pass\necho ok",
                "export DB_PASSWORD=\\\n  [redacted]\necho ok",
            ),
            (
                "export DB_PASSWORD=\\\nhunter22pass\necho ok",
                "export DB_PASSWORD=\\\n[redacted]\necho ok",
            ),
            (
                "#define API_SECRET \\\n    \"abc123def456ghi\"\nint x;",
                "#define API_SECRET \\\n    \"[redacted]\"\nint x;",
            ),
        ] {
            assert_eq!(redact(src), want, "{src}");
        }
        for src in [
            "#define BUFFER_SIZE \\\n    4096",
            "x = \\\n    other_value",
            "cache_key = \\\n    \"user_profile_settings\"",
            "#define API_SECRET \"x\"\nint y;",
        ] {
            assert_eq!(redact(src), src);
        }
    }

    /// `kubectl get secret -o json`: `data`, `stringData` and the
    /// last-applied annotation; other kinds stay.
    #[test]
    fn kubernetes_secret_json_is_masked() {
        let src = r#"{
    "apiVersion": "v1",
    "data": {
        "password": "MWYyZDFlMmU2N2Rm",
        "username": "YWRtaW4="
    },
    "kind": "Secret",
    "metadata": {
        "annotations": {
            "kubectl.kubernetes.io/last-applied-configuration": "{\"apiVersion\":\"v1\",\"data\":{\"username\":\"YWRtaW4=\"},\"kind\":\"Secret\"}\n"
        },
        "name": "db"
    },
    "stringData": {
        "url": "https://db.internal"
    },
    "type": "Opaque"
}"#;
        let want = r#"{
    "apiVersion": "v1",
    "data": {
        "password": "[redacted]",
        "username": "[redacted]"
    },
    "kind": "Secret",
    "metadata": {
        "annotations": {
            "kubectl.kubernetes.io/last-applied-configuration": "[redacted]"
        },
        "name": "db"
    },
    "stringData": {
        "url": "[redacted]"
    },
    "type": "Opaque"
}"#;
        assert_eq!(redact(src), want);
        let yaml = "kind: Secret\nmetadata:\n  annotations:\n    kubectl.kubernetes.io/last-applied-configuration: |\n      {\"data\":{\"username\":\"YWRtaW4=\"}}\n  name: db\n";
        assert_eq!(
            redact(yaml),
            "kind: Secret\nmetadata:\n  annotations:\n    kubectl.kubernetes.io/last-applied-configuration: |\n      [redacted]\n  name: db\n"
        );
        let config_map = "{\n    \"data\": {\n        \"mode\": \"production\"\n    },\n    \"kind\": \"ConfigMap\"\n}";
        assert_eq!(redact(config_map), config_map);
    }

    /// Names with a no-digit vendor prefix stay; keys that long are masked.
    #[test]
    fn digitless_names_after_vendor_prefixes_stay() {
        for src in [
            "ghs_installation_token",
            "whsec_signing_secret",
            "sk_live_mode_enabled",
            "if sk_live_mode_enabled { charge() }",
            "let t = ghs_installation_token();",
        ] {
            assert_eq!(redact(src), src);
        }
        let src = format!("k = {}{}", "ghs_", "AbCdEfGhIjKlMnOpQrSt");
        assert_eq!(redact(&src), "k = [redacted]");
    }

    #[test]
    fn prefixed_single_line_pem_string_stays_soft_and_does_not_wipe_code() {
        let begin = "-----BEGIN ";
        let priv_key = "PRIVATE KEY-----";
        for src in [
            format!("const msg = \"expected {begin}{priv_key}\";\nlet ok = 1;\nfn keep() {{}}"),
            format!("let pat = r#\"^{begin}RSA {priv_key}\"#;\nlet ok = 2;"),
            format!("const t = `prefix {begin}{priv_key}`;\nconst after = true;"),
            format!("// don't drop \"expected {begin}{priv_key}\"\nlet ok = 3;"),
        ] {
            assert_eq!(redact(&src), src, "wiped following code: {src}");
        }
    }

    #[test]
    fn quoted_pgp_array_with_armored_headers_blanks_and_comments_redacts_body() {
        let body = "QUJDREVG".repeat(8);
        let src = format!(
            "PGP = [\n\
             \x20   \"-----BEGIN {}-----\",\n\
             \x20   \"Version: GnuPG v2\",\n\
             \x20   \"Comment: demo key\",\n\
             \x20   \"Hash: SHA256\",\n\
             \x20   \"Charset: UTF-8\",\n\
             \x20   # body follows\n\
             \x20   \"\",\n\
             \x20   \"{body}\",\n\
             \x20   \"=abcd\",\n\
             \x20   \"-----END {}-----\",\n\
             ]\n\
             after = 1",
            "PGP PRIVATE KEY BLOCK", "PGP PRIVATE KEY BLOCK"
        );
        let out = redact(&src);
        assert!(!out.contains(&body), "PGP key body leaked: {out}");
        assert!(!out.contains("=abcd"), "PGP checksum tail leaked: {out}");
        assert!(out.contains("after = 1"), "trailing code lost: {out}");

        // More than 8 pre-body lines expires `Pem::Soft` so distant base64 is not falsely hit.
        let mut too_far = format!("const H = \"-----BEGIN {} KEY-----\";\n", "RSA PRIVATE");
        for _ in 0..9 {
            too_far.push_str("// comment\n");
        }
        too_far.push_str("const DATA = \"");
        too_far.push_str(&body);
        too_far.push_str("\";\n");
        assert_eq!(redact(&too_far), too_far);
    }

    #[test]
    fn masks_resend_re_and_cloudflare_cfut_prefixes() {
        let resend = format!("const k = \"{}{}\";", "re_", "AbCdEf1234567890GhIjKlMnOpQr");
        assert_eq!(redact(&resend), "const k = \"[redacted]\";");
        // Digitless `re_` identifier and short `re_` token stay unmasked.
        let re_ident = "const re_abcdefghijklmnopqrstuvwxyz = 1;";
        assert_eq!(redact(re_ident), re_ident);
        assert_eq!(
            redact("const k = \"re_short1234\";"),
            "const k = \"re_short1234\";"
        );

        let cfut_digits = format!(
            "const c = \"{}{}\";",
            "cfut_", "AbCdEf1234567890GhIjKlMnOpQr"
        );
        assert_eq!(redact(&cfut_digits), "const c = \"[redacted]\";");
        let cfut_alpha = format!("const c = \"{}{}\";", "cfut_", "AbCdEfGhIjKlMnOpQrStUvWxYz");
        assert_eq!(redact(&cfut_alpha), "const c = \"[redacted]\";");
        assert_eq!(
            redact("const c = \"cfut_short123\";"),
            "const c = \"cfut_short123\";"
        );
    }

    #[test]
    fn rust_raw_string_prefixes_are_masked_inline_and_multiline() {
        assert_eq!(
            redact("let db_password = r#\"hunter22\"#;"),
            "let db_password = r#\"[redacted]\"#;"
        );
        assert_eq!(
            redact("let api_secret = br##\"s3cr3t99\"##;"),
            "let api_secret = br##\"[redacted]\"##;"
        );
        assert_eq!(
            redact("let token = cr#\"tok998877\"#;"),
            "let token = cr#\"[redacted]\"#;"
        );
        let multiline = "\
const API_SECRET =
    r#\"f3a9c2e1d4b5a697\"#;
const OK = 1;";
        let want = "\
const API_SECRET =
    r#\"[redacted]\"#;
const OK = 1;";
        assert_eq!(redact(multiline), want);
    }
}
