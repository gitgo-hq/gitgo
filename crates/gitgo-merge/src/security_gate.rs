//! Deterministic obvious-security and defect-pattern gate engine.
//!
//! Runs O(n) single-pass scans over changed files with pure Rust string and
//! byte scanning (zero regex backtracking / `ReDoS` risk). Built-in
//! code-pattern rules skip obvious test, fixture, and documentation paths as
//! well as full-line comments; `bidi_trojan` scans every file and every line,
//! including comments and docs. Custom [`PatternRule`] entries use bounded
//! case-sensitive literal substring matching with optional path-prefix scoping.

use std::borrow::Cow;
use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::gate::Severity;

/// Maximum number of security hits emitted for a single file.
pub const MAX_HITS_PER_FILE: usize = 32;

/// Minimum byte length for a custom literal pattern rule.
const MIN_CUSTOM_PATTERN_LEN: usize = 4;

/// Maximum multi-line window for backtick SQL template literals.
const SQL_TEMPLATE_WINDOW: usize = 8;

/// Maximum multi-line window for Python `subprocess` / JS `spawn` calls.
const SHELL_CALL_WINDOW: usize = 6;

/// Maximum multi-line window for Rust `Command::new("sh")` chains.
const RUST_SHELL_WINDOW: usize = 6;

/// A custom bounded literal substring rule enforced on newly added lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternRule {
    pub id: String,
    pub title: String,
    pub pattern: String,
    pub path_prefix: Option<String>,
    pub severity: Severity,
}

/// Metadata describing one built-in deterministic security gate rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltinGateRule {
    pub code: &'static str,
    pub pattern_key: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub default_severity: Severity,
}

/// A deterministic security or custom-pattern finding on an added line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityHit {
    pub rule_code: String,
    pub pattern_key: String,
    pub severity: Severity,
    pub path: String,
    pub line: usize,
    pub title: String,
    pub detail: String,
}

const BUILTIN_RULES: &[BuiltinGateRule] = &[
    BuiltinGateRule {
        code: "sec:bidi_trojan",
        pattern_key: "bidi_trojan",
        title: "Hidden Unicode BiDi or tag control character",
        description: "Detects Trojan Source Unicode bidirectional overrides/isolates and invisible Unicode tag characters across all files.",
        default_severity: Severity::Block,
    },
    BuiltinGateRule {
        code: "sec:tls_disabled",
        pattern_key: "tls_disabled",
        title: "TLS certificate or hostname verification disabled",
        description: "Detects code or configuration that disables TLS certificate or hostname verification.",
        default_severity: Severity::Block,
    },
    BuiltinGateRule {
        code: "sec:sql_injection",
        pattern_key: "sql_injection",
        title: "Dynamic string interpolation into SQL query",
        description: "Detects dynamic interpolation or concatenation of untrusted input into SQL statements instead of parameterized queries.",
        default_severity: Severity::Block,
    },
    BuiltinGateRule {
        code: "sec:shell_injection",
        pattern_key: "shell_injection",
        title: "Dynamic shell command or code evaluation",
        description: "Detects interpolated shell execution (block) and dynamic eval/Function execution in JS/TS/Python (warn).",
        default_severity: Severity::Block,
    },
    BuiltinGateRule {
        code: "sec:insecure_cors",
        pattern_key: "insecure_cors",
        title: "Wildcard CORS origin combined with credentials",
        description: "Detects wildcard CORS origins combined with credentials enabled within the same file.",
        default_severity: Severity::Block,
    },
    BuiltinGateRule {
        code: "sec:unsafe_html",
        pattern_key: "unsafe_html",
        title: "Unsafe raw HTML sink",
        description: "Detects raw HTML injection sinks such as dangerouslySetInnerHTML, dynamic innerHTML assignment, and document.write.",
        default_severity: Severity::Warn,
    },
    BuiltinGateRule {
        code: "sec:weak_hash_auth",
        pattern_key: "weak_hash_auth",
        title: "Weak hash algorithm used on authentication material",
        description: "Detects MD5 or SHA-1 calls on lines referencing passwords, secrets, or tokens outside git/checksum/ETag contexts.",
        default_severity: Severity::Warn,
    },
];

/// Returns metadata for all built-in deterministic security gate rules.
pub fn builtin_rules() -> &'static [BuiltinGateRule] {
    BUILTIN_RULES
}

/// Scans newly added `(line_number, line_text)` pairs for `path` against all
/// built-in security rules and matching `custom_rules`.
///
/// Output is capped at [`MAX_HITS_PER_FILE`] hits per file so scans remain
/// bounded in time and memory.
pub fn scan_added_lines(
    path: &str,
    lines: &[(usize, &str)],
    custom_rules: &[PatternRule],
) -> Vec<SecurityHit> {
    scan_lines_with_context(
        path,
        lines.iter().map(|&(line_no, text)| (line_no, text, true)),
        custom_rules,
    )
}

/// Scans `(line_number, line_text, is_added)` lines for `path` with full-file
/// context so stateful multi-line rules (CORS, `Command::new("sh")`, multi-line
/// SQL templates, `subprocess` / `spawn`) see pre-existing lines while emitting
/// hits only when at least one participating line was newly added.
pub fn scan_lines_with_context<'a>(
    path: &str,
    lines: impl IntoIterator<Item = (usize, &'a str, bool)>,
    custom_rules: &[PatternRule],
) -> Vec<SecurityHit> {
    scan_lines_with_policy(path, lines, custom_rules, true, false)
}

/// Like [`scan_lines_with_context`], with explicit control over whether
/// built-in rules run (`include_builtins`) and whether the path is ignored for
/// code rules (`ignored_path`), and separate caps for `Block` and `Warn` hits
/// so a flood of warnings or skipped rules can never silence a blocking hit.
pub fn scan_lines_with_policy<'a>(
    path: &str,
    lines: impl IntoIterator<Item = (usize, &'a str, bool)>,
    custom_rules: &[PatternRule],
    include_builtins: bool,
    ignored_path: bool,
) -> Vec<SecurityHit> {
    let mut state = ScanState::new(path, custom_rules, include_builtins, ignored_path);
    for (line_no, raw_line, is_added) in lines {
        if state.block_hits.len() >= MAX_HITS_PER_FILE && state.warn_hits.len() >= MAX_HITS_PER_FILE
        {
            break;
        }
        state.visit_line(line_no, raw_line, is_added);
    }
    let mut out = state.block_hits;
    out.extend(state.warn_hits);
    out
}

struct ScanState<'a> {
    path: &'a str,
    include_builtins: bool,
    skip_code_rules: bool,
    comment_style: CommentStyle,
    eval_lang: EvalLang,
    is_python: bool,
    active_custom: Vec<&'a PatternRule>,
    cors: CorsTracker,
    rust_sh: RustShellTracker,
    sql_tmpl: SqlTemplateTracker,
    shell_call: ShellCallTracker,
    /// Lines confirmed completely inert when `is_added == true` (safe to skip
    /// for both `added` and `context` occurrences when trackers are idle).
    clean_both: HashSet<&'a str>,
    /// Lines confirmed inert when `is_added == false` (safe to skip only for
    /// unchanged context lines when trackers are idle).
    clean_ctx: HashSet<&'a str>,
    last_clean_both: Option<&'a str>,
    last_clean_ctx: Option<&'a str>,
    block_hits: Vec<SecurityHit>,
    warn_hits: Vec<SecurityHit>,
}

impl<'a> ScanState<'a> {
    fn new(
        path: &'a str,
        custom_rules: &'a [PatternRule],
        include_builtins: bool,
        ignored_path: bool,
    ) -> Self {
        let eval_lang = EvalLang::for_path(path);
        let active_custom = custom_rules
            .iter()
            .filter(|r| {
                !r.id.is_empty()
                    && r.pattern.len() >= MIN_CUSTOM_PATTERN_LEN
                    && !r.pattern.trim().is_empty()
                    && path_matches_prefix(path, r.path_prefix.as_deref())
            })
            .collect();
        Self {
            path,
            include_builtins,
            skip_code_rules: !include_builtins || ignored_path || is_non_production_path(path),
            comment_style: CommentStyle::for_path(path),
            eval_lang,
            is_python: eval_lang == EvalLang::Python,
            active_custom,
            cors: CorsTracker::default(),
            rust_sh: RustShellTracker::default(),
            sql_tmpl: SqlTemplateTracker::default(),
            shell_call: ShellCallTracker::default(),
            clean_both: HashSet::new(),
            clean_ctx: HashSet::new(),
            last_clean_both: None,
            last_clean_ctx: None,
            block_hits: Vec::new(),
            warn_hits: Vec::new(),
        }
    }

    fn total_hits(&self) -> usize {
        self.block_hits.len() + self.warn_hits.len()
    }

    fn push_hit(&mut self, hit: SecurityHit) {
        let bucket = match hit.severity {
            Severity::Block => &mut self.block_hits,
            Severity::Warn => &mut self.warn_hits,
        };
        push_capped(bucket, hit);
    }

    fn trackers_idle(&self) -> bool {
        self.rust_sh.is_idle() && self.sql_tmpl.is_idle() && self.shell_call.is_idle()
    }

    fn snapshot_trackers(&self) -> TrackerSnapshot {
        TrackerSnapshot {
            cors_origin: self.cors.wildcard_origin,
            cors_cred: self.cors.credentials,
            rust_sh_window: self.rust_sh.shell_window,
            rust_sh_c: self.rust_sh.dash_c,
            sql_window: self.sql_tmpl.window,
            shell_window: self.shell_call.window,
            subproc_imports: self.shell_call.imported_fns.len(),
            subproc_modules: self.shell_call.imported_modules.len(),
            in_subproc_import: self.shell_call.in_subproc_import,
        }
    }

    fn clear_clean_caches(&mut self) {
        self.clean_both.clear();
        self.clean_ctx.clear();
        self.last_clean_both = None;
        self.last_clean_ctx = None;
    }

    fn is_cached_clean(&mut self, raw_line: &'a str, is_added: bool) -> bool {
        if !self.trackers_idle() {
            return false;
        }
        if self.last_clean_both == Some(raw_line)
            || (!is_added && self.last_clean_ctx == Some(raw_line))
        {
            return true;
        }
        if self.clean_both.contains(raw_line) {
            self.last_clean_both = Some(raw_line);
            return true;
        }
        if !is_added && self.clean_ctx.contains(raw_line) {
            self.last_clean_ctx = Some(raw_line);
            return true;
        }
        false
    }

    fn visit_added_pre_rules(&mut self, line_no: usize, raw_line: &str) {
        if self.include_builtins
            && let Some(hit) = check_bidi_trojan(self.path, line_no, raw_line)
        {
            self.push_hit(hit);
        }
        for rule in &self.active_custom {
            if raw_line.contains(&rule.pattern) {
                let hit = custom_hit(self.path, line_no, rule);
                let bucket = match hit.severity {
                    Severity::Block => &mut self.block_hits,
                    Severity::Warn => &mut self.warn_hits,
                };
                push_capped(bucket, hit);
            }
        }
    }

    fn visit_line(&mut self, line_no: usize, raw_line: &'a str, is_added: bool) {
        if self.is_cached_clean(raw_line, is_added) {
            return;
        }

        let before_hits = self.total_hits();
        let before_state = self.snapshot_trackers();

        // Rules 1 & 8 only apply to newly added lines.
        if is_added {
            self.visit_added_pre_rules(line_no, raw_line);
        }

        if self.skip_code_rules {
            self.record_clean(raw_line, is_added, before_hits, before_state);
            return;
        }

        let stripped = strip_comments_fail_safe(raw_line, self.comment_style);
        let code = stripped.trim();

        // While inside an open multi-line backtick SQL template literal, feed
        // the raw line directly to `sql_tmpl` before comment-stripping so SQL
        // `--` / `//` lines or closing backticks on comment-prefixed lines are
        // never dropped.
        let mut multiline_sql_hit: Option<SecurityHit> = None;
        let sql_already_open = self.sql_tmpl.window > 0;
        if sql_already_open {
            let raw_trim = raw_line.trim();
            let raw_lower = raw_trim.to_ascii_lowercase();
            multiline_sql_hit = self
                .sql_tmpl
                .observe(self.path, line_no, raw_trim, &raw_lower, is_added);
        }

        if code.is_empty() {
            if let Some(hit) = multiline_sql_hit {
                self.push_hit(hit);
            }
            self.record_clean(raw_line, is_added, before_hits, before_state);
            return;
        }
        let lower = code.to_ascii_lowercase();

        // Single-line stateless rules fire only on newly added lines.
        if is_added
            && let Some(hit) = check_tls_disabled(self.path, line_no, &lower, self.is_python)
        {
            self.push_hit(hit);
        }

        // Rule 3: Single-line SQLi (added) + multi-line backtick SQL templates (context-aware).
        let mut emitted_sqli = false;
        if is_added
            && let Some(hit) =
                check_sql_injection(self.path, line_no, code, &lower, self.comment_style.rust)
        {
            self.push_hit(hit);
            emitted_sqli = true;
        }
        let tmpl_hit = if sql_already_open {
            multiline_sql_hit
        } else {
            self.sql_tmpl
                .observe(self.path, line_no, code, &lower, is_added)
        };
        if let Some(hit) = tmpl_hit
            && !emitted_sqli
        {
            self.push_hit(hit);
        }

        // Rule 4: Shell injection (context-aware trackers + added single-line / eval).
        if let Some(hit) = check_shell_injection(
            self.path,
            line_no,
            code,
            &lower,
            is_added,
            self.eval_lang,
            self.comment_style.rust,
            &mut self.rust_sh,
            &mut self.shell_call,
        ) {
            self.push_hit(hit);
        }

        // Rule 5: Insecure CORS (context-aware across file).
        if let Some(hit) = self
            .cors
            .observe(self.path, line_no, code, &lower, is_added)
        {
            self.push_hit(hit);
        }

        // Rules 6 & 7: Unsafe HTML sinks and weak auth hashes (added lines only).
        if is_added {
            if let Some(hit) = check_unsafe_html(self.path, line_no, code) {
                self.push_hit(hit);
            }
            if let Some(hit) = check_weak_hash_auth(self.path, line_no, &lower, self.comment_style)
            {
                self.push_hit(hit);
            }
        }

        // Invalidate memoized clean lines when new Python subprocess aliases are discovered.
        if self.shell_call.imported_fns.len() != before_state.subproc_imports
            || self.shell_call.imported_modules.len() != before_state.subproc_modules
        {
            self.clear_clean_caches();
        } else {
            self.record_clean(raw_line, is_added, before_hits, before_state);
        }
    }

    fn record_clean(
        &mut self,
        raw_line: &'a str,
        is_added: bool,
        before_hits: usize,
        before_state: TrackerSnapshot,
    ) {
        if self.total_hits() == before_hits
            && self.snapshot_trackers() == before_state
            && self.trackers_idle()
        {
            if is_added {
                self.clean_both.insert(raw_line);
                self.last_clean_both = Some(raw_line);
            } else {
                self.clean_ctx.insert(raw_line);
                self.last_clean_ctx = Some(raw_line);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TrackerSnapshot {
    cors_origin: Option<(usize, bool)>,
    cors_cred: Option<(usize, bool)>,
    rust_sh_window: usize,
    rust_sh_c: RustDashC,
    sql_window: usize,
    shell_window: usize,
    subproc_imports: usize,
    subproc_modules: usize,
    in_subproc_import: bool,
}

fn push_capped(hits: &mut Vec<SecurityHit>, hit: SecurityHit) {
    if hits.len() < MAX_HITS_PER_FILE {
        hits.push(hit);
    }
}

fn hit_from_rule(rule: &BuiltinGateRule, path: &str, line: usize, detail: String) -> SecurityHit {
    SecurityHit {
        rule_code: rule.code.to_owned(),
        pattern_key: rule.pattern_key.to_owned(),
        severity: rule.default_severity,
        path: path.to_owned(),
        line,
        title: rule.title.to_owned(),
        detail,
    }
}

fn custom_hit(path: &str, line: usize, rule: &PatternRule) -> SecurityHit {
    let title = if rule.title.is_empty() {
        rule.id.clone()
    } else {
        rule.title.clone()
    };
    let detail = format!(
        "line {line}: matched custom pattern `{}` ({title})",
        rule.id
    );
    SecurityHit {
        rule_code: format!("pattern:{}", rule.id),
        pattern_key: "custom_pattern".to_owned(),
        severity: rule.severity,
        path: path.to_owned(),
        line,
        title,
        detail,
    }
}

// ---------------------------------------------------------------------------
// Path classification & prefix matching
// ---------------------------------------------------------------------------

fn is_non_production_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let mut segments = lower.split(['/', '\\']).filter(|s| !s.is_empty());
    let Some(base) = segments.next_back() else {
        return false;
    };
    for dir in segments {
        if matches!(
            dir,
            "test"
                | "tests"
                | "spec"
                | "specs"
                | "__tests__"
                | "__mocks__"
                | "mocks"
                | "mock"
                | "fixtures"
                | "fixture"
                | "__fixtures__"
                | "testdata"
                | "test-data"
                | "test_data"
                | "examples"
                | "example"
                | "__snapshots__"
                | "docs"
                | "doc"
                | "e2e"
                | "test-utils"
                | "test_utils"
                | "testutils"
                | ".storybook"
                | "benches"
                | "bench"
        ) {
            return true;
        }
    }
    if [
        ".test.",
        ".spec.",
        "_test.",
        "_spec.",
        ".stories.",
        ".fixture.",
        ".mock.",
    ]
    .iter()
    .any(|m| base.contains(m))
    {
        return true;
    }
    if base.starts_with("test_") || base.starts_with("tests_") {
        return true;
    }
    let (stem, ext) = base.rsplit_once('.').map_or((base, ""), |(s, e)| (s, e));
    if matches!(stem, "test" | "tests" | "spec" | "conftest") {
        return true;
    }
    if matches!(
        ext,
        "md" | "mdx" | "markdown" | "rst" | "adoc" | "asciidoc" | "snap"
    ) {
        return true;
    }
    (ext.is_empty() || ext == "txt")
        && matches!(
            stem,
            "readme" | "changelog" | "changes" | "news" | "history"
        )
}

fn path_matches_prefix(path: &str, prefix: Option<&str>) -> bool {
    let Some(raw) = prefix else {
        return true;
    };
    let p = raw.trim_start_matches("./");
    if p.is_empty() {
        return true;
    }
    let norm = path.trim_start_matches("./");
    if p.ends_with('/') {
        norm.starts_with(p)
    } else {
        norm == p
            || norm
                .strip_prefix(p)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EvalLang {
    JsTs,
    Python,
    Other,
}

impl EvalLang {
    fn for_path(path: &str) -> Self {
        let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
        let ext = base
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        match ext.as_str() {
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" | "vue" | "svelte" => {
                Self::JsTs
            }
            "py" | "pyw" => Self::Python,
            _ => Self::Other,
        }
    }
}

// ---------------------------------------------------------------------------
// Fail-safe comment stripping (never truncates code after uncertain quotes,
// raw strings, Go backticks, or JS regex literals)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "compact independent comment-syntax flags"
)]
struct CommentStyle {
    slash: bool,
    hash: bool,
    dash: bool,
    c_block: bool,
    html_block: bool,
    rust: bool,
    go: bool,
    js_template: bool,
}

impl CommentStyle {
    const fn c_like() -> Self {
        Self {
            slash: true,
            hash: false,
            dash: false,
            c_block: true,
            html_block: false,
            rust: false,
            go: false,
            js_template: false,
        }
    }

    const fn hash_only() -> Self {
        Self {
            slash: false,
            hash: true,
            dash: false,
            c_block: false,
            html_block: false,
            rust: false,
            go: false,
            js_template: false,
        }
    }

    fn for_path(path: &str) -> Self {
        let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
        let lower_base = base.to_ascii_lowercase();
        let ext = lower_base
            .rsplit_once('.')
            .map(|(_, e)| e)
            .unwrap_or_default();
        match ext {
            "rs" => Self {
                rust: true,
                ..Self::c_like()
            },
            "go" => Self {
                go: true,
                ..Self::c_like()
            },
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => Self {
                js_template: true,
                ..Self::c_like()
            },
            "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "java" | "kt" | "kts" | "scala"
            | "cs" | "swift" | "dart" | "zig" | "proto" | "groovy" | "gradle" | "jsonc"
            | "json5" | "scss" | "less" | "sol" | "m" | "mm" => Self::c_like(),
            "vue" | "svelte" => Self {
                html_block: true,
                js_template: true,
                ..Self::c_like()
            },
            "php" => Self {
                hash: true,
                ..Self::c_like()
            },
            "css" => Self {
                slash: false,
                ..Self::c_like()
            },
            "py" | "pyw" | "pyi" | "sh" | "bash" | "zsh" | "fish" | "ksh" | "rb" | "rake"
            | "yml" | "yaml" | "toml" | "conf" | "cfg" | "ini" | "env" | "pl" | "pm" | "r"
            | "tf" | "tfvars" | "hcl" | "ps1" | "mk" | "ex" | "exs" | "jl" | "nim" | "cmake"
            | "properties" => Self::hash_only(),
            "sql" => Self {
                slash: false,
                dash: true,
                ..Self::c_like()
            },
            "lua" | "hs" | "elm" | "ada" => Self {
                hash: false,
                dash: true,
                ..Self::hash_only()
            },
            "html" | "htm" | "xhtml" | "xml" | "svg" | "astro" | "hbs" | "ejs" | "erb" => Self {
                hash: false,
                html_block: true,
                ..Self::hash_only()
            },
            _ if matches!(
                base,
                "Dockerfile"
                    | "Containerfile"
                    | "Makefile"
                    | "makefile"
                    | "GNUmakefile"
                    | "Gemfile"
                    | "Rakefile"
                    | "Vagrantfile"
                    | "Procfile"
            ) || lower_base.starts_with(".env") =>
            {
                Self::hash_only()
            }
            _ => Self {
                slash: true,
                hash: true,
                dash: true,
                c_block: true,
                html_block: true,
                rust: false,
                go: false,
                js_template: false,
            },
        }
    }
}

/// Fail-safe per-line comment filter:
/// - Strips leading balanced `/* ... */` and `<!-- ... -->` blocks (returning
///   empty if the line starts with an unclosed block comment or has only
///   whitespace after leading block comments).
/// - Treats the line as comment-only only if the remaining trimmed text starts
///   with a full-line comment marker (`//`, `#`, `--`) for `style`.
/// - Replaces tiny inline `/* ... */` tokens that contain no quotes,
///   semicolons, or parentheses with a space (blocking `eval/*x*/(input)`
///   obfuscation while never swallowing code across `"/*"; evil(); "*/"`).
/// - Never truncates trailing `//`, `#`, or `--` after code, preventing raw
///   string (`r"\"`), Go backtick (`` `\` ``), or regex literal (`/"/`)
///   quote-desync bypasses.
fn strip_comments_fail_safe(line: &str, style: CommentStyle) -> Cow<'_, str> {
    let mut rest = line.trim();
    if rest.is_empty() {
        return Cow::Borrowed("");
    }

    // Peel leading block comments (`/* ... */`, `<!-- ... -->`).
    loop {
        if style.c_block
            && let Some(after_open) = rest.strip_prefix("/*")
        {
            let Some(end) = after_open.find("*/") else {
                // Guard against multi-line string continuations that start a line
                // with `/*` inside a template/string and close it before code.
                if after_open.contains('`') && after_open.bytes().any(|b| matches!(b, b';' | b'('))
                {
                    break;
                }
                return Cow::Borrowed("");
            };
            let body = &after_open[..end];
            if body.contains('`') && body.bytes().any(|b| matches!(b, b';' | b'(')) {
                break;
            }
            rest = after_open[end + 2..].trim_start();
            continue;
        }
        if style.html_block
            && let Some(after_open) = rest.strip_prefix("<!--")
        {
            let Some(end) = after_open.find("-->") else {
                return Cow::Borrowed("");
            };
            rest = after_open[end + 3..].trim_start();
            continue;
        }
        break;
    }

    if rest.is_empty() {
        return Cow::Borrowed("");
    }
    if (style.slash && rest.starts_with("//"))
        || (style.hash && rest.starts_with('#'))
        || (style.dash && rest.starts_with("--"))
    {
        return Cow::Borrowed("");
    }

    if style.c_block && rest.contains("/*") {
        return Cow::Owned(strip_inline_block_comments(rest, style));
    }

    Cow::Borrowed(rest)
}

/// If `rest[pos..]` starts a Rust character literal (`'a'`, `'\n'`, `'\x7f'`,
/// `'\u{10FFFF}'`), returns the byte index immediately after its closing `'`.
/// Returns `None` for Rust lifetimes (`'a`, `'static`) and loop/block labels
/// (`'outer: loop`, `break 'outer`) so they never enter quote mode.
fn skip_rust_char_literal(rest: &str, pos: usize) -> Option<usize> {
    let bytes = rest.as_bytes();
    if bytes.get(pos) != Some(&b'\'') {
        return None;
    }
    let next = pos + 1;
    let &b = bytes.get(next)?;
    if b == b'\'' {
        return None;
    }
    if b == b'\\' {
        // Scan a bounded escape sequence up to the closing `'`.
        let mut j = next + 1;
        let limit = (next + 14).min(bytes.len());
        if j < limit {
            j += 1;
        }
        while j < limit && bytes[j] != b'\'' {
            if matches!(bytes[j], b'\n' | b'\r' | b';' | b' ') {
                return None;
            }
            j += 1;
        }
        return (bytes.get(j) == Some(&b'\'')).then_some(j + 1);
    }
    let ch = rest[next..].chars().next()?;
    let after = next + ch.len_utf8();
    (bytes.get(after) == Some(&b'\'')).then_some(after + 1)
}

/// Fail-safe guard for inline `/* ... */` stripping: refuses to strip comments
/// that look like smuggled code across a quote desync (any `"`, `` ` ``, nested
/// `/*`, `'` paired with `;`/`(`, overly long bodies containing `(`, or an
/// identifier immediately before `(` such as `eval(...)`).
fn safe_inline_block_comment_body(body: &str) -> bool {
    if body.len() > 64 || body.contains("/*") {
        return false;
    }
    let bytes = body.as_bytes();
    if bytes.contains(&b'"') || bytes.contains(&b'`') {
        return false;
    }
    if bytes.contains(&b'\'') && bytes.iter().any(|&b| matches!(b, b';' | b'(')) {
        return false;
    }
    // Reject bodies containing a call-like `<ident>(` or `<ident> (` so real code
    // calls can never be swallowed by a quote-desynced `/* ... */`, while still
    // stripping pure obfuscation like `eval/*;*/(x)` and `child.exec /* (1); */ (...)`.
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'(' {
            let mut prev = idx;
            while prev > 0 && bytes[prev - 1].is_ascii_whitespace() {
                prev -= 1;
            }
            if prev > 0 && (bytes[prev - 1].is_ascii_alphabetic() || bytes[prev - 1] == b'_') {
                return false;
            }
        }
    }
    true
}

/// If `bytes[pos..]` starts a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`,
/// `cr#"..."#`), returns the index immediately after its closing delimiter.
fn skip_rust_raw_string(s: &str, pos: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let r_pos = if bytes.get(pos) == Some(&b'r') {
        pos
    } else if matches!(bytes.get(pos), Some(b'b' | b'c')) && bytes.get(pos + 1) == Some(&b'r') {
        pos + 1
    } else {
        return None;
    };
    if pos > 0 && is_ident_byte(bytes[pos - 1]) {
        return None;
    }
    let mut hashes = 0usize;
    let mut j = r_pos + 1;
    while bytes.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    let content_start = j + 1;
    let mut k = content_start;
    while let Some(rel) = s[k..].find('"') {
        let q = k + rel;
        let end = q + 1 + hashes;
        if end <= bytes.len() && bytes[q + 1..end].iter().all(|&b| b == b'#') {
            return Some(end);
        }
        k = q + 1;
    }
    Some(bytes.len())
}

/// If `rest[pos..]` starts a JS/TS regex literal (`/.../`) following an
/// operator, punctuation, or statement keyword, returns the byte index right
/// after the closing `/` so quotes or `/*` inside the regex cannot desync
/// comment stripping.
fn skip_js_regex_literal(rest: &str, pos: usize, prev_out: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    if bytes.get(pos) != Some(&b'/') || matches!(bytes.get(pos + 1), None | Some(b'/' | b'*')) {
        return None;
    }
    let trimmed = prev_out.trim_end();
    let regex_context = trimmed.is_empty()
        || matches!(
            trimmed.as_bytes().last(),
            Some(
                b'=' | b'('
                    | b','
                    | b':'
                    | b'['
                    | b'!'
                    | b'&'
                    | b'|'
                    | b'?'
                    | b'{'
                    | b'}'
                    | b';'
                    | b'~'
                    | b'+'
                    | b'-'
                    | b'*'
                    | b'%'
                    | b'^'
                    | b'<'
                    | b'>'
            )
        )
        || [
            "return", "case", "throw", "yield", "await", "typeof", "in", "of",
        ]
        .iter()
        .any(|kw| ends_with_keyword(trimmed, kw));
    if !regex_context {
        return None;
    }
    let mut j = pos + 1;
    let mut in_class = false;
    while j < bytes.len() {
        let cb = bytes[j];
        if cb == b'\\' && j + 1 < bytes.len() {
            j += 2;
            continue;
        }
        if cb == b'[' {
            in_class = true;
        } else if cb == b']' {
            in_class = false;
        } else if cb == b'/' && !in_class {
            return Some(j + 1);
        }
        j += 1;
    }
    None
}

/// Quote-, template-, and regex-aware single-line `/* ... */` stripping in O(n).
#[allow(
    clippy::too_many_lines,
    reason = "single-pass quote-, template-, and regex-aware inline comment stripper"
)]
fn strip_inline_block_comments(rest: &str, style: CommentStyle) -> String {
    let bytes = rest.as_bytes();
    let mut out = String::with_capacity(rest.len());
    let mut i = 0;
    let mut quote: Option<u8> = None;
    let mut template_braces: Vec<usize> = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            // Go raw backtick strings (`\`) never interpret backslash escapes;
            // JS/TS template literals escape `\` (including `\`` and `\$`).
            let is_escape = b == b'\\'
                && i + 1 < bytes.len()
                && (q != b'`' || (!style.go && (style.js_template || bytes[i + 1] == b'`')));
            if is_escape {
                let next_end = (i + 2).min(bytes.len());
                if rest.is_char_boundary(i) && rest.is_char_boundary(next_end) {
                    out.push_str(&rest[i..next_end]);
                    i = next_end;
                    continue;
                }
            }
            // Track JS/TS `${ ... }` template interpolations so an inner backtick
            // string does not prematurely close the outer template literal.
            if style.js_template && q == b'`' && b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                template_braces.push(0);
                quote = None;
                out.push_str("${");
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            if b.is_ascii() {
                out.push(char::from(b));
                i += 1;
            } else {
                let ch = rest[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        if style.js_template && !template_braces.is_empty() {
            if b == b'{' {
                if let Some(depth) = template_braces.last_mut() {
                    *depth += 1;
                }
                out.push('{');
                i += 1;
                continue;
            }
            if b == b'}' {
                if let Some(depth) = template_braces.last_mut() {
                    if *depth == 0 {
                        template_braces.pop();
                        quote = Some(b'`');
                    } else {
                        *depth -= 1;
                    }
                }
                out.push('}');
                i += 1;
                continue;
            }
        }
        if style.rust
            && matches!(b, b'r' | b'b' | b'c')
            && let Some(end) = skip_rust_raw_string(rest, i)
        {
            out.push_str(&rest[i..end]);
            i = end;
            continue;
        }
        if style.rust && b == b'\'' {
            if let Some(end) = skip_rust_char_literal(rest, i) {
                out.push_str(&rest[i..end]);
                i = end;
            } else {
                // Lifetime or loop/block label (`'a`, `'outer:`), never a string quote.
                out.push('\'');
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'`' || b == b'\'' {
            quote = Some(b);
            out.push(char::from(b));
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            // Only scan a bounded window (<= 64-byte body + `*/`), aborting
            // immediately on any nested `/*` (which `safe_inline_block_comment_body`
            // rejects anyway) so adversarial floods of `/*` / `/*(` run in strict
            // low-constant O(n) time.
            let search_start = i + 2;
            let search_end = (search_start + 66).min(bytes.len());
            let mut close_pos = None;
            let mut k = search_start;
            while k + 1 < search_end {
                if bytes[k] == b'*' && bytes[k + 1] == b'/' {
                    close_pos = Some(k);
                    break;
                }
                if bytes[k] == b'/' && bytes[k + 1] == b'*' {
                    break;
                }
                k += 1;
            }
            if let Some(body_end) = close_pos
                && rest.is_char_boundary(body_end)
                && safe_inline_block_comment_body(&rest[search_start..body_end])
            {
                let next_i = body_end + 2;
                let prev_ident = out.as_bytes().last().copied().is_some_and(is_ident_byte);
                let next_ident = bytes.get(next_i).copied().is_some_and(is_ident_byte);
                if prev_ident && next_ident {
                    out.push(' ');
                }
                i = next_i;
                continue;
            }
            out.push_str("/*");
            i += 2;
            continue;
        }
        if b == b'/'
            && let Some(end) = skip_js_regex_literal(rest, i, &out)
        {
            out.push_str(&rest[i..end]);
            i = end;
            continue;
        }
        if b.is_ascii() {
            out.push(char::from(b));
            i += 1;
        } else {
            let ch = rest[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Rule 1: BiDi / Unicode Tag Trojan Source
// ---------------------------------------------------------------------------

fn is_bidi_or_tag(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn check_bidi_trojan(path: &str, line_no: usize, line: &str) -> Option<SecurityHit> {
    if line.is_ascii() {
        return None;
    }
    let mut first: Option<char> = None;
    let mut count = 0usize;
    for ch in line.chars() {
        if is_bidi_or_tag(ch) {
            if first.is_none() {
                first = Some(ch);
            }
            count += 1;
        }
    }
    let ch = first?;
    let extra = if count > 1 {
        format!(" (+{} more)", count - 1)
    } else {
        String::new()
    };
    let detail = format!(
        "line {line_no}: contains hidden Unicode BiDi/tag control character U+{:04X}{extra}",
        u32::from(ch)
    );
    Some(hit_from_rule(&BUILTIN_RULES[0], path, line_no, detail))
}

// ---------------------------------------------------------------------------
// Rule 2: TLS verification disabled
// ---------------------------------------------------------------------------

fn check_tls_disabled(
    path: &str,
    line_no: usize,
    lower: &str,
    is_python: bool,
) -> Option<SecurityHit> {
    if !lower.contains("false")
        && !lower.contains("true")
        && !lower.contains('0')
        && !lower.contains('1')
        && !lower.contains("none")
        && !lower.contains("unverified")
    {
        return None;
    }
    let reason = if lower.contains("danger_accept_invalid_")
        && has_call_with_bool_arg(lower, "danger_accept_invalid_certs", "true")
    {
        Some("danger_accept_invalid_certs(true)")
    } else if lower.contains("danger_accept_invalid_")
        && has_call_with_bool_arg(lower, "danger_accept_invalid_hostnames", "true")
    {
        Some("danger_accept_invalid_hostnames(true)")
    } else if lower.contains("skip")
        && (has_key_value_bool(lower, "insecureskipverify", "true")
            || has_key_value_bool(lower, "insecure_skip_verify", "true"))
    {
        Some("InsecureSkipVerify: true")
    } else if has_key_value_bool(lower, "rejectunauthorized", "false") {
        Some("rejectUnauthorized: false")
    } else if has_node_tls_reject_zero(lower) {
        Some("NODE_TLS_REJECT_UNAUTHORIZED=0")
    } else if has_verify_false(lower, is_python) {
        Some("verify=False")
    } else if has_ssl_cert_none(lower, is_python) {
        Some("ssl.CERT_NONE")
    } else if lower.contains("_create_unverified_context") {
        Some("ssl._create_unverified_context()")
    } else if (has_key_value_bool(lower, "check_hostname", "false")
        || has_key_value_bool(lower, "ssl", "false"))
        && (is_python || has_http_tls_cue(lower))
    {
        Some("TLS verification disabled (check_hostname/ssl=False)")
    } else if lower.contains("git_ssl_no_verify")
        && (has_env_key_value(lower, "git_ssl_no_verify", "true")
            || has_env_key_value(lower, "git_ssl_no_verify", "1"))
    {
        Some("GIT_SSL_NO_VERIFY=true")
    } else if lower.contains("curlopt_ssl_") && has_curlopt_verifypeer_disabled(lower) {
        Some("CURLOPT_SSL_VERIFYPEER/VERIFYHOST disabled")
    } else {
        None
    }?;
    let detail = format!("line {line_no}: disables TLS verification via `{reason}`");
    Some(hit_from_rule(&BUILTIN_RULES[1], path, line_no, detail))
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn word_start_ok(haystack: &[u8], pos: usize) -> bool {
    pos == 0 || !is_ident_byte(haystack[pos - 1])
}

fn word_end_ok(haystack: &[u8], end: usize) -> bool {
    end >= haystack.len() || !is_ident_byte(haystack[end])
}

/// Finds `fn_name` followed by optional whitespace, `(`, optional whitespace,
/// `expected_arg` at word boundary.
fn has_call_with_bool_arg(lower: &str, fn_name: &str, expected_arg: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut start = 0;
    while let Some(rel) = lower[start..].find(fn_name) {
        let pos = start + rel;
        let after = pos + fn_name.len();
        if word_start_ok(bytes, pos) && word_end_ok(bytes, after) {
            let rest = lower[after..].trim_start();
            if let Some(inside) = rest.strip_prefix('(') {
                let arg = inside.trim_start();
                if let Some(tail) = arg.strip_prefix(expected_arg)
                    && tail.as_bytes().first().is_none_or(|b| !is_ident_byte(*b))
                {
                    return true;
                }
            }
        }
        start = after;
    }
    false
}

/// Finds `key` (optionally quoted / subscripted), whitespace, `:` / `=>` / `=` (not `==`), whitespace, `val` (word boundary).
fn has_key_value_bool(lower: &str, key: &str, val: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut start = 0;
    while let Some(rel) = lower[start..].find(key) {
        let pos = start + rel;
        let after = pos + key.len();
        if word_start_ok(bytes, pos) && word_end_ok(bytes, after) {
            let mut rest = &lower[after..];
            rest = rest.trim_start_matches(['"', '\'', ']']).trim_start();
            let after_sep = if let Some(r) = rest.strip_prefix(':') {
                Some(r)
            } else if let Some(r) = rest.strip_prefix("=>") {
                Some(r)
            } else if let Some(r) = rest.strip_prefix('=') {
                (!r.starts_with('=')).then_some(r)
            } else {
                None
            };
            if let Some(rhs) = after_sep {
                let rhs = rhs.trim_start();
                let rhs = rhs
                    .strip_prefix('"')
                    .or_else(|| rhs.strip_prefix('\''))
                    .or_else(|| rhs.strip_prefix('`'))
                    .unwrap_or(rhs);
                if let Some(tail) = rhs.strip_prefix(val)
                    && tail.as_bytes().first().is_none_or(|b| !is_ident_byte(*b))
                {
                    return true;
                }
            }
        }
        start = after;
    }
    false
}

/// Like [`has_key_value_bool`] for environment variables (`set_var("KEY", "val")`,
/// `env["KEY"] = "val"`, `KEY: "val"`, `KEY=val`), also accepting `,` as separator.
fn has_env_key_value(lower: &str, key: &str, val: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut start = 0;
    while let Some(rel) = lower[start..].find(key) {
        let pos = start + rel;
        let after = pos + key.len();
        if word_start_ok(bytes, pos) && word_end_ok(bytes, after) {
            let rest = lower[after..]
                .trim_start_matches(['"', '\'', ']'])
                .trim_start();
            let after_sep = rest
                .strip_prefix(':')
                .or_else(|| rest.strip_prefix(','))
                .or_else(|| rest.strip_prefix("=>"))
                .or_else(|| rest.strip_prefix('=').filter(|r| !r.starts_with('=')));
            if let Some(rhs) = after_sep {
                let rhs = rhs.trim_start();
                let rhs = rhs
                    .strip_prefix('"')
                    .or_else(|| rhs.strip_prefix('\''))
                    .or_else(|| rhs.strip_prefix('`'))
                    .unwrap_or(rhs);
                if let Some(tail) = rhs.strip_prefix(val)
                    && tail.as_bytes().first().is_none_or(|b| !is_ident_byte(*b))
                {
                    return true;
                }
            }
        }
        start = after;
    }
    false
}

/// Matches `NODE_TLS_REJECT_UNAUTHORIZED` set to `"0"`, `'0'`, or `0`.
fn has_node_tls_reject_zero(lower: &str) -> bool {
    const KEY: &str = "node_tls_reject_unauthorized";
    let bytes = lower.as_bytes();
    let mut start = 0;
    while let Some(rel) = lower[start..].find(KEY) {
        let pos = start + rel;
        let after = pos + KEY.len();
        if word_start_ok(bytes, pos) && word_end_ok(bytes, after) {
            let mut rest = &lower[after..];
            rest = rest.trim_start_matches(['"', '\'', ']']).trim_start();
            let after_sep = if let Some(r) = rest.strip_prefix(':') {
                Some(r)
            } else if let Some(r) = rest.strip_prefix(',') {
                Some(r)
            } else if let Some(r) = rest.strip_prefix('=') {
                (!r.starts_with('=')).then_some(r)
            } else {
                None
            };
            if let Some(rhs) = after_sep {
                let rhs = rhs.trim_start();
                if starts_with_zero_literal(rhs) {
                    return true;
                }
            }
        }
        start = after;
    }
    false
}

fn starts_with_zero_literal(s: &str) -> bool {
    if s.starts_with("\"0\"") || s.starts_with("'0'") || s.starts_with("`0`") {
        return true;
    }
    if let Some(tail) = s.strip_prefix('0') {
        return tail.as_bytes().first().is_none_or(|b| !is_ident_byte(*b));
    }
    false
}

/// Matches `verify=False` / `verify = False` / `verify=false` (assignment/kwarg,
/// not `==`), restricted to Python files OR lines with an HTTP/TLS client cue
/// so `let verify = false;` / `const verify = false;` in Rust/JS/TS never
/// false-positives.
fn has_verify_false(lower: &str, is_python: bool) -> bool {
    if !is_python && !has_http_tls_cue(lower) {
        return false;
    }
    let bytes = lower.as_bytes();
    let mut start = 0;
    while let Some(rel) = lower[start..].find("verify") {
        let pos = start + rel;
        let after = pos + "verify".len();
        if word_start_ok(bytes, pos) && word_end_ok(bytes, after) {
            let rest = lower[after..].trim_start();
            if let Some(after_eq) = rest.strip_prefix('=')
                && !after_eq.starts_with('=')
            {
                let rhs = after_eq.trim_start();
                if starts_with_zero_literal(rhs)
                    || rhs
                        .strip_prefix("false")
                        .is_some_and(|t| t.as_bytes().first().is_none_or(|b| !is_ident_byte(*b)))
                {
                    return true;
                }
            }
        }
        start = after;
    }
    false
}

fn has_ssl_cert_none(lower: &str, is_python: bool) -> bool {
    if !contains_word(lower, "cert_none") {
        return false;
    }
    (is_python || has_http_tls_cue(lower))
        && (lower.contains("ssl.") || lower.contains("verify_mode"))
}

fn has_http_tls_cue(lower: &str) -> bool {
    [
        "requests.",
        "httpx.",
        "urllib",
        "session.",
        "client.",
        "ssl",
        "tls",
    ]
    .iter()
    .any(|cue| lower.contains(cue))
}

/// Matches `CURLOPT_SSL_VERIFYPEER` or `CURLOPT_SSL_VERIFYHOST` set to `0`, `0L`, `false`, `"0"`, `'0'`, `"false"`, `'false'`.
fn has_curlopt_verifypeer_disabled(lower: &str) -> bool {
    for key in ["curlopt_ssl_verifypeer", "curlopt_ssl_verifyhost"] {
        let bytes = lower.as_bytes();
        let mut start = 0;
        while let Some(rel) = lower[start..].find(key) {
            let pos = start + rel;
            let after = pos + key.len();
            if word_start_ok(bytes, pos) && word_end_ok(bytes, after) {
                let rest = lower[after..].trim_start();
                let after_sep = rest
                    .strip_prefix(',')
                    .or_else(|| rest.strip_prefix("=>"))
                    .or_else(|| rest.strip_prefix(':'))
                    .or_else(|| rest.strip_prefix('=').filter(|r| !r.starts_with('=')));
                if let Some(rhs) = after_sep {
                    let rhs = rhs.trim_start();
                    if starts_with_zero_literal(rhs)
                        || rhs.strip_prefix("0l").is_some_and(|t| {
                            t.as_bytes().first().is_none_or(|b| !is_ident_byte(*b))
                        })
                    {
                        return true;
                    }
                    let unquoted = rhs
                        .strip_prefix('"')
                        .or_else(|| rhs.strip_prefix('\''))
                        .unwrap_or(rhs);
                    if let Some(tail) = unquoted.strip_prefix("false")
                        && tail.as_bytes().first().is_none_or(|b| !is_ident_byte(*b))
                    {
                        return true;
                    }
                }
            }
            start = after;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Rule 3: Dynamic SQL interpolation / concatenation (single + multi-line)
// ---------------------------------------------------------------------------

fn check_sql_injection(
    path: &str,
    line_no: usize,
    code: &str,
    lower: &str,
    is_rust: bool,
) -> Option<SecurityHit> {
    if !contains_sql_statement(code, lower) {
        return None;
    }
    let mechanism = if has_rust_format_interpolation(code)
        && (rust_builds_string_outside_literals(code) || !format_interpolates_only_consts(code))
    {
        Some("Rust `format!` interpolation")
    } else if !is_rust && has_js_template_interpolation(code) {
        Some("JS/TS template literal `${...}` interpolation")
    } else if has_python_fstring_interpolation(code) {
        Some("Python f-string interpolation")
    } else if has_python_dot_format_interpolation(code) {
        Some("Python `.format(...)` interpolation")
    } else if has_python_percent_interpolation(code) {
        Some("Python `%` string formatting")
    } else if has_go_sprintf_interpolation(code) {
        Some("Go `fmt.Sprintf` formatting")
    } else if has_untrusted_concat(code, lower, is_rust) {
        Some("direct string concatenation")
    } else {
        None
    }?;
    let detail = format!(
        "line {line_no}: dynamic SQL query built with {mechanism}; use parameterized bindings instead"
    );
    Some(hit_from_rule(&BUILTIN_RULES[2], path, line_no, detail))
}

#[derive(Debug, Default)]
struct SqlTemplateTracker {
    window: usize,
    sql_state: SqlState,
    saw_interp: bool,
    any_added: bool,
    emitted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum SqlState {
    #[default]
    None,
    SelectPending,
    UpdatePending,
    InsertPending,
    DeletePending,
    Ready,
}

impl SqlTemplateTracker {
    fn is_idle(&self) -> bool {
        self.window == 0
    }

    fn reset(&mut self) {
        *self = Self::default();
    }

    fn observe(
        &mut self,
        path: &str,
        line_no: usize,
        code: &str,
        lower: &str,
        is_added: bool,
    ) -> Option<SecurityHit> {
        let backticks = count_unescaped_backticks(code);
        let opens_multiline = self.window == 0 && backticks % 2 == 1;
        let closes_multiline = self.window > 0 && backticks % 2 == 1;

        if opens_multiline {
            self.window = SQL_TEMPLATE_WINDOW;
            self.sql_state = SqlState::None;
            self.saw_interp = false;
            self.any_added = is_added;
            self.emitted = false;
        } else if self.window == 0 {
            return None;
        } else {
            self.any_added |= is_added;
        }

        // Inspect template text on this line.
        let lower_trim_end = lower.trim_end();
        if contains_two_word_sql(lower, "insert", "into")
            || contains_two_word_sql(lower, "delete", "from")
        {
            self.sql_state = SqlState::Ready;
        } else if self.sql_state == SqlState::None {
            if contains_keyword_space(lower, "select")
                || ends_with_keyword(lower_trim_end, "select")
            {
                self.sql_state = SqlState::SelectPending;
            } else if contains_keyword_space(lower, "update")
                || ends_with_keyword(lower_trim_end, "update")
            {
                self.sql_state = SqlState::UpdatePending;
            } else if contains_keyword_space(lower, "insert")
                || ends_with_keyword(lower_trim_end, "insert")
            {
                self.sql_state = SqlState::InsertPending;
            } else if contains_keyword_space(lower, "delete")
                || ends_with_keyword(lower_trim_end, "delete")
            {
                self.sql_state = SqlState::DeletePending;
            }
        }

        match self.sql_state {
            SqlState::SelectPending => {
                if contains_word(lower, "from")
                    || contains_word(lower, "where")
                    || lower.contains("select *")
                    || lower.contains("select distinct")
                {
                    self.sql_state = SqlState::Ready;
                }
            }
            SqlState::UpdatePending => {
                if contains_word(lower, "set") || contains_word(lower, "where") {
                    self.sql_state = SqlState::Ready;
                }
            }
            SqlState::InsertPending => {
                if contains_word(lower, "into") {
                    self.sql_state = SqlState::Ready;
                }
            }
            SqlState::DeletePending => {
                if contains_word(lower, "from") {
                    self.sql_state = SqlState::Ready;
                }
            }
            SqlState::None | SqlState::Ready => {}
        }

        if code.contains("${") {
            self.saw_interp = true;
        }

        let hit = if !self.emitted
            && self.sql_state == SqlState::Ready
            && self.saw_interp
            && self.any_added
        {
            self.emitted = true;
            let detail = format!(
                "line {line_no}: dynamic SQL query built with multi-line template literal `${{...}}` interpolation; use parameterized bindings instead"
            );
            Some(hit_from_rule(&BUILTIN_RULES[2], path, line_no, detail))
        } else {
            None
        };

        if closes_multiline {
            self.reset();
        } else if self.window > 0 {
            self.window -= 1;
            if self.window == 0 {
                self.reset();
            }
        }

        hit
    }
}

fn count_unescaped_backticks(code: &str) -> usize {
    if !code.contains('`') {
        return 0;
    }
    let bytes = code.as_bytes();
    let mut count = 0usize;
    let mut i = 0;
    let mut in_other_quote: Option<u8> = None;
    let mut in_backtick = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && (in_other_quote.is_some() || in_backtick) && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if let Some(q) = in_other_quote {
            if b == q {
                in_other_quote = None;
            }
        } else if in_backtick {
            if b == b'`' {
                in_backtick = false;
                count += 1;
            }
        } else if b == b'`' {
            in_backtick = true;
            count += 1;
        } else if b == b'"' || b == b'\'' {
            in_other_quote = Some(b);
        }
        i += 1;
    }
    count
}

fn has_sql_api_cue(lower: &str) -> bool {
    [
        "query", "execute", "exec(", "sql", "stmt", "prepare", "cursor", "cur.", "conn.", "db.",
        "pool.",
    ]
    .iter()
    .any(|cue| lower.contains(cue))
}

fn contains_sql_statement(code: &str, lower: &str) -> bool {
    if lower.contains("into")
        && (contains_two_word_sql(lower, "insert", "into")
            || contains_two_word_sql(lower, "replace", "into")
            || contains_two_word_sql(lower, "merge", "into"))
    {
        return true;
    }
    if lower.contains("from") && contains_two_word_sql(lower, "delete", "from") {
        return true;
    }
    if lower.contains("table")
        && (contains_two_word_sql(lower, "drop", "table")
            || contains_two_word_sql(lower, "alter", "table")
            || contains_two_word_sql(lower, "truncate", "table"))
    {
        return true;
    }

    if contains_keyword_space(lower, "select") {
        let has_sql_clause = contains_word(lower, "from")
            || lower.contains("select *")
            || lower.contains("select distinct ")
            || contains_word(lower, "where")
            || (contains_keyword_space(code, "SELECT") && has_sql_api_cue(lower));
        if has_sql_clause {
            return true;
        }
    }
    if contains_keyword_space(lower, "update") {
        let has_sql_clause = contains_word(lower, "set")
            || contains_word(lower, "where")
            || (contains_keyword_space(code, "UPDATE") && has_sql_api_cue(lower));
        if has_sql_clause {
            return true;
        }
    }
    false
}

fn is_inline_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\x0b' | b'\x0c')
}

fn is_sql_after_kw(b: u8) -> bool {
    is_inline_ws(b) || matches!(b, b'*' | b'(' | b'"' | b'\'' | b'`')
}

/// Checks whether `rest` begins with a valid SQL delimiter after a keyword:
/// inline whitespace, compact SQL punctuation, escaped whitespace (`\n`/`\r`/`\t`)
/// inside a string literal, or a SQL block comment (`/*`).
fn sql_after_kw_ok(rest: &str) -> bool {
    let bytes = rest.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if is_sql_after_kw(first) {
        return true;
    }
    if first == b'\\' && matches!(bytes.get(1), Some(b'n' | b'r' | b't')) {
        return true;
    }
    first == b'/' && bytes.get(1) == Some(&b'*')
}

/// Skips one or more SQL keyword separators (inline whitespace, escaped
/// `\n`/`\r`/`\t` inside string literals, or `/* ... */` SQL comments).
fn skip_sql_sep(mut rest: &str) -> Option<&str> {
    let mut consumed = false;
    loop {
        let trimmed = rest.trim_start_matches([' ', '\t', '\x0b', '\x0c']);
        if trimmed.len() != rest.len() {
            consumed = true;
            rest = trimmed;
            continue;
        }
        let bytes = rest.as_bytes();
        if bytes.first() == Some(&b'\\') && matches!(bytes.get(1), Some(b'n' | b'r' | b't')) {
            consumed = true;
            rest = &rest[2..];
            continue;
        }
        if let Some(after_open) = rest.strip_prefix("/*")
            && let Some(end) = after_open.find("*/")
        {
            consumed = true;
            rest = &after_open[end + 2..];
            continue;
        }
        break;
    }
    consumed.then_some(rest)
}

/// Matches `first` followed by one or more SQL separators (spaces/tabs, `\n`/`\r`/`\t`
/// escapes, or `/* ... */` comments), then `second` at a word boundary followed by
/// a valid SQL delimiter or end of string.
fn contains_two_word_sql(haystack: &str, first: &str, second: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(first) {
        let pos = start + rel;
        let end = pos + first.len();
        if word_start_ok(bytes, pos)
            && let Some(rest) = skip_sql_sep(&haystack[end..])
            && let Some(after_second) = rest.strip_prefix(second)
            && (after_second.is_empty() || sql_after_kw_ok(after_second))
        {
            return true;
        }
        start = end;
    }
    false
}

/// Checks whether `kw` appears at a word boundary followed by inline ASCII
/// whitespace, compact SQL syntax (`SELECT*FROM`, `SELECT(id)FROM`), escaped
/// `\n`/`\r`/`\t`, or a SQL comment `/*`.
fn contains_keyword_space(haystack: &str, kw: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(kw) {
        let pos = start + rel;
        let end = pos + kw.len();
        if word_start_ok(bytes, pos) && sql_after_kw_ok(&haystack[end..]) {
            return true;
        }
        start = end;
    }
    false
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(word) {
        let pos = start + rel;
        let end = pos + word.len();
        if word_start_ok(bytes, pos) && word_end_ok(bytes, end) {
            return true;
        }
        start = end;
    }
    false
}

fn has_rust_format_interpolation(code: &str) -> bool {
    let Some(last_close) = code.rfind('}') else {
        return false;
    };
    let Some(last_open_before_close) = code[..last_close].rfind('{') else {
        return false;
    };
    let bytes = code.as_bytes();
    for macro_name in ["format!", "format_args!"] {
        let mut start = 0;
        while let Some(rel) = code[start..].find(macro_name) {
            let pos = start + rel;
            let after = pos + macro_name.len();
            if after > last_open_before_close {
                break;
            }
            if word_start_ok(bytes, pos) {
                let rest = code[after..].trim_start();
                if matches!(rest.as_bytes().first(), Some(b'(' | b'[' | b'{')) {
                    let rest_offset = code.len() - rest.len();
                    if rest_offset <= last_open_before_close {
                        return true;
                    }
                }
            }
            start = after;
        }
    }
    false
}

fn has_js_template_interpolation(code: &str) -> bool {
    code.contains('`') && code.contains("${")
}

/// Detects Python f-string openers (`f"`, `f'`, `rf"`, `fr"`, `F"`, `F'`) at a
/// non-identifier boundary combined with `{...}` interpolation.
fn has_python_fstring_interpolation(code: &str) -> bool {
    if !code.contains('{') || !code.contains('}') {
        return false;
    }
    let bytes = code.as_bytes();
    for i in 0..bytes.len() {
        let b = bytes[i];
        if b != b'"' && b != b'\'' {
            continue;
        }
        if i == 0 {
            continue;
        }
        let prev = bytes[i - 1].to_ascii_lowercase();
        if prev == b'f' && (i == 1 || !is_ident_byte(bytes[i - 2])) {
            return true;
        }
        if i >= 2 {
            let p2 = bytes[i - 2].to_ascii_lowercase();
            let is_rf_or_fr = (p2 == b'r' && prev == b'f') || (p2 == b'f' && prev == b'r');
            if is_rf_or_fr && (i == 2 || !is_ident_byte(bytes[i - 3])) {
                return true;
            }
        }
    }
    false
}

fn has_python_dot_format_interpolation(code: &str) -> bool {
    code.contains(".format(") && code.contains('{') && code.contains('}')
}

/// Detects Python `"SELECT ... %s" % val`, `'...' % (a,)`, and parenthesized
/// `("SELECT ... %s" " WHERE ...") % val` interpolation while never matching
/// safe DB-API parameterized `cur.execute("SELECT ... %s", (val,))` or
/// `cur.execute("SELECT %s", (foo() % 2))`.
fn has_python_percent_interpolation(code: &str) -> bool {
    if !contains_percent_specifier(code) {
        return false;
    }
    let bytes = code.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    let mut last_was_string = false;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
                last_was_string = true;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'%' && last_was_string && !matches!(bytes.get(i + 1), Some(b'=' | b'%')) {
            return true;
        }
        if !b.is_ascii_whitespace() && b != b')' {
            last_was_string = false;
        }
        i += 1;
    }
    false
}

fn contains_percent_specifier(code: &str) -> bool {
    if !code.contains('%') {
        return false;
    }
    let bytes = code.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i] == b'%' {
            let next = bytes[i + 1];
            if matches!(
                next,
                b's' | b'd' | b'i' | b'r' | b'f' | b'v' | b'q' | b'x' | b'X' | b'(' | b'+' | b'#'
            ) {
                return true;
            }
        }
    }
    false
}

fn has_go_sprintf_interpolation(code: &str) -> bool {
    if !contains_percent_specifier(code) {
        return false;
    }
    let mut start = 0;
    while let Some(rel) = code[start..].find("fmt.Sprintf") {
        let pos = start + rel;
        let after = pos + "fmt.Sprintf".len();
        if word_start_ok(code.as_bytes(), pos) && code[after..].trim_start().starts_with('(') {
            return true;
        }
        start = after;
    }
    false
}

/// Detects direct string concatenation outside quoted literals:
/// `+ req.` / `+ request.` / `+ user...` / `+ input...` / `+ params...` /
/// `+ body...` / `+ query...` / `+ id` / `+ email` / `+ name`.
fn has_untrusted_concat(code: &str, lower: &str, is_rust: bool) -> bool {
    if !code.contains('+') {
        return false;
    }
    let bytes = code.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if is_rust
            && matches!(b, b'r' | b'b' | b'c')
            && let Some(end) = skip_rust_raw_string(code, i)
        {
            i = end;
            continue;
        }
        if is_rust && b == b'\'' {
            if let Some(end) = skip_rust_char_literal(code, i) {
                i = end;
            } else {
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'`' || b == b'\'' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'+' {
            if bytes.get(i + 1) == Some(&b'+') {
                i += 2;
                continue;
            }
            let rhs = lower[i + 1..]
                .trim_start()
                .trim_start_matches('&')
                .trim_start();
            if rhs_is_untrusted_ident(rhs) {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn rhs_is_untrusted_ident(rhs: &str) -> bool {
    if rhs.starts_with("req.")
        || rhs.starts_with("request.")
        || rhs.starts_with("body.")
        || rhs.starts_with("query.")
        || rhs.starts_with("user")
        || rhs.starts_with("input")
        || rhs.starts_with("params")
    {
        return true;
    }
    for kw in ["id", "email", "name", "query", "body"] {
        if let Some(tail) = rhs.strip_prefix(kw) {
            let next = tail.as_bytes().first().copied();
            if next.is_none_or(|b| !b.is_ascii_alphanumeric()) {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Rule 4: Dynamic shell injection (Block) & eval / new Function (Warn)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum RustDashC {
    #[default]
    None,
    ArgChain,
    ArgsArray,
}

#[derive(Debug, Default)]
struct RustShellTracker {
    shell_window: usize,
    shell_added: bool,
    dash_c: RustDashC,
    dash_c_added: bool,
    /// The `-c` script so far is a constant on a line that did not end the
    /// argument: a method chain on the next lines can still change it.
    const_pending: bool,
}

impl RustShellTracker {
    fn is_idle(&self) -> bool {
        self.shell_window == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShellCallKind {
    PythonSubprocess,
    JsSpawn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ArgState {
    #[default]
    Pending,
    Static,
    Dynamic,
}

#[derive(Debug, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "tracks orthogonal multi-line Python import and call-site flags"
)]
struct ShellCallTracker {
    /// Function names imported via `from subprocess import ...` in this file.
    imported_fns: Vec<String>,
    /// Module aliases imported via `import subprocess as <alias>` in this file.
    imported_modules: Vec<String>,
    /// True while inside a multi-line `from subprocess import (\n ...\n)`.
    in_subproc_import: bool,
    window: usize,
    paren_depth: usize,
    kind: Option<ShellCallKind>,
    arg_state: ArgState,
    has_shell_true: bool,
    any_added: bool,
    emitted: bool,
}

impl ShellCallTracker {
    fn is_idle(&self) -> bool {
        self.window == 0 && !self.in_subproc_import
    }

    fn reset_call(&mut self) {
        self.window = 0;
        self.paren_depth = 0;
        self.kind = None;
        self.arg_state = ArgState::Pending;
        self.has_shell_true = false;
        self.any_added = false;
        self.emitted = false;
    }

    fn parse_subproc_import_clause(&mut self, clause: &str) {
        const MAX_SUBPROCESS_IMPORTS: usize = 32;
        const MAX_IMPORT_ALIAS_LEN: usize = 128;
        for item in clause.split(',') {
            if self.imported_fns.len() >= MAX_SUBPROCESS_IMPORTS {
                break;
            }
            let item = item.trim().trim_matches(['(', ')']).trim();
            if item.is_empty() {
                continue;
            }
            let (orig, alias) = item
                .split_once(" as ")
                .map_or((item, item), |(o, a)| (o.trim(), a.trim()));
            if matches!(
                orig,
                "run" | "Popen" | "call" | "check_call" | "check_output"
            ) && !alias.is_empty()
                && alias.len() <= MAX_IMPORT_ALIAS_LEN
                && alias.bytes().all(is_ident_byte)
                && !self.imported_fns.iter().any(|f| f == alias)
            {
                self.imported_fns.push(alias.to_owned());
            }
        }
    }

    fn record_subprocess_imports(&mut self, code: &str) {
        const MAX_SUBPROCESS_IMPORTS: usize = 32;
        const MAX_IMPORT_ALIAS_LEN: usize = 128;

        if self.in_subproc_import {
            let clause = code.split('#').next().unwrap_or(code);
            self.parse_subproc_import_clause(clause);
            if clause.contains(')') {
                self.in_subproc_import = false;
            }
            return;
        }

        // `import subprocess as sp`, `import os, subprocess as sp`, or
        // `x = "subprocess"; import subprocess as sp` (scan all occurrences).
        if self.imported_modules.len() < MAX_SUBPROCESS_IMPORTS && code.contains("import") {
            let mut search_from = 0;
            while self.imported_modules.len() < MAX_SUBPROCESS_IMPORTS
                && let Some(rel) = code[search_from..].find("subprocess")
            {
                let pos = search_from + rel;
                let after = pos + "subprocess".len();
                search_from = after;
                if !word_start_ok(code.as_bytes(), pos) || !word_end_ok(code.as_bytes(), after) {
                    continue;
                }
                let stmt_prefix = code[..pos].rsplit(';').next().unwrap_or(&code[..pos]);
                if !stmt_prefix.contains("import") || stmt_prefix.contains("from subprocess") {
                    continue;
                }
                let rest = &code[after..];
                let clause = rest.split([';', '#']).next().unwrap_or(rest).trim_start();
                if let Some(after_as) = clause.strip_prefix("as ") {
                    let alias = after_as
                        .split([',', ';', ' ', '\t'])
                        .next()
                        .unwrap_or("")
                        .trim();
                    if !alias.is_empty()
                        && alias != "subprocess"
                        && alias.len() <= MAX_IMPORT_ALIAS_LEN
                        && alias.bytes().all(is_ident_byte)
                        && !self.imported_modules.iter().any(|m| m == alias)
                    {
                        self.imported_modules.push(alias.to_owned());
                    }
                }
            }
        }

        if self.imported_fns.len() >= MAX_SUBPROCESS_IMPORTS {
            return;
        }
        let mut from_search = 0;
        while self.imported_fns.len() < MAX_SUBPROCESS_IMPORTS
            && let Some(rel) = code[from_search..].find("from subprocess import")
        {
            let pos = from_search + rel;
            let after = pos + "from subprocess import".len();
            from_search = after;
            if !word_start_ok(code.as_bytes(), pos) {
                continue;
            }
            let rest = &code[after..];
            let clause = rest.split([';', '#']).next().unwrap_or(rest);
            self.parse_subproc_import_clause(clause);
            if clause.contains('(') && !clause.contains(')') {
                self.in_subproc_import = true;
            }
        }
    }

    fn observe(
        &mut self,
        code: &str,
        lower: &str,
        is_added: bool,
        eval_lang: EvalLang,
    ) -> Option<&'static str> {
        if eval_lang == EvalLang::Python {
            self.record_subprocess_imports(code);
        }

        // If continuing a multi-line call from an earlier line, inspect this line
        // up to the matching closing `)` (if any).
        if self.window > 0 {
            let (segment, remaining_depth) = scan_paren_segment(code, self.paren_depth);
            let seg_lower = &lower[..segment.len()];
            self.any_added |= is_added;
            self.paren_depth = remaining_depth;
            if let Some(hit) = self.inspect_segment(segment, seg_lower) {
                if remaining_depth == 0 {
                    self.reset_call();
                }
                return Some(hit);
            }
            if remaining_depth == 0 {
                self.reset_call();
                // Check if another call opens later on this same line after `)`.
                let tail_start = (segment.len() + 1).min(code.len());
                if tail_start < code.len() {
                    return self.scan_new_calls_on_line(
                        &code[tail_start..],
                        &lower[tail_start..],
                        is_added,
                        eval_lang,
                    );
                }
                return None;
            }
            self.window = self.window.saturating_sub(1);
            if self.window == 0 {
                self.reset_call();
            }
            return None;
        }

        self.scan_new_calls_on_line(code, lower, is_added, eval_lang)
    }

    fn scan_new_calls_on_line(
        &mut self,
        code: &str,
        lower: &str,
        is_added: bool,
        eval_lang: EvalLang,
    ) -> Option<&'static str> {
        const MAX_CALLS_PER_LINE: usize = 64;
        let mut cursors =
            build_shell_call_cursors(code, &self.imported_fns, &self.imported_modules, eval_lang);
        let mut offset = 0;
        let mut inspected = 0usize;
        while offset < code.len() && inspected < MAX_CALLS_PER_LINE {
            inspected += 1;
            let Some((kind, after_abs)) = next_shell_call(
                code,
                offset,
                &self.imported_fns,
                &self.imported_modules,
                &mut cursors,
            ) else {
                break;
            };
            let after_paren = &code[after_abs..];
            let (segment, remaining_depth) = scan_paren_segment(after_paren, 1);
            if segment.is_empty() && remaining_depth == 0 {
                offset = (after_abs + 1).min(code.len());
                continue;
            }
            let seg_lower = &lower[after_abs..after_abs + segment.len()];

            self.window = SHELL_CALL_WINDOW;
            self.paren_depth = remaining_depth;
            self.kind = Some(kind);
            self.has_shell_true = false;
            self.arg_state = ArgState::Pending;
            self.any_added = is_added;
            self.emitted = false;

            if let Some(hit) = self.inspect_segment(segment, seg_lower) {
                if remaining_depth == 0 {
                    self.reset_call();
                }
                return Some(hit);
            }

            if remaining_depth == 0 {
                self.reset_call();
                // If `segment` contains another `(`, step to `after_abs` so a
                // nested dangerous call inside a benign outer call is still seen.
                offset = if segment.contains('(') {
                    after_abs
                } else {
                    (after_abs + segment.len() + 1).min(code.len())
                };
            } else {
                // Multi-line call remains open for subsequent lines.
                self.window = self.window.saturating_sub(1);
                return None;
            }
        }
        None
    }

    fn inspect_segment(&mut self, segment: &str, seg_lower: &str) -> Option<&'static str> {
        let kind = self.kind?;

        if kind == ShellCallKind::PythonSubprocess && self.arg_state == ArgState::Pending {
            let first_arg = first_top_level_arg(segment.trim_start(), false).trim();
            if !first_arg.is_empty() && !first_arg.starts_with(')') {
                let dynamic = has_python_fstring_interpolation(segment)
                    || has_js_template_interpolation(segment)
                    || segment.contains(".format(")
                    || has_python_percent_interpolation(segment)
                    || !is_static_quoted_literal(first_arg);
                self.arg_state = if dynamic {
                    ArgState::Dynamic
                } else {
                    ArgState::Static
                };
            }
        }

        match kind {
            ShellCallKind::PythonSubprocess => {
                let trimmed_seg = segment.trim_start();
                if has_python_fstring_interpolation(segment)
                    || segment.contains(".format(")
                    || has_python_percent_interpolation(segment)
                    || (self.arg_state == ArgState::Static
                        && (trimmed_seg.starts_with('+') || trimmed_seg.starts_with('%')))
                {
                    self.arg_state = ArgState::Dynamic;
                }
                if has_shell_true(seg_lower) {
                    self.has_shell_true = true;
                }
            }
            ShellCallKind::JsSpawn => {
                if has_key_value_bool(seg_lower, "shell", "true")
                    || has_key_value_nonempty_str(seg_lower, "shell")
                {
                    self.has_shell_true = true;
                }
            }
        }

        let triggered = match kind {
            ShellCallKind::PythonSubprocess => {
                !self.emitted
                    && self.has_shell_true
                    && self.arg_state == ArgState::Dynamic
                    && self.any_added
            }
            ShellCallKind::JsSpawn => !self.emitted && self.has_shell_true && self.any_added,
        };

        if triggered {
            self.emitted = true;
            Some(match kind {
                ShellCallKind::PythonSubprocess => {
                    "`subprocess` with `shell=True` and dynamic command"
                }
                ShellCallKind::JsSpawn => "`spawn` with `{ shell: true }`",
            })
        } else {
            None
        }
    }
}

/// Scans `text` starting at parenthesis depth `depth` (respecting quoted and
/// Python triple-quoted literals) and returns `(segment_inside_parens, remaining_depth)`.
/// When `remaining_depth == 0`, `segment_inside_parens` ends just before the
/// matching `)`.
fn scan_paren_segment(text: &str, mut depth: usize) -> (&str, usize) {
    let bytes = text.as_bytes();
    if depth == 1 && bytes.first() == Some(&b')') {
        return ("", 0);
    }
    let mut i = 0;
    let mut quote: Option<(u8, bool)> = None;
    while i < bytes.len() && depth > 0 {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if triple {
                if b == q && bytes.get(i + 1) == Some(&q) && bytes.get(i + 2) == Some(&q) {
                    quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => {
                if bytes.get(i + 1) == Some(&b) && bytes.get(i + 2) == Some(&b) {
                    quote = Some((b, true));
                    i += 3;
                    continue;
                }
                quote = Some((b, false));
            }
            b'`' => quote = Some((b, false)),
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return (&text[..i], 0);
                }
            }
            _ => {}
        }
        i += 1;
    }
    (text, depth)
}

#[derive(Clone, Copy)]
enum CallMatcher {
    SubprocessDot,
    AliasedSubprocessDot(usize),
    BarePython(usize),
    JsCall(&'static str),
}

struct CandidateCursor {
    matcher: CallMatcher,
    kind: ShellCallKind,
    /// Absolute `(call_start, after_opening_paren)` for the next match at or
    /// after `offset`, or `None` once exhausted (never re-searched once `None`).
    next: Option<(usize, usize)>,
}

fn search_matcher(
    code: &str,
    offset: usize,
    imported_fns: &[String],
    imported_modules: &[String],
    matcher: CallMatcher,
) -> Option<(usize, usize)> {
    let slice = &code[offset..];
    let rel = match matcher {
        CallMatcher::SubprocessDot => find_module_dot_span(slice, "subprocess"),
        CallMatcher::AliasedSubprocessDot(idx) => {
            find_module_dot_span(slice, imported_modules.get(idx)?.as_str())
        }
        CallMatcher::BarePython(idx) => find_bare_call_span(slice, imported_fns.get(idx)?.as_str()),
        CallMatcher::JsCall(name) => find_call_span(slice, name),
    }?;
    Some((offset + rel.0, offset + rel.1))
}

fn find_module_dot_span(code: &str, module: &str) -> Option<(usize, usize)> {
    let bytes = code.as_bytes();
    let mut start = 0;
    while let Some(rel) = code[start..].find(module) {
        let pos = start + rel;
        let after_mod = pos + module.len();
        if word_start_ok(bytes, pos) && bytes.get(after_mod) == Some(&b'.') {
            let after_dot = after_mod + 1;
            let rest = &code[after_dot..];
            let ident_len = rest.bytes().take_while(|b| is_ident_byte(*b)).count();
            if ident_len > 0 {
                let trimmed = rest[ident_len..].trim_start();
                if trimmed.starts_with('(') {
                    let paren_pos = code.len() - trimmed.len();
                    return Some((pos, paren_pos + 1));
                }
                start = after_dot + ident_len;
                continue;
            }
        }
        start = after_mod;
    }
    None
}

fn build_shell_call_cursors(
    code: &str,
    imported_fns: &[String],
    imported_modules: &[String],
    eval_lang: EvalLang,
) -> Vec<CandidateCursor> {
    if !code.contains('(') {
        return Vec::new();
    }
    let mut cursors = Vec::new();
    let mut push = |matcher: CallMatcher, kind: ShellCallKind| {
        let next = search_matcher(code, 0, imported_fns, imported_modules, matcher);
        if next.is_some() {
            cursors.push(CandidateCursor {
                matcher,
                kind,
                next,
            });
        }
    };

    if eval_lang != EvalLang::JsTs {
        push(CallMatcher::SubprocessDot, ShellCallKind::PythonSubprocess);
    }
    if eval_lang == EvalLang::Python {
        for idx in 0..imported_modules.len() {
            push(
                CallMatcher::AliasedSubprocessDot(idx),
                ShellCallKind::PythonSubprocess,
            );
        }
        for idx in 0..imported_fns.len() {
            push(
                CallMatcher::BarePython(idx),
                ShellCallKind::PythonSubprocess,
            );
        }
    }
    if eval_lang == EvalLang::JsTs {
        for fn_name in ["spawn", "spawnSync", "execFile", "execFileSync"] {
            push(CallMatcher::JsCall(fn_name), ShellCallKind::JsSpawn);
        }
    }
    cursors
}

/// Returns the earliest `(kind, abs_after_opening_paren)` at or after `offset`,
/// advancing each candidate cursor strictly monotonically in O(n) total time.
fn next_shell_call(
    code: &str,
    offset: usize,
    imported_fns: &[String],
    imported_modules: &[String],
    cursors: &mut [CandidateCursor],
) -> Option<(ShellCallKind, usize)> {
    let mut best: Option<(usize, ShellCallKind, usize)> = None;
    for cursor in cursors.iter_mut() {
        let Some((pos, after)) = cursor.next else {
            continue;
        };
        let (pos, after) = if pos < offset {
            cursor.next =
                search_matcher(code, offset, imported_fns, imported_modules, cursor.matcher);
            match cursor.next {
                Some(pair) => pair,
                None => continue,
            }
        } else {
            (pos, after)
        };
        if best.is_none_or(|(best_pos, _, _)| pos < best_pos) {
            best = Some((pos, cursor.kind, after));
        }
    }
    best.map(|(_, kind, after)| (kind, after))
}

#[allow(
    clippy::too_many_arguments,
    reason = "context-aware shell rule needs line metadata and two trackers"
)]
fn check_shell_injection(
    path: &str,
    line_no: usize,
    code: &str,
    lower: &str,
    is_added: bool,
    eval_lang: EvalLang,
    is_rust: bool,
    rust_sh: &mut RustShellTracker,
    shell_call: &mut ShellCallTracker,
) -> Option<SecurityHit> {
    // Always advance stateful trackers (even on context lines).
    let rust_hit = check_rust_command_sh_c(code, is_added, rust_sh);
    let tracked_call_hit = shell_call.observe(code, lower, is_added, eval_lang);

    if rust_hit {
        let detail = format!(
            "line {line_no}: dynamic shell command execution via `Command::new(\"sh\")` with `\"-c\"` and dynamic argument"
        );
        return Some(hit_from_rule(&BUILTIN_RULES[3], path, line_no, detail));
    }
    if let Some(reason) = tracked_call_hit {
        let detail = format!("line {line_no}: dynamic shell command execution via {reason}");
        return Some(hit_from_rule(&BUILTIN_RULES[3], path, line_no, detail));
    }

    if !is_added {
        return None;
    }

    // Single-line stateless Block checks on added lines.
    if let Some(reason) = detect_single_line_shell_injection(code, lower, is_rust) {
        let detail = format!("line {line_no}: dynamic shell command execution via {reason}");
        return Some(hit_from_rule(&BUILTIN_RULES[3], path, line_no, detail));
    }

    // Tier B (Warn): `eval(` or `new Function(` on non-test JS/TS/Py files.
    if eval_lang != EvalLang::Other
        && let Some(sink) = detect_eval_or_function(code, eval_lang)
    {
        return Some(SecurityHit {
            rule_code: BUILTIN_RULES[3].code.to_owned(),
            pattern_key: BUILTIN_RULES[3].pattern_key.to_owned(),
            severity: Severity::Warn,
            path: path.to_owned(),
            line: line_no,
            title: "Dynamic code evaluation".to_owned(),
            detail: format!(
                "line {line_no}: dynamic code evaluation via `{sink}` on non-test file"
            ),
        });
    }

    None
}

fn detect_single_line_shell_injection(
    code: &str,
    lower: &str,
    is_rust: bool,
) -> Option<&'static str> {
    let has_exec = code.contains("exec");
    let has_os = code.contains("os.");
    if !has_exec && !has_os {
        return None;
    }

    let interpolated = has_js_template_interpolation(code)
        || has_python_fstring_interpolation(code)
        || has_rust_format_interpolation(code)
        || has_python_dot_format_interpolation(code)
        || has_python_percent_interpolation(code);
    let dynamic_concat = has_untrusted_concat(code, lower, is_rust);
    if !interpolated && !dynamic_concat {
        return None;
    }

    // 1. `execSync(` with interpolation or dynamic concat.
    if has_exec && find_call_args(code, "execSync").is_some() {
        return Some("interpolated `execSync(`");
    }

    // 2. `.exec(` (excluding regex literals like `/re/.exec(...)`) with
    //    interpolation or dynamic concat.
    if has_exec && has_dot_exec(code) {
        return Some("interpolated `.exec(`");
    }

    // 3. Bare `exec(` (e.g. `import { exec } from 'child_process'`) with
    //    interpolation or dynamic concat.
    if has_exec && find_bare_call_args(code, "exec").is_some() {
        return Some("interpolated `exec(`");
    }

    // 4. `os.system(` / `os.popen(` (whitespace-tolerant) with interpolation or dynamic concat.
    if has_os && (has_os_shell_call(code, "system") || has_os_shell_call(code, "popen")) {
        return Some("interpolated `os.system(`");
    }

    None
}

fn has_os_shell_call(code: &str, method: &str) -> bool {
    let bytes = code.as_bytes();
    let mut start = 0;
    while let Some(rel) = code[start..].find("os.") {
        let pos = start + rel;
        let after = pos + "os.".len();
        if word_start_ok(bytes, pos) {
            let rest = code[after..].trim_start();
            if let Some(after_m) = rest.strip_prefix(method)
                && after_m
                    .as_bytes()
                    .first()
                    .is_none_or(|b| !is_ident_byte(*b))
                && after_m.trim_start().starts_with('(')
            {
                return true;
            }
        }
        start = after;
    }
    false
}

/// Matches `key: "<non-empty string>"` (e.g. Node `spawn(..., { shell: "/bin/sh" })`).
fn has_key_value_nonempty_str(lower: &str, key: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut start = 0;
    while let Some(rel) = lower[start..].find(key) {
        let pos = start + rel;
        let after = pos + key.len();
        if word_start_ok(bytes, pos) && word_end_ok(bytes, after) {
            let rest = lower[after..].trim_start_matches(['"', '\'']).trim_start();
            let after_sep = rest
                .strip_prefix(':')
                .or_else(|| rest.strip_prefix('=').filter(|r| !r.starts_with('=')));
            if let Some(rhs) = after_sep {
                let rhs = rhs.trim_start();
                if let Some(q) = rhs
                    .as_bytes()
                    .first()
                    .copied()
                    .filter(|&b| b == b'"' || b == b'\'')
                    && let Some(end) = rhs[1..].find(char::from(q))
                    && !rhs[1..=end].trim().is_empty()
                {
                    return true;
                }
            }
        }
        start = after;
    }
    false
}

fn find_call_span(code: &str, name: &str) -> Option<(usize, usize)> {
    let bytes = code.as_bytes();
    let mut start = 0;
    while let Some(rel) = code[start..].find(name) {
        let pos = start + rel;
        let after = pos + name.len();
        if word_start_ok(bytes, pos) && word_end_ok(bytes, after) {
            let paren_pos = if bytes.get(after) == Some(&b'(') {
                Some(after)
            } else {
                let trimmed = code[after..].trim_start();
                trimmed.starts_with('(').then(|| code.len() - trimmed.len())
            };
            if let Some(paren_pos) = paren_pos {
                if pos == start {
                    return Some((pos, paren_pos + 1));
                }
                let before = code[start..pos].trim_end();
                if !ends_with_keyword(before, "def")
                    && !ends_with_keyword(before, "function")
                    && !ends_with_keyword(before, "fn")
                {
                    return Some((pos, paren_pos + 1));
                }
            }
        }
        start = after;
    }
    None
}

fn find_call_args<'a>(code: &'a str, name: &str) -> Option<&'a str> {
    find_call_span(code, name).map(|(_, after_paren)| &code[after_paren..])
}

fn find_bare_call_span(code: &str, name: &str) -> Option<(usize, usize)> {
    let bytes = code.as_bytes();
    let mut start = 0;
    while let Some(rel) = code[start..].find(name) {
        let pos = start + rel;
        let after = pos + name.len();
        if word_start_ok(bytes, pos) && word_end_ok(bytes, after) {
            let paren_pos = if bytes.get(after) == Some(&b'(') {
                Some(after)
            } else {
                let trimmed = code[after..].trim_start();
                trimmed.starts_with('(').then(|| code.len() - trimmed.len())
            };
            if let Some(paren_pos) = paren_pos {
                if pos == start {
                    return Some((pos, paren_pos + 1));
                }
                let before = code[start..pos].trim_end();
                if !before.ends_with('.')
                    && !ends_with_keyword(before, "def")
                    && !ends_with_keyword(before, "function")
                    && !ends_with_keyword(before, "fn")
                {
                    return Some((pos, paren_pos + 1));
                }
            }
        }
        start = after;
    }
    None
}

fn find_bare_call_args<'a>(code: &'a str, name: &str) -> Option<&'a str> {
    find_bare_call_span(code, name).map(|(_, after_paren)| &code[after_paren..])
}

fn has_dot_exec(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut start = 0;
    while let Some(rel) = code[start..].find(".exec") {
        let pos = start + rel;
        let after = pos + ".exec".len();
        if word_end_ok(bytes, after) && code[after..].trim_start().starts_with('(') {
            let before = code[start..pos].trim_end();
            if !before.ends_with('/') {
                return true;
            }
        }
        start = after;
    }
    false
}

fn has_shell_true(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut start = 0;
    while let Some(rel) = lower[start..].find("shell") {
        let pos = start + rel;
        let after = pos + "shell".len();
        if word_start_ok(bytes, pos) && word_end_ok(bytes, after) {
            let rest = lower[after..].trim_start();
            if let Some(after_eq) = rest.strip_prefix('=')
                && !after_eq.starts_with('=')
            {
                let rhs = after_eq.trim_start();
                if rhs
                    .strip_prefix("true")
                    .or_else(|| rhs.strip_prefix('1'))
                    .is_some_and(|tail| tail.as_bytes().first().is_none_or(|b| !is_ident_byte(*b)))
                {
                    return true;
                }
            }
        }
        start = after;
    }
    false
}

fn first_top_level_arg(args: &str, is_rust: bool) -> &str {
    let bytes = args.as_bytes();
    let mut i = 0;
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if is_rust
            && matches!(b, b'r' | b'b' | b'c')
            && let Some(end) = skip_rust_raw_string(args, i)
        {
            i = end;
            continue;
        }
        if is_rust && b == b'\'' {
            if let Some(end) = skip_rust_char_literal(args, i) {
                i = end;
            } else {
                i += 1;
            }
            continue;
        }
        match b {
            b'"' | b'`' | b'\'' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b',' if depth == 0 => return &args[..i],
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    args
}

fn check_rust_command_sh_c(code: &str, is_added: bool, tracker: &mut RustShellTracker) -> bool {
    let mut next_shell = find_rust_command_shell_tail_from(code, 0);
    if next_shell.is_some() {
        while let Some((tail_start, tail_all)) = next_shell {
            let following = find_rust_command_shell_tail_from(code, tail_start);
            let segment = match following {
                Some((next_start, _)) => &code[tail_start..next_start],
                None => tail_all,
            };
            tracker.shell_window = RUST_SHELL_WINDOW;
            tracker.shell_added = is_added;
            tracker.dash_c = RustDashC::None;
            tracker.dash_c_added = false;
            if eval_rust_shell_segment(segment, is_added, tracker) {
                return true;
            }
            next_shell = following;
        }
        return false;
    }

    if tracker.shell_window > 0 {
        tracker.shell_window -= 1;
        if tracker.shell_window == 0 {
            tracker.dash_c = RustDashC::None;
            tracker.shell_added = false;
            tracker.dash_c_added = false;
            return false;
        }
    } else {
        return false;
    }

    eval_rust_shell_segment(code, is_added, tracker)
}

fn eval_rust_shell_segment(inspect: &str, is_added: bool, tracker: &mut RustShellTracker) -> bool {
    if let Some(after_c) = after_shell_c_flag(inspect) {
        tracker.const_pending = false;
        let any_added = is_added || tracker.shell_added;
        if has_rust_format_interpolation(inspect) {
            return any_added;
        }
        match rust_shell_arg_is_dynamic(after_c) {
            Some(ShellArg::Dynamic) => {
                tracker.dash_c = RustDashC::None;
                return any_added;
            }
            Some(ShellArg::Static) => {
                tracker.dash_c = RustDashC::None;
                return false;
            }
            Some(ShellArg::Open) => {
                tracker.dash_c = RustDashC::ArgsArray;
                tracker.const_pending = true;
            }
            None => {
                let in_array = (inspect.contains(".args(")
                    || after_c.trim_start().starts_with(','))
                    && !after_c.contains(']');
                tracker.dash_c = if in_array {
                    RustDashC::ArgsArray
                } else {
                    RustDashC::ArgChain
                };
            }
        }
        tracker.dash_c_added = is_added;
        return false;
    }

    if tracker.dash_c != RustDashC::None {
        let any_added = is_added || tracker.shell_added || tracker.dash_c_added;
        if has_rust_format_interpolation(inspect) {
            tracker.dash_c = RustDashC::None;
            return any_added;
        }
        let single_pos = inspect.find(".arg(");
        let multi_pos = inspect.find(".args(");
        match (single_pos, multi_pos) {
            (Some(p), None) => {
                let tail = &inspect[p + ".arg(".len()..];
                if eval_rust_arg_call(tail, tracker) {
                    return any_added;
                }
            }
            (Some(p), Some(mp)) if p < mp => {
                let tail = &inspect[p + ".arg(".len()..];
                if eval_rust_arg_call(tail, tracker) {
                    return any_added;
                }
            }
            (_, Some(mp)) => {
                let tail = &inspect[mp + ".args(".len()..];
                match eval_rust_args_call(tail) {
                    Some(ShellArg::Dynamic) => {
                        tracker.dash_c = RustDashC::None;
                        return any_added;
                    }
                    Some(ShellArg::Static) => {
                        tracker.dash_c = RustDashC::None;
                    }
                    Some(ShellArg::Open) => {
                        tracker.dash_c = RustDashC::ArgsArray;
                        tracker.const_pending = true;
                    }
                    None => {
                        tracker.dash_c = RustDashC::ArgsArray;
                    }
                }
            }
            (None, None) if tracker.dash_c == RustDashC::ArgsArray => {
                if eval_rust_args_array_line(inspect.trim(), tracker) {
                    return any_added;
                }
            }
            (None, None) => {}
        }
    }

    false
}

/// One line inside a multi-line `-c` argument list: true when it makes the
/// script dynamic.
fn eval_rust_args_array_line(trimmed: &str, tracker: &mut RustShellTracker) -> bool {
    if tracker.const_pending {
        // The fixed script's expression goes on here: only a type
        // conversion keeps it fixed, and closers end it.
        let mut rest = trimmed;
        while let Some(next) = strip_benign_conversion_prefix(rest) {
            rest = next.trim_start();
        }
        if rest.is_empty() {
            return false;
        }
        tracker.const_pending = false;
        if rest.starts_with(']') {
            tracker.dash_c = RustDashC::ArgChain;
            return false;
        }
        tracker.dash_c = RustDashC::None;
        return !rest
            .bytes()
            .all(|b| matches!(b, b',' | b')' | b']' | b';' | b'?' | b' '));
    }
    if trimmed.starts_with(']') {
        tracker.dash_c = RustDashC::ArgChain;
        return false;
    }
    let item = trimmed.trim_end_matches([',', ']', ')', ';']).trim();
    if item.is_empty() || item.starts_with('.') {
        return false;
    }
    match classify_shell_arg(trimmed) {
        Some(ShellArg::Dynamic) => {
            tracker.dash_c = RustDashC::None;
            true
        }
        Some(ShellArg::Open) => {
            // `CLEANUP_TEMPLATE` alone: rustfmt puts a `.replace(..)` chain
            // on the next line.
            tracker.const_pending = true;
            false
        }
        Some(ShellArg::Static) | None => {
            tracker.dash_c = RustDashC::None;
            false
        }
    }
}

/// A `.arg(` call after the `-c` flag, `tail` the text after its `(`: true
/// when the script it passes is dynamic.
fn eval_rust_arg_call(tail: &str, tracker: &mut RustShellTracker) -> bool {
    if tail.trim().is_empty() {
        tracker.dash_c = RustDashC::ArgsArray;
        return false;
    }
    match classify_shell_arg(tail) {
        Some(ShellArg::Dynamic) => {
            tracker.dash_c = RustDashC::None;
            true
        }
        Some(ShellArg::Open) => {
            tracker.dash_c = RustDashC::ArgsArray;
            tracker.const_pending = true;
            false
        }
        Some(ShellArg::Static) | None => {
            tracker.dash_c = RustDashC::None;
            false
        }
    }
}

/// Loops over every `Command::new(...)` from `start_at` in O(n) time so an
/// earlier benign `Command::new("echo")` or safe `Command::new("sh")` cannot
/// mask a subsequent `Command::new("sh")` on the same line.
fn find_rust_command_shell_tail_from(code: &str, start_at: usize) -> Option<(usize, &str)> {
    let mut start = start_at;
    while start < code.len()
        && let Some(rel) = code[start..].find("Command::new")
    {
        let pos = start + rel;
        let after = pos + "Command::new".len();
        let rest = code[after..].trim_start();
        if let Some(inside) = rest.strip_prefix('(') {
            let arg = first_top_level_arg(inside, true);
            let trimmed = arg.trim();
            let inside_offset = code.len() - inside.len();
            let tail_start = (inside_offset + arg.len()).min(code.len());
            if matches!(
                trimmed,
                "\"sh\""
                    | "\"bash\""
                    | "\"zsh\""
                    | "\"dash\""
                    | "\"/bin/sh\""
                    | "\"/bin/bash\""
                    | "\"/bin/zsh\""
                    | "\"/bin/dash\""
                    | "\"/usr/bin/sh\""
                    | "\"/usr/bin/bash\""
                    | "\"/usr/bin/zsh\""
                    | "\"/usr/bin/dash\""
                    | "\"cmd\""
                    | "\"cmd.exe\""
                    | "\"pwsh\""
                    | "\"powershell\""
            ) {
                return Some((tail_start, &code[tail_start..]));
            }
            start = tail_start.max(after);
            continue;
        }
        start = after;
    }
    None
}

/// Matches a quoted shell command-execution flag (`"-c"`, `"-lc"`, `"-ce"`,
/// `"-xc"`, `"-euc"`, `"-C"`, `"/c"`, `"/C"`, `"-Command"`) and returns the
/// slice immediately following its closing quote.
fn after_shell_c_flag(code: &str) -> Option<&str> {
    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            if let Some(rel) = code[start..].find('"') {
                let inner = &code[start..start + rel];
                let end = start + rel + 1;
                if is_shell_c_flag_literal(inner) {
                    return Some(&code[end..]);
                }
                i = end;
                continue;
            }
            break;
        }
        i += 1;
    }
    None
}

fn is_shell_c_flag_literal(inner: &str) -> bool {
    if inner == "/c" || inner == "/C" || inner.eq_ignore_ascii_case("-command") {
        return true;
    }
    if let Some(flags) = inner.strip_prefix('-')
        && !flags.is_empty()
        && flags.len() <= 5
        && flags.bytes().all(|b| {
            matches!(
                b,
                b'c' | b'C'
                    | b'e'
                    | b'u'
                    | b'x'
                    | b'l'
                    | b'i'
                    | b'v'
                    | b's'
                    | b'f'
                    | b'h'
                    | b'p'
                    | b'a'
                    | b'm'
                    | b'b'
                    | b'n'
            )
        })
        && flags.bytes().any(|b| b == b'c' || b == b'C')
    {
        return true;
    }
    false
}

fn eval_rust_args_call(tail: &str) -> Option<ShellArg> {
    let arg_expr = first_top_level_arg(tail, true).trim();
    if arg_expr.is_empty() {
        return None;
    }
    let unwrapped = arg_expr
        .trim_start_matches('&')
        .trim_start()
        .strip_prefix("vec!")
        .unwrap_or(arg_expr.trim_start_matches('&').trim_start())
        .trim_start();
    if let Some(after_br) = unwrapped.strip_prefix('[') {
        return classify_shell_arg(after_br);
    }
    classify_shell_arg(tail)
}

fn rust_shell_arg_is_dynamic(after_c: &str) -> Option<ShellArg> {
    let single_pos = after_c.find(".arg(");
    let multi_pos = after_c.find(".args(");
    match (single_pos, multi_pos) {
        (Some(p), None) => {
            if let Some(arg) = classify_shell_arg(&after_c[p + ".arg(".len()..]) {
                return Some(arg);
            }
        }
        (Some(p), Some(mp)) if p < mp => {
            if let Some(arg) = classify_shell_arg(&after_c[p + ".arg(".len()..]) {
                return Some(arg);
            }
        }
        (_, Some(mp)) => {
            if let Some(arg) = eval_rust_args_call(&after_c[mp + ".args(".len()..]) {
                return Some(arg);
            }
        }
        (None, None) => {}
    }
    let after_comma = after_c.trim_start().strip_prefix(',')?;
    classify_shell_arg(after_comma)
}

fn detect_eval_or_function(code: &str, lang: EvalLang) -> Option<&'static str> {
    if code.contains("eval")
        && (has_direct_eval(code) || (lang == EvalLang::JsTs && has_indirect_eval(code)))
    {
        return Some("eval(");
    }
    if lang == EvalLang::JsTs
        && code.contains("Function")
        && (has_new_function(code) || has_bare_function_ctor(code))
    {
        return Some("Function(");
    }
    None
}

fn has_indirect_eval(code: &str) -> bool {
    // `(0, eval)(...)` or `globalThis["eval"](...)` / `window['eval'](...)`
    let bytes = code.as_bytes();
    let mut start = 0;
    while let Some(rel) = code[start..].find("eval") {
        let pos = start + rel;
        let after = pos + "eval".len();
        if word_start_ok(bytes, pos) && word_end_ok(bytes, after) {
            let before = code[..pos].trim_end();
            let after_s = code[after..].trim_start();
            // `(0, eval)(x)`
            if before.ends_with(',')
                && let Some(after_close) = after_s.strip_prefix(')')
                && after_close.trim_start().starts_with('(')
            {
                return true;
            }
            // `globalThis["eval"](x)` / `window['eval'](x)`
            if let Some(q) = before
                .as_bytes()
                .last()
                .copied()
                .filter(|&b| b == b'"' || b == b'\'')
                && let Some(after_q) = after_s.strip_prefix(char::from(q))
                && let Some(after_br) = after_q.trim_start().strip_prefix(']')
                && after_br.trim_start().starts_with('(')
            {
                return true;
            }
        }
        start = after;
    }
    false
}

fn has_bare_function_ctor(code: &str) -> bool {
    if find_bare_call_args(code, "Function").is_some_and(|args| !args.trim_start().starts_with(')'))
    {
        return true;
    }
    // Also catch `globalThis.Function(x)` / `window.Function(x)` / `global.Function(x)`.
    let bytes = code.as_bytes();
    let mut start = 0;
    while let Some(rel) = code[start..].find(".Function") {
        let pos = start + rel;
        let after = pos + ".Function".len();
        if word_end_ok(bytes, after)
            && let Some(inside) = code[after..].trim_start().strip_prefix('(')
            && !inside.trim_start().starts_with(')')
        {
            let recv = code[..pos].trim_end();
            if ends_with_keyword(recv, "globalThis")
                || ends_with_keyword(recv, "window")
                || ends_with_keyword(recv, "global")
            {
                return true;
            }
        }
        start = after;
    }
    false
}

fn has_direct_eval(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut start = 0;
    while let Some(rel) = code[start..].find("eval") {
        let pos = start + rel;
        let after = pos + "eval".len();
        if word_start_ok(bytes, pos) && word_end_ok(bytes, after) {
            let rest = code[after..].trim_start();
            if let Some(inside) = rest.strip_prefix('(') {
                if inside.trim_start().starts_with(')') {
                    start = after;
                    continue;
                }
                let before = code[..pos].trim_end();
                if ends_with_keyword(before, "def") || ends_with_keyword(before, "function") {
                    start = after;
                    continue;
                }
                if let Some(recv) = before.strip_suffix('.') {
                    let recv = recv.trim_end();
                    let is_global = ends_with_keyword(recv, "window")
                        || ends_with_keyword(recv, "globalThis")
                        || ends_with_keyword(recv, "global");
                    if !is_global {
                        start = after;
                        continue;
                    }
                }
                return true;
            }
        }
        start = after;
    }
    false
}

fn ends_with_keyword(s: &str, kw: &str) -> bool {
    let Some(prefix) = s.strip_suffix(kw) else {
        return false;
    };
    prefix.as_bytes().last().is_none_or(|b| !is_ident_byte(*b))
}

fn has_new_function(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut start = 0;
    while let Some(rel) = code[start..].find("new") {
        let pos = start + rel;
        let after = pos + "new".len();
        if word_start_ok(bytes, pos) && bytes.get(after).is_some_and(u8::is_ascii_whitespace) {
            let rest = code[after..].trim_start();
            if let Some(after_fn) = rest.strip_prefix("Function") {
                let after_fn_trim = after_fn.trim_start();
                if after_fn_trim.starts_with('(') {
                    return true;
                }
            }
        }
        start = after;
    }
    false
}

// ---------------------------------------------------------------------------
// Rule 5: Insecure CORS (wildcard origin + credentials enabled, context-aware)
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct CorsTracker {
    /// `(line_no, is_added)` of a wildcard origin line in this file.
    wildcard_origin: Option<(usize, bool)>,
    /// `(line_no, is_added)` of a credentials-enabled line in this file.
    credentials: Option<(usize, bool)>,
    emitted: bool,
}

impl CorsTracker {
    fn observe(
        &mut self,
        path: &str,
        line_no: usize,
        code: &str,
        lower: &str,
        is_added: bool,
    ) -> Option<SecurityHit> {
        if self.emitted {
            return None;
        }
        if is_added && has_rust_path_call(code, "CorsLayer", "very_permissive") {
            self.emitted = true;
            return Some(hit_from_rule(
                &BUILTIN_RULES[4],
                path,
                line_no,
                format!(
                    "line {line_no}: `CorsLayer::very_permissive()` mirrors any origin with credentials enabled"
                ),
            ));
        }
        if has_wildcard_cors_origin(code, lower) {
            match self.wildcard_origin {
                None => self.wildcard_origin = Some((line_no, is_added)),
                Some((_, false)) if is_added => self.wildcard_origin = Some((line_no, true)),
                _ => {}
            }
        }
        if has_cors_credentials_enabled(lower) {
            match self.credentials {
                None => self.credentials = Some((line_no, is_added)),
                Some((_, false)) if is_added => self.credentials = Some((line_no, true)),
                _ => {}
            }
        }
        let (origin_line, origin_added) = self.wildcard_origin?;
        let (cred_line, cred_added) = self.credentials?;
        if !origin_added && !cred_added {
            return None;
        }
        self.emitted = true;
        let report_line = if cred_added && origin_added {
            line_no
        } else if cred_added {
            cred_line
        } else {
            origin_line
        };
        let detail = if origin_line == cred_line {
            format!(
                "line {report_line}: wildcard CORS origin combined with credentials enabled allows cross-origin credential theft"
            )
        } else {
            format!(
                "line {report_line}: wildcard CORS origin (line {origin_line}) combined with credentials enabled (line {cred_line})"
            )
        };
        Some(hit_from_rule(&BUILTIN_RULES[4], path, report_line, detail))
    }
}

/// Matches `Type::method(` with optional whitespace around `::` and `(`.
fn has_rust_path_call(code: &str, type_name: &str, method: &str) -> bool {
    let bytes = code.as_bytes();
    let mut start = 0;
    while let Some(rel) = code[start..].find(method) {
        let pos = start + rel;
        let after = pos + method.len();
        if word_start_ok(bytes, pos)
            && word_end_ok(bytes, after)
            && code[after..].trim_start().starts_with('(')
            && let Some(before_colons) = code[..pos].trim_end().strip_suffix("::")
            && ends_with_keyword(before_colons.trim_end(), type_name)
        {
            return true;
        }
        start = after;
    }
    false
}

fn has_wildcard_cors_origin(code: &str, lower: &str) -> bool {
    if !lower.contains("origin") {
        return has_rust_path_call(code, "CorsLayer", "permissive");
    }
    if lower.contains("cors_origin_allow_all")
        && has_key_value_bool(lower, "cors_origin_allow_all", "true")
    {
        return true;
    }
    let mut start = 0;
    while let Some(rel) = lower[start..].find("access-control-allow-origin") {
        let after = start + rel + "access-control-allow-origin".len();
        if contains_wildcard_value(&lower[after..]) {
            return true;
        }
        start = after;
    }

    let bytes = lower.as_bytes();
    let mut start = 0;
    while let Some(rel) = lower[start..].find("origin") {
        let pos = start + rel;
        let base_end = pos + "origin".len();
        let after = if bytes.get(base_end) == Some(&b's') {
            base_end + 1
        } else {
            base_end
        };
        if word_end_ok(bytes, after) {
            let min_start = pos.saturating_sub(16);
            let mut ident_start = pos;
            while ident_start > min_start && is_ident_byte(bytes[ident_start - 1]) {
                ident_start -= 1;
            }
            let ident_boundary = ident_start == 0 || !is_ident_byte(bytes[ident_start - 1]);
            let matched = ident_boundary
                && matches!(
                    &lower[ident_start..after],
                    "origin"
                        | "origins"
                        | "allow_origin"
                        | "allow_origins"
                        | "allowed_origin"
                        | "allowed_origins"
                        | "alloworigin"
                        | "alloworigins"
                        | "allowedorigin"
                        | "allowedorigins"
                        | "cors_allow_origin"
                        | "cors_allow_origins"
                        | "cors_allow_all_origin"
                        | "cors_allow_all_origins"
                        | "allow_all_origin"
                        | "allow_all_origins"
                        | "cors_origin"
                        | "cors_origins"
                );
            if matched {
                let tail_raw = &code[after..];
                let tail_trim = tail_raw.trim_start_matches(['"', '\'', ']']).trim_start();
                let (opened_paren, rhs) = if let Some(r) = tail_trim.strip_prefix('(') {
                    (true, Some(r))
                } else if let Some(r) = tail_trim.strip_prefix(':') {
                    (false, Some(r))
                } else if let Some(r) = tail_trim.strip_prefix("=>") {
                    (false, Some(r))
                } else if let Some(r) = tail_trim.strip_prefix('=').filter(|r| !r.starts_with('='))
                {
                    (false, Some(r))
                } else {
                    (false, None)
                };
                if let Some(rhs) = rhs {
                    let val = cors_value_slice(rhs, opened_paren);
                    let val_trim = val.trim();
                    let reflects_any = val_trim.len() >= 4
                        && val_trim.as_bytes()[..4].eq_ignore_ascii_case(b"true")
                        && val_trim
                            .as_bytes()
                            .get(4)
                            .is_none_or(|b| !is_ident_byte(*b));
                    if contains_quoted_wildcard(val)
                        || contains_any_origin_token(val)
                        || reflects_any
                    {
                        return true;
                    }
                    let rhs_offset = code.len() - rhs.len();
                    start = (rhs_offset + val.len()).max(after);
                    continue;
                }
            }
        }
        start = base_end;
    }

    has_rust_path_call(code, "AllowOrigin", "any")
        || has_rust_path_call(code, "AllowOrigin", "mirror_request")
        || has_rust_path_call(code, "CorsLayer", "permissive")
}

/// Slices a single CORS origin value expression starting at `rhs` in O(len(val)):
/// - If `opened_paren` is true (e.g. `.allow_origin(...)`), stops at matching `)` or `;`.
/// - Otherwise (e.g. `origin: "https://...", allowedHeaders: "*"`), stops at
///   top-level `,`, `;`, `}`, or `)` outside quotes and `[...]` / `(...)` / `{...}`.
fn cors_value_slice(rhs: &str, opened_paren: bool) -> &str {
    let bytes = rhs.as_bytes();
    let mut i = 0;
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b';' if depth == 0 => return &rhs[..i],
            b',' | b'}' if !opened_paren && depth == 0 => return &rhs[..i],
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    rhs
}

fn contains_wildcard_value(tail: &str) -> bool {
    let after_quote = tail.trim_start_matches(['"', '\'', ']']);
    let had_ws = after_quote
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_whitespace);
    let trimmed = after_quote.trim_start();
    let rhs = trimmed
        .strip_prefix(':')
        .or_else(|| trimmed.strip_prefix(','))
        .or_else(|| trimmed.strip_prefix("=>"))
        .or_else(|| trimmed.strip_prefix('=').filter(|r| !r.starts_with('=')))
        .or_else(|| had_ws.then_some(trimmed));
    let Some(rhs) = rhs else {
        return false;
    };
    let rhs = rhs.trim_start();
    if rhs == "*"
        || rhs.starts_with("* ")
        || rhs.starts_with("*;")
        || rhs.starts_with("*,")
        || rhs.starts_with("*)")
    {
        return true;
    }
    contains_quoted_wildcard(rhs)
}

fn contains_quoted_wildcard(rhs: &str) -> bool {
    let bytes = rhs.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' || b == b'`' {
            let start = i + 1;
            if let Some(rel) = rhs[start..].find(char::from(b)) {
                let inner = &rhs[start..start + rel];
                if inner.trim() == "*" {
                    return true;
                }
                i = start + rel + 1;
                continue;
            }
            break;
        }
        i += 1;
    }
    false
}

fn contains_any_origin_token(rhs: &str) -> bool {
    let expr = rhs.split([';', ',']).next().unwrap_or(rhs);
    contains_word(expr, "Any")
        || has_rust_path_call(expr, "AllowOrigin", "any")
        || has_rust_path_call(expr, "AllowOrigin", "mirror_request")
        || expr.contains("::any()")
}

fn has_cors_credentials_enabled(lower: &str) -> bool {
    if !lower.contains("credentials") {
        return false;
    }
    let mut start = 0;
    while let Some(rel) = lower[start..].find("access-control-allow-credentials") {
        let after = start + rel + "access-control-allow-credentials".len();
        let after_quote = lower[after..].trim_start_matches(['"', '\'', ']']);
        let had_ws = after_quote
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_whitespace);
        let tail = after_quote.trim_start();
        let rhs = tail
            .strip_prefix(':')
            .or_else(|| tail.strip_prefix(','))
            .or_else(|| tail.strip_prefix("=>"))
            .or_else(|| tail.strip_prefix('=').filter(|r| !r.starts_with('=')))
            .or_else(|| had_ws.then_some(tail));
        if let Some(rhs) = rhs {
            let v = rhs.trim_start().trim_start_matches(['"', '\'']);
            if let Some(after_true) = v.strip_prefix("true")
                && after_true
                    .as_bytes()
                    .first()
                    .is_none_or(|b| !is_ident_byte(*b))
            {
                return true;
            }
        }
        start = after;
    }

    for fn_key in [
        "allow_credentials",
        "allowcredentials",
        "supports_credentials",
        "supportscredentials",
        "cors_allow_credentials",
    ] {
        if has_call_with_bool_arg(lower, fn_key, "true")
            || has_key_value_bool(lower, fn_key, "true")
        {
            return true;
        }
    }

    has_key_value_bool(lower, "credentials", "true")
}

// ---------------------------------------------------------------------------
// Rule 6: Unsafe HTML sinks (Warn)
// ---------------------------------------------------------------------------

fn check_unsafe_html(path: &str, line_no: usize, code: &str) -> Option<SecurityHit> {
    let has_upper_html = code.contains("HTML");
    let sink = if has_upper_html && contains_word(code, "dangerouslySetInnerHTML") {
        Some("dangerouslySetInnerHTML")
    } else if has_upper_html && has_dynamic_html_prop(code, "innerHTML") {
        Some(".innerHTML =")
    } else if has_upper_html && has_dynamic_html_prop(code, "outerHTML") {
        Some(".outerHTML =")
    } else if has_upper_html && code.contains("insertAdjacentHTML") && code.contains('(') {
        Some(".insertAdjacentHTML(")
    } else if code.contains("html") && has_raw_html_directive(code) {
        Some("raw HTML template directive")
    } else if code.contains("document.write") && has_document_write(code) {
        Some("document.write(")
    } else {
        None
    }?;
    let detail = format!("line {line_no}: unsafe HTML sink `{sink}` risks XSS");
    Some(hit_from_rule(&BUILTIN_RULES[5], path, line_no, detail))
}

fn has_raw_html_directive(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut start = 0;
    while let Some(rel) = code[start..].find("v-html") {
        let pos = start + rel;
        let after = pos + "v-html".len();
        if word_start_ok(bytes, pos)
            && word_end_ok(bytes, after)
            && code[after..].trim_start().starts_with('=')
        {
            return true;
        }
        start = after;
    }
    let mut start = 0;
    while let Some(rel) = code[start..].find("@html") {
        let pos = start + rel;
        let after = pos + "@html".len();
        if word_end_ok(bytes, after) && code[..pos].trim_end().ends_with('{') {
            return true;
        }
        start = after;
    }
    false
}

fn strip_trailing_slash_comment(rhs: &str) -> &str {
    let bytes = rhs.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return &rhs[..i];
        }
        i += 1;
    }
    rhs
}

fn has_dynamic_html_prop(code: &str, prop: &str) -> bool {
    let bytes = code.as_bytes();
    let mut start = 0;
    while let Some(rel) = code[start..].find(prop) {
        let pos = start + rel;
        let after = pos + prop.len();
        let after_prop = if code[..pos].trim_end().ends_with('.') && word_end_ok(bytes, after) {
            Some(after)
        } else if let Some(&q) = bytes
            .get(pos.wrapping_sub(1))
            .filter(|&&b| b == b'"' || b == b'\'' || b == b'`')
            && pos >= 2
            && code[..pos - 1].trim_end().ends_with('[')
            && let Some(after_q) = code[after..].strip_prefix(char::from(q))
            && let Some(after_br) = after_q.trim_start().strip_prefix(']')
        {
            Some(code.len() - after_br.len())
        } else {
            None
        };
        if let Some(after_prop) = after_prop {
            let rest = code[after_prop..].trim_start();
            let after_op = if let Some(r) = rest.strip_prefix("+=") {
                Some(r)
            } else if let Some(r) = rest.strip_prefix('=') {
                (!r.starts_with('=')).then_some(r)
            } else {
                None
            };
            if let Some(rhs) = after_op {
                let rhs = strip_trailing_slash_comment(rhs)
                    .trim()
                    .trim_end_matches(';')
                    .trim();
                if !rhs.is_empty() && !is_static_quoted_literal(rhs) {
                    return true;
                }
            }
        }
        start = after;
    }
    false
}

/// What a shell script argument is, read from the text that starts at it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ShellArg {
    /// Built at run time.
    Dynamic,
    /// A literal or constant, and the argument closes on this line.
    Static,
    /// A literal or constant whose expression goes on to the next line,
    /// where a chained call can still change it.
    Open,
}

/// The first argument in `text`, which starts where it does.
fn classify_shell_arg(text: &str) -> Option<ShellArg> {
    let arg = first_top_level_arg(text, true);
    let expr = strip_benign_conversions(arg.trim());
    if expr.is_empty() {
        return None;
    }
    if !is_static_rust_shell_arg(expr) {
        return Some(ShellArg::Dynamic);
    }
    if text[arg.len()..].trim().is_empty() {
        Some(ShellArg::Open)
    } else {
        Some(ShellArg::Static)
    }
}

/// Calls that only change the type of a fixed script.
const RUST_BENIGN_CONVERSIONS: &[&str] = &[
    ".to_string()",
    ".to_owned()",
    ".as_str()",
    ".into()",
    ".as_ref()",
    ".clone()",
];

/// `expr` without the type conversions chained at its end.
fn strip_benign_conversions(expr: &str) -> &str {
    let mut expr = expr.trim();
    while let Some(shorter) = RUST_BENIGN_CONVERSIONS
        .iter()
        .find_map(|c| expr.strip_suffix(c))
    {
        expr = shorter.trim_end();
    }
    expr
}

/// `line` after the type conversion it starts with, if it starts with one.
fn strip_benign_conversion_prefix(line: &str) -> Option<&str> {
    RUST_BENIGN_CONVERSIONS
        .iter()
        .find_map(|c| line.strip_prefix(c))
}

/// A Rust `sh -c` script that is a string literal or a `SCREAMING_CASE`
/// constant (optionally path-qualified): both are fixed at compile time.
fn is_static_rust_shell_arg(expr: &str) -> bool {
    let expr = expr.trim().trim_start_matches('&').trim_start();
    is_static_quoted_literal(expr) || is_rust_const_path(expr)
}

fn is_rust_const_path(expr: &str) -> bool {
    let mut segments = expr.split("::");
    let Some(last) = expr.rsplit("::").next() else {
        return false;
    };
    let is_ident = |seg: &str| {
        seg.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    segments.all(is_ident) && is_screaming_const(last)
}

fn is_screaming_const(name: &str) -> bool {
    name.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && name.bytes().any(|b| b.is_ascii_uppercase() && b != b'_')
        && name.len() > 1
}

/// True when every `format!`/`format_args!` on the line has a format
/// string whose every placeholder names a `SCREAMING_CASE` constant, such
/// as `format!("SELECT pg_advisory_xact_lock({LOCK_ID})")`, and is a whole
/// value: a direct call argument, or an immutable `let` that ends on the
/// line. Nothing in it comes from a caller, and nothing is added to it.
fn format_interpolates_only_consts(code: &str) -> bool {
    let mut calls = 0;
    for (pos, _) in code.match_indices("format") {
        let tail = &code[pos + "format".len()..];
        let tail = tail
            .strip_prefix('!')
            .or_else(|| tail.strip_prefix("_args!"));
        let Some(tail) = tail else {
            continue;
        };
        if !word_start_ok(code.as_bytes(), pos) {
            continue;
        }
        let Some(after) = format_call_only_consts(tail) else {
            return false;
        };
        if !const_format_is_whole_value(&code[..pos], after) {
            return false;
        }
        calls += 1;
    }
    calls > 0
}

/// The text around a constant `format!` call leaves its value as it is:
/// `before` ends in a call's `(` and `after` closes that argument, or
/// `before` is `let name =` (no `mut`) and `after` ends the statement.
/// Type conversions after the call do not count.
fn const_format_is_whole_value(before: &str, after: &str) -> bool {
    let before = before.trim_end().trim_end_matches('&').trim_end();
    let mut after = after.trim_start();
    while let Some(next) = strip_benign_conversion_prefix(after) {
        after = next.trim_start();
    }
    if before.ends_with('(') {
        return after.starts_with([')', ',']);
    }
    immutable_let_binding(before) && after.starts_with(';')
}

/// `before` ends in `let name =` or `let name: Type =`, without `mut`.
fn immutable_let_binding(before: &str) -> bool {
    let Some(head) = before.strip_suffix('=') else {
        return false;
    };
    if head.ends_with(['=', '!', '<', '>', '+', '-', '*', '/', '%', '&', '|', '^']) {
        return false;
    }
    let Some(at) = head.rfind("let ") else {
        return false;
    };
    if at > 0 && is_ident_byte(head.as_bytes()[at - 1]) {
        return false;
    }
    let name = head[at + "let ".len()..]
        .split(':')
        .next()
        .unwrap_or("")
        .trim();
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// True when the line changes a string in code, outside its literals:
/// `push_str`, `insert_str`, `extend`, `replace`, `concat`, `join`,
/// `write!`/`writeln!`. A `format!` of constants that is then edited with
/// another value is dynamic SQL after all. A `+` is judged by
/// [`const_format_is_whole_value`] instead, from where the call sits.
fn rust_builds_string_outside_literals(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut outside = String::with_capacity(code.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        // Raw string: r"..." or r#"..."#.
        if b == b'r' && (i == 0 || !is_ident_byte(bytes[i - 1])) {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b'#' {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                let hashes = j - i - 1;
                let close = format!("\"{}", "#".repeat(hashes));
                match code[j + 1..].find(&close) {
                    Some(end) => {
                        i = j + 1 + end + close.len();
                        outside.push(' ');
                        continue;
                    }
                    None => break,
                }
            }
        }
        if b == b'"' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] != b'"' {
                j += if bytes[j] == b'\\' { 2 } else { 1 };
            }
            i = j + 1;
            outside.push(' ');
            continue;
        }
        outside.push(char::from(b));
        i += 1;
    }
    [
        "push_str",
        "insert_str",
        ".extend(",
        ".replace(",
        ".replacen(",
        ".concat(",
        ".join(",
        "write!",
        "writeln!",
    ]
    .iter()
    .any(|op| outside.contains(op))
}

/// The text after a `format!` call whose format string interpolates only
/// constants and takes no arguments; `tail` starts after the `!`.
fn format_call_only_consts(tail: &str) -> Option<&str> {
    let rest = tail.trim_start();
    let closer = match rest.as_bytes().first() {
        Some(b'(') => ')',
        Some(b'[') => ']',
        Some(b'{') => '}',
        _ => return None,
    };
    let rest = &rest[1..];
    let rest = rest.trim_start();
    let (body, after) = if let Some(raw) = rest.strip_prefix('r') {
        let hashes = raw.len() - raw.trim_start_matches('#').len();
        let raw = raw[hashes..].strip_prefix('"')?;
        let close = format!("\"{}", "#".repeat(hashes));
        let end = raw.find(&close)?;
        (&raw[..end], &raw[end + close.len()..])
    } else if let Some(lit) = rest.strip_prefix('"') {
        let bytes = lit.as_bytes();
        let mut i = 0;
        loop {
            match bytes.get(i) {
                None => return None,
                Some(b'\\') => i += 2,
                Some(b'"') => break,
                Some(_) => i += 1,
            }
        }
        (&lit[..i], &lit[i + 1..])
    } else {
        return None;
    };
    // Arguments after the format string would be interpolated too.
    if after.trim_start().starts_with(',') {
        return None;
    }
    let bytes = body.as_bytes();
    let mut i = 0;
    let mut placeholders = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'{' if bytes.get(i + 1) == Some(&b'{') => i += 2,
            b'}' if bytes.get(i + 1) == Some(&b'}') => i += 2,
            b'{' => {
                let close = body[i + 1..].find('}')?;
                let inner = &body[i + 1..i + 1 + close];
                let name = inner.split(':').next().unwrap_or("").trim();
                if !is_screaming_const(name) {
                    return None;
                }
                placeholders += 1;
                i += close + 2;
            }
            _ => i += 1,
        }
    }
    if placeholders == 0 {
        return None;
    }
    after.trim_start().strip_prefix(closer)
}

/// Returns `true` if `expr` is a single closed static string literal (`"..."`,
/// `'...'`, or backtick template literal without `${`).
fn is_static_quoted_literal(expr: &str) -> bool {
    let bytes = expr.as_bytes();
    let Some(&open) = bytes.first() else {
        return false;
    };
    if open != b'"' && open != b'\'' && open != b'`' {
        return false;
    }
    if bytes.len() < 2 {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if open == b'`' && b == b'$' && bytes.get(i + 1) == Some(&b'{') {
            return false;
        }
        if b == open {
            return i + 1 == bytes.len();
        }
        i += 1;
    }
    false
}

fn has_document_write(code: &str) -> bool {
    for needle in ["document.write", "document.writeln"] {
        let mut start = 0;
        while let Some(rel) = code[start..].find(needle) {
            let pos = start + rel;
            let after = pos + needle.len();
            if word_start_ok(code.as_bytes(), pos) && code[after..].trim_start().starts_with('(') {
                return true;
            }
            start = after;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Rule 7: Weak hash (MD5 / SHA-1) on authentication material (Warn)
// ---------------------------------------------------------------------------

fn check_weak_hash_auth(
    path: &str,
    line_no: usize,
    lower: &str,
    style: CommentStyle,
) -> Option<SecurityHit> {
    // Fast pre-check before the byte-by-byte comment stripper so lines with no
    // weak-hash tokens pay zero comment-scanning cost.
    detect_weak_hash_call(lower)?;
    let code_only = strip_trailing_line_comment(lower, style);
    let algo = detect_weak_hash_call(code_only)?;
    if !references_auth_material(code_only) || is_non_auth_hash_context(code_only) {
        return None;
    }
    let detail = format!(
        "line {line_no}: weak hash `{algo}` used on authentication material (password/secret/token); use a password KDF or SHA-256/BLAKE3"
    );
    Some(hit_from_rule(&BUILTIN_RULES[6], path, line_no, detail))
}

/// Strips a trailing single-line comment outside quotes so `md5(password) // etag`
/// cannot suppress the weak-hash check via a decoy keyword in a comment.
fn strip_trailing_line_comment(s: &str, style: CommentStyle) -> &str {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            let is_escape =
                b == b'\\' && i + 1 < bytes.len() && (q != b'`' || bytes[i + 1] == b'`');
            if is_escape {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if style.rust
            && matches!(b, b'r' | b'b' | b'c')
            && let Some(end) = skip_rust_raw_string(s, i)
        {
            i = end;
            continue;
        }
        if style.rust && b == b'\'' {
            if let Some(end) = skip_rust_char_literal(s, i) {
                i = end;
            } else {
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'`' || b == b'\'' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if style.slash && b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return &s[..i];
        }
        if style.hash && b == b'#' {
            return &s[..i];
        }
        if style.dash && b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            return &s[..i];
        }
        i += 1;
    }
    s
}

fn detect_weak_hash_call(lower: &str) -> Option<&'static str> {
    for (needle, label) in [("md5", "md5"), ("sha1", "sha1"), ("sha_1", "sha1")] {
        let bytes = lower.as_bytes();
        let mut start = 0;
        while let Some(rel) = lower[start..].find(needle) {
            let pos = start + rel;
            let after = pos + needle.len();
            if word_start_ok(bytes, pos) && word_end_ok(bytes, after) {
                let tail = lower[after..].trim_start();
                if tail.starts_with('(') || tail.starts_with("::") || tail.starts_with('.') {
                    return Some(label);
                }
            }
            start = after;
        }
    }

    let hash_api = [
        "createhash",
        "getinstance",
        "hashlib.new",
        "new_hash",
        "hmac",
        "digest",
        "crypto",
    ]
    .iter()
    .any(|k| lower.contains(k));
    if hash_api {
        for (quoted, label) in [
            ("\"md5\"", "md5"),
            ("'md5'", "md5"),
            ("`md5`", "md5"),
            ("\"sha1\"", "sha1"),
            ("'sha1'", "sha1"),
            ("`sha1`", "sha1"),
            ("\"sha-1\"", "sha1"),
            ("'sha-1'", "sha1"),
            ("`sha-1`", "sha1"),
        ] {
            if lower.contains(quoted) {
                return Some(label);
            }
        }
    }
    None
}

fn references_auth_material(lower: &str) -> bool {
    if lower.contains("password") || lower.contains("passwd") || lower.contains("secret") {
        return true;
    }
    let mut start = 0;
    while let Some(rel) = lower[start..].find("token") {
        let pos = start + rel;
        let after = pos + "token".len();
        if !lower[after..].starts_with("iz") {
            return true;
        }
        start = after;
    }
    false
}

fn is_non_auth_hash_context(lower: &str) -> bool {
    [
        "git_sha",
        "git-sha",
        "gitsha",
        "commit_sha",
        "commit-sha",
        "commit_oid",
        "blob_sha",
        "tree_sha",
        "rev-parse",
        "checksum",
        "etag",
        "e-tag",
        "content-md5",
        "content_md5",
        "cache_key",
        "cache-key",
        "cachekey",
        "file_hash",
        "filehash",
        "fingerprint",
    ]
    .iter()
    .any(|ctx| lower.contains(ctx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_rules_catalog_is_complete() {
        let rules = builtin_rules();
        assert_eq!(rules.len(), 7);
        let codes: Vec<&str> = rules.iter().map(|r| r.code).collect();
        assert_eq!(
            codes,
            vec![
                "sec:bidi_trojan",
                "sec:tls_disabled",
                "sec:sql_injection",
                "sec:shell_injection",
                "sec:insecure_cors",
                "sec:unsafe_html",
                "sec:weak_hash_auth",
            ]
        );
    }

    #[test]
    fn bidi_trojan_fires_on_all_files_and_comments() {
        let bidi_line = "let access = \"user\"; // \u{202E}admin";
        let tag_line = "normal text\u{E0041}hidden";
        for path in [
            "src/auth.rs",
            "tests/auth_test.rs",
            "README.md",
            "config.yaml",
        ] {
            let hits = scan_added_lines(path, &[(4, bidi_line), (9, tag_line)], &[]);
            assert_eq!(hits.len(), 2, "path={path} hits={hits:?}");
            assert_eq!(hits[0].rule_code, "sec:bidi_trojan");
            assert_eq!(hits[0].severity, Severity::Block);
            assert_eq!(hits[0].line, 4);
            assert_eq!(hits[1].rule_code, "sec:bidi_trojan");
            assert_eq!(hits[1].line, 9);
        }
    }

    #[test]
    fn bidi_trojan_covers_isolates_and_marks() {
        for ch in [
            '\u{202A}', '\u{2066}', '\u{2069}', '\u{200E}', '\u{200F}', '\u{061C}',
        ] {
            let s = format!("ok{ch}end");
            let hits = scan_added_lines("src/lib.rs", &[(1, &s)], &[]);
            assert_eq!(hits.len(), 1, "ch=U+{:04X}", u32::from(ch));
            assert_eq!(hits[0].rule_code, "sec:bidi_trojan");
        }
    }

    #[test]
    fn c4_raw_string_backtick_and_regex_literal_cannot_desync_comments() {
        // 1. Rust raw string containing trailing backslash + "//"
        let rust_hits = scan_added_lines(
            "src/net.rs",
            &[(
                1,
                r#"let _ = (r"\", "//"); let c = Client::builder().danger_accept_invalid_certs(true).build();"#,
            )],
            &[],
        );
        assert!(
            rust_hits
                .iter()
                .any(|h| h.rule_code == "sec:tls_disabled" && h.severity == Severity::Block),
            "Rust raw-string bypass was not blocked: {rust_hits:?}"
        );

        // 2. Go backtick raw string containing backslash + "//"
        let go_hits = scan_added_lines(
            "pkg/tls.go",
            &[(
                1,
                r"_ = `\` + `//`; cfg := &tls.Config{InsecureSkipVerify: true}",
            )],
            &[],
        );
        assert!(
            go_hits
                .iter()
                .any(|h| h.rule_code == "sec:tls_disabled" && h.severity == Severity::Block),
            "Go backtick bypass was not blocked: {go_hits:?}"
        );

        // 3. Python raw string containing trailing backslash + " #"
        let py_hits = scan_added_lines(
            "src/run.py",
            &[(1, r#"_ = (r"\", " #"); os.system(f"rm -rf {x}")"#)],
            &[],
        );
        assert!(
            py_hits
                .iter()
                .any(|h| h.rule_code == "sec:shell_injection" && h.severity == Severity::Block),
            "Python raw-string bypass was not blocked: {py_hits:?}"
        );

        // 4. JS/TS regex literal containing quote + "//"
        let js_hits = scan_added_lines(
            "src/cmd.ts",
            &[(
                1,
                r#"const _ = /"/; const a = "//"; execSync(`rm -rf ${dir}`);"#,
            )],
            &[],
        );
        assert!(
            js_hits
                .iter()
                .any(|h| h.rule_code == "sec:shell_injection" && h.severity == Severity::Block),
            "JS regex-literal bypass was not blocked: {js_hits:?}"
        );

        // 5. Quoted block comment markers cannot swallow code in between.
        let smuggle_hits = scan_added_lines(
            "src/net.rs",
            &[(
                1,
                r#"let _ = "/*"; let c = Client::builder().danger_accept_invalid_certs(true); let _ = "*/";"#,
            )],
            &[],
        );
        assert!(
            smuggle_hits
                .iter()
                .any(|h| h.rule_code == "sec:tls_disabled" && h.severity == Severity::Block),
            "Quoted /* ... */ smuggle bypass was not blocked: {smuggle_hits:?}"
        );
    }

    #[test]
    fn tls_disabled_detects_variants_and_skips_safe_tls_and_plain_verify_vars() {
        let bad = [
            (
                "src/net.rs",
                "let c = Client::builder().danger_accept_invalid_certs( true ).build();",
            ),
            (
                "src/net.rs",
                "let c = Client::builder().danger_accept_invalid_hostnames(true).build();",
            ),
            (
                "pkg/tls.go",
                "cfg := &tls.Config{ InsecureSkipVerify :  true }",
            ),
            (
                "src/net.ts",
                "const agent = new https.Agent({ rejectUnauthorized : false });",
            ),
            (
                "src/net.ts",
                "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
            ),
            (
                "src/net.ts",
                "process.env[\"NODE_TLS_REJECT_UNAUTHORIZED\"] = \"0\";",
            ),
            ("deploy/env.sh", "NODE_TLS_REJECT_UNAUTHORIZED=0"),
            ("src/http.py", "requests.get(url, verify = False)"),
            ("src/http.py", "    verify=False,"),
            ("src/net.ts", "client.get(url, { verify = false });"),
            (
                "src/net.php",
                "curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);",
            ),
            (
                "src/net.c",
                "curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);",
            ),
        ];
        for (path, line) in bad {
            let hits = scan_added_lines(path, &[(1, line)], &[]);
            assert!(
                hits.iter()
                    .any(|h| h.rule_code == "sec:tls_disabled" && h.severity == Severity::Block),
                "expected tls_disabled for {path}: {line}"
            );
        }

        let safe = [
            (
                "src/net.rs",
                "let c = Client::builder().danger_accept_invalid_certs(false).build();",
            ),
            ("src/auth.rs", "let verify = false;"),
            ("src/auth.ts", "const verify = false;"),
            ("src/auth.js", "let verify = false;"),
            (
                "pkg/tls.go",
                "cfg := &tls.Config{ InsecureSkipVerify: false }",
            ),
            (
                "src/net.ts",
                "const agent = new https.Agent({ rejectUnauthorized: true });",
            ),
            (
                "src/net.ts",
                "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';",
            ),
            ("src/http.py", "requests.get(url, verify=True)"),
            ("src/http.py", "if verify == False:"),
            (
                "src/net.php",
                "curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);",
            ),
            ("src/net.rs", "// danger_accept_invalid_certs(true)"),
        ];
        for (path, line) in safe {
            let hits = scan_added_lines(path, &[(1, line)], &[]);
            assert!(
                hits.is_empty(),
                "false positive on {path}: {line} -> {hits:?}"
            );
        }
    }

    #[test]
    fn sql_injection_detects_dynamic_bypasses_and_allows_parameterized() {
        let bad = [
            "let q = format!(\"SELECT * FROM users WHERE id = {id}\");",
            "let q = format!(\"INSERT   INTO logs (msg) VALUES ('{}')\", msg);",
            "let q = format!(\"INSERT\tINTO logs (msg) VALUES ('{}')\", msg);",
            "let q = format!(\"UPDATE users SET role = '{}' WHERE id = {}\", role, id);",
            "let q = format!(\"DELETE\t\tFROM sessions WHERE token = '{tok}'\");",
            "const q = `SELECT id FROM users WHERE email = '${email}'`;",
            "cur.execute(f\"SELECT * FROM accounts WHERE id = {uid}\")",
            "cur.execute(f'DELETE   FROM tokens WHERE user_id = {uid}')",
            "cur.execute(\"SELECT * FROM users WHERE id = %s\" % uid)",
            "cur.execute(\"DELETE FROM users WHERE id = {}\".format(uid))",
            "q := fmt.Sprintf(\"SELECT * FROM users WHERE email = '%s'\", email)",
            "const q = \"SELECT * FROM users WHERE id = \" + req.params.id;",
            "const q = \"SELECT * FROM users WHERE id = \" + id;",
            "const q = \"SELECT * FROM users WHERE email = '\" + email + \"'\";",
            "const q = \"SELECT * FROM users WHERE name = '\" + name + \"'\";",
            "const q = \"SELECT * FROM users WHERE q = '\" + body.term + \"'\";",
            "const q = \"SELECT * FROM users WHERE q = '\" + query + \"'\";",
            "const q = \"DELETE FROM items WHERE owner = '\" + user + \"'\";",
            "const q = \"UPDATE notes SET body = '\" + input + \"'\";",
            "const q = \"INSERT INTO audit VALUES ('\" + params.id + \"')\";",
        ];
        for line in bad {
            // A backtick template cannot be Rust code: in a `.rs` file it is
            // text inside a string, so these lines are read as TypeScript.
            let path = if line.contains('`') {
                "src/db.ts"
            } else {
                "src/db.rs"
            };
            let hits = scan_added_lines(path, &[(1, line)], &[]);
            assert!(
                hits.iter()
                    .any(|h| h.rule_code == "sec:sql_injection" && h.severity == Severity::Block),
                "expected sql_injection for: {line}"
            );
        }

        // Multi-line backtick SQL template literal.
        let multiline_sqli = scan_added_lines(
            "src/db.ts",
            &[
                (10, "const q = `"),
                (11, "  SELECT id, email"),
                (12, "  FROM users"),
                (13, "  WHERE id = ${req.params.id}"),
                (14, "`;"),
            ],
            &[],
        );
        assert!(
            multiline_sqli
                .iter()
                .any(|h| h.rule_code == "sec:sql_injection" && h.severity == Severity::Block),
            "expected multi-line backtick sql_injection: {multiline_sqli:?}"
        );

        // Multi-line parameterized backtick SQL must NOT false-positive.
        let multiline_safe = scan_added_lines(
            "src/db.ts",
            &[
                (10, "const q = `"),
                (11, "  SELECT id, email"),
                (12, "  FROM users"),
                (13, "  WHERE id = $1"),
                (14, "`;"),
            ],
            &[],
        );
        assert!(multiline_safe.is_empty(), "{multiline_safe:?}");

        let safe = [
            "sqlx::query(\"SELECT * FROM users WHERE id = $1\").bind(user_id)",
            "db.query(\"DELETE FROM sessions WHERE id = ?\", [req.params.id])",
            "cur.execute(\"UPDATE users SET active = 1 WHERE id = %s\", (uid,))",
            "cur.execute(\"SELECT id FROM users WHERE tenant_id = %(tenant)s\", {\"tenant\": tid})",
            "const q = `SELECT * FROM users WHERE id = $1`;",
            "let q = \"SELECT balance + user_bonus FROM ledger WHERE id = $1\";",
            "let msg = format!(\"Select {count} items to continue\");",
            "const msg = `Update ${name} profile`;",
            "// format!(\"SELECT * FROM users WHERE id = {id}\")",
        ];
        for line in safe {
            let hits = scan_added_lines("src/db.rs", &[(1, line)], &[]);
            assert!(hits.is_empty(), "false positive on: {line} -> {hits:?}");
        }
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "multi-case shell injection regression test"
    )]
    fn shell_injection_block_and_warn_tiers_and_h5_bypasses() {
        let blocked = [
            ("src/run.ts", vec![(1, "execSync(`rm -rf ${dir}`);")]),
            ("src/run.ts", vec![(1, "exec(`rm -rf ${dir}`);")]),
            (
                "src/run.ts",
                vec![(1, "child_process.exec(`git show ${rev}`);")],
            ),
            (
                "src/run.ts",
                vec![(1, "cp.exec(\"rm -rf \" + req.params.dir);")],
            ),
            (
                "src/run.ts",
                vec![(1, "spawn(\"ls\", [dir], { shell: true });")],
            ),
            (
                "src/run.ts",
                vec![
                    (1, "spawn("),
                    (2, "  cmd,"),
                    (3, "  { shell: true },"),
                    (4, ");"),
                ],
            ),
            ("src/run.py", vec![(1, "os.system(f\"tar -xf {archive}\")")]),
            (
                "src/run.py",
                vec![(1, "subprocess.run(f\"echo {msg}\", shell = True)")],
            ),
            (
                "src/run.py",
                vec![(
                    1,
                    "from subprocess import run; run(f\"rm -rf {x}\", shell=True)",
                )],
            ),
            (
                "src/run.py",
                vec![
                    (1, "subprocess.run("),
                    (2, "    f\"echo {msg}\","),
                    (3, "    shell=True,"),
                    (4, ")"),
                ],
            ),
            (
                "src/run.rs",
                vec![(
                    1,
                    "Command::new(\"sh\").arg(\"-c\").arg(format!(\"echo {u}\"))",
                )],
            ),
            (
                "src/run.rs",
                vec![
                    (10, "Command::new(\"sh\")"),
                    (11, "    .arg(\"-c\")"),
                    (12, "    .arg(&user_cmd)"),
                ],
            ),
        ];
        for (path, lines) in blocked {
            let hits = scan_added_lines(path, &lines, &[]);
            assert!(
                hits.iter()
                    .any(|h| h.rule_code == "sec:shell_injection" && h.severity == Severity::Block),
                "expected Block shell_injection for {path}: {lines:?} -> {hits:?}"
            );
        }

        for (path, line) in [
            ("src/app.ts", "const x = eval(userExpr);"),
            ("src/app.js", "const fn = new  Function('a', body);"),
            ("src/app.py", "res = eval(expr)"),
        ] {
            let hits = scan_added_lines(path, &[(1, line)], &[]);
            assert!(
                hits.iter()
                    .any(|h| h.rule_code == "sec:shell_injection" && h.severity == Severity::Warn),
                "expected Warn shell_injection for {path}: {line} -> {hits:?}"
            );
        }

        // Safe cases
        for (path, line) in [
            ("src/app.rs", "let x = eval(expr);"),
            ("src/app.py", "res = ast.literal_eval(expr)"),
            ("src/app.py", "model.eval()"),
            ("src/app.ts", "const m = /^[a-z]+$/.exec(`${s}`);"),
            ("src/app.ts", "exec(\"git status\");"),
            (
                "src/app.ts",
                "spawn(\"git\", [\"status\"], { shell: false });",
            ),
            (
                "src/app.rs",
                "Command::new(\"sh\").arg(\"-c\").arg(\"echo ok\")",
            ),
            ("src/app.py", "subprocess.run([\"echo\", msg], shell=False)"),
            ("tests/app.test.ts", "eval(userExpr);"),
        ] {
            let hits = scan_added_lines(path, &[(1, line)], &[]);
            assert!(
                hits.is_empty(),
                "false positive for {path}: {line} -> {hits:?}"
            );
        }
    }

    #[test]
    fn insecure_cors_single_multiline_context_and_safe() {
        let single = scan_added_lines(
            "src/server.ts",
            &[(5, "app.use(cors({ origin: ' *', credentials: true }));")],
            &[],
        );
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].rule_code, "sec:insecure_cors");
        assert_eq!(single[0].severity, Severity::Block);

        let multi = scan_added_lines(
            "src/http.rs",
            &[
                (10, "CorsLayer::new()"),
                (11, "    .allow_origin(Any)"),
                (12, "    .allow_credentials(true)"),
            ],
            &[],
        );
        assert_eq!(multi.len(), 1);
        assert_eq!(multi[0].rule_code, "sec:insecure_cors");
        assert_eq!(multi[0].line, 12);
        assert!(multi[0].detail.contains("line 11") && multi[0].detail.contains("line 12"));

        // Context-aware: adding `.allow_credentials(true)` below pre-existing `.allow_origin(Any)`.
        let ctx_hit = scan_lines_with_context(
            "src/http.rs",
            [
                (10, "CorsLayer::new()", false),
                (11, "    .allow_origin(Any)", false),
                (12, "    .allow_credentials(true)", true),
            ],
            &[],
        );
        assert_eq!(ctx_hit.len(), 1);
        assert_eq!(ctx_hit[0].rule_code, "sec:insecure_cors");

        // Context-aware: both pre-existing, unrelated line added -> no hit.
        let preexisting = scan_lines_with_context(
            "src/http.rs",
            [
                (10, "CorsLayer::new()", false),
                (11, "    .allow_origin(Any)", false),
                (12, "    .allow_credentials(true)", false),
                (20, "fn ok() {}", true),
            ],
            &[],
        );
        assert!(preexisting.is_empty(), "{preexisting:?}");

        let headers = scan_added_lines(
            "config/nginx.conf",
            &[
                (2, "add_header Access-Control-Allow-Origin: *;"),
                (3, "add_header Access-Control-Allow-Credentials: true;"),
            ],
            &[],
        );
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].rule_code, "sec:insecure_cors");

        assert_eq!(
            scan_added_lines(
                "src/server.ts",
                &[(1, "app.use(cors({ origin: '*' }));")],
                &[]
            )
            .len(),
            0
        );
        assert_eq!(
            scan_added_lines(
                "src/server.ts",
                &[(
                    1,
                    "app.use(cors({ origin: 'https://app.example.com', credentials: true }));"
                )],
                &[]
            )
            .len(),
            0
        );
    }

    #[test]
    fn unsafe_html_and_weak_hash_auth() {
        for line in [
            "<div dangerouslySetInnerHTML={{ __html: body }} />",
            "el.innerHTML = userMarkup;",
            "el.innerHTML = `<b>${name}</b>`;",
            "document.write(snippet);",
        ] {
            let hits = scan_added_lines("src/view.tsx", &[(1, line)], &[]);
            assert!(
                hits.iter()
                    .any(|h| h.rule_code == "sec:unsafe_html" && h.severity == Severity::Warn),
                "expected unsafe_html for: {line}"
            );
        }
        for safe in [
            "el.innerHTML = \"\";",
            "el.innerHTML = '';",
            "el.innerHTML = \"<span>ok</span>\";",
            "if (el.innerHTML === expected) {}",
        ] {
            let hits = scan_added_lines("src/view.tsx", &[(1, safe)], &[]);
            assert!(hits.is_empty(), "false positive on: {safe} -> {hits:?}");
        }

        for line in [
            "digest = hashlib.md5(password.encode()).hexdigest()",
            "const h = crypto.createHash('sha1').update(apiToken).digest('hex');",
            "let h = Md5::digest(user_secret.as_bytes());",
        ] {
            let hits = scan_added_lines("src/auth.py", &[(1, line)], &[]);
            assert!(
                hits.iter()
                    .any(|h| h.rule_code == "sec:weak_hash_auth" && h.severity == Severity::Warn),
                "expected weak_hash_auth for: {line}"
            );
        }
        for safe in [
            "let git_sha = sha1::digest(blob);",
            "let git_sha = sha1(commit_token);",
            "let etag = md5(response_body);",
            "let checksum = md5(secret_archive);",
            "// never use sha1(password)",
        ] {
            let hits = scan_added_lines("src/git.rs", &[(1, safe)], &[]);
            assert!(hits.is_empty(), "false positive on: {safe} -> {hits:?}");
        }
    }

    #[test]
    fn custom_pattern_scoping_length_bound_and_hit_cap() {
        let rules = vec![
            PatternRule {
                id: "no-legacy-auth".into(),
                title: "Legacy auth removed".into(),
                pattern: "legacy_auth_v1(".into(),
                path_prefix: Some("crates/api/".into()),
                severity: Severity::Block,
            },
            PatternRule {
                id: "too-short".into(),
                title: "Ignored short pattern".into(),
                pattern: "abc".into(),
                path_prefix: None,
                severity: Severity::Block,
            },
        ];

        let hits = scan_added_lines(
            "crates/api/src/login.rs",
            &[
                (1, "let x = abc;"),
                (2, "legacy_auth_v1(req);"),
                (3, "LEGACY_AUTH_V1(req);"),
            ],
            &rules,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_code, "pattern:no-legacy-auth");
        assert_eq!(hits[0].pattern_key, "custom_pattern");
        assert_eq!(hits[0].severity, Severity::Block);
        assert_eq!(hits[0].line, 2);

        assert_eq!(
            scan_added_lines(
                "crates/api-v2/src/login.rs",
                &[(1, "legacy_auth_v1(req);")],
                &rules
            )
            .len(),
            0
        );

        let many: Vec<(usize, &str)> = (1..=60).map(|n| (n, "legacy_auth_v1(req);")).collect();
        let capped = scan_added_lines("crates/api/src/big.rs", &many, &rules);
        assert_eq!(capped.len(), MAX_HITS_PER_FILE);
    }

    #[test]
    fn block_comment_prefix_and_inline_comment_cannot_bypass_rules() {
        let line = "/* harmless */ let c = Client::builder().danger_accept_invalid_certs(true);";
        let hits = scan_added_lines("src/net.rs", &[(7, line)], &[]);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_code, "sec:tls_disabled");

        let inline = "eval/*obf*/(userInput);";
        let hits = scan_added_lines("src/app.ts", &[(3, inline)], &[]);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_code, "sec:shell_injection");
        assert_eq!(hits[0].severity, Severity::Warn);
    }

    #[test]
    fn medium1_cors_explicit_origin_with_wildcard_headers_is_not_flagged() {
        let safe_cases = [
            (
                "src/server.ts",
                "app.use(cors({ origin: \"https://app.example.com\", allowedHeaders: \"*\", credentials: true }));",
            ),
            (
                "src/http.rs",
                "CorsLayer::new().allow_origin(\"https://app.example.com\".parse().unwrap()).allow_headers(Any).allow_credentials(true)",
            ),
        ];
        for (path, line) in safe_cases {
            let hits = scan_added_lines(path, &[(1, line)], &[]);
            assert!(
                hits.is_empty(),
                "false positive for {path}: {line} -> {hits:?}"
            );
        }

        // Real wildcard origins (including array containing "*") still block.
        let bad_cases = [
            "app.use(cors({ origin: \"*\", allowedHeaders: \"Content-Type\", credentials: true }));",
            "app.use(cors({ origin: [\"https://a.com\", \"*\"], credentials: true }));",
        ];
        for line in bad_cases {
            let hits = scan_added_lines("src/server.ts", &[(1, line)], &[]);
            assert!(
                hits.iter()
                    .any(|h| h.rule_code == "sec:insecure_cors" && h.severity == Severity::Block),
                "expected insecure_cors for: {line}"
            );
        }
    }

    #[test]
    fn medium2_shell_call_lang_scoping_paren_depth_and_multi_command() {
        // 1. Rust tokio::spawn with `{ shell: true }` inside must NOT false-positive.
        let rust_spawn = scan_added_lines(
            "src/worker.rs",
            &[(
                1,
                "tokio::spawn(async move { let opts = RunOpts { shell: true }; });",
            )],
            &[],
        );
        assert!(rust_spawn.is_empty(), "{rust_spawn:?}");

        // 2. Closed single-line JS spawn must NOT bleed onto next line's `{ shell: true }`.
        let js_closed = scan_added_lines(
            "src/cmd.ts",
            &[
                (1, "spawn(\"git\", [\"status\"]);"),
                (2, "const cfg = { shell: true };"),
            ],
            &[],
        );
        assert!(js_closed.is_empty(), "{js_closed:?}");

        // Same line after closed spawn.
        let js_same_line = scan_added_lines(
            "src/cmd.ts",
            &[(
                1,
                "spawn(\"git\", [\"status\"]); const cfg = { shell: true };",
            )],
            &[],
        );
        assert!(js_same_line.is_empty(), "{js_same_line:?}");

        // Closed benign spawn followed by malicious spawn on the same line IS caught.
        let js_second_bad = scan_added_lines(
            "src/cmd.ts",
            &[(
                1,
                "spawn(\"git\", [\"status\"]); spawn(cmd, { shell: true });",
            )],
            &[],
        );
        assert!(
            js_second_bad
                .iter()
                .any(|h| h.rule_code == "sec:shell_injection" && h.severity == Severity::Block),
            "{js_second_bad:?}"
        );

        // 3. Closed single-line Python subprocess.run must NOT bleed onto next line.
        let py_closed = scan_added_lines(
            "src/run.py",
            &[(1, "subprocess.run([\"ls\"])"), (2, "shell = True")],
            &[],
        );
        assert!(py_closed.is_empty(), "{py_closed:?}");

        // 4. Multi-Command::new on one line: benign echo followed by malicious sh -c.
        let multi_cmd = scan_added_lines(
            "src/run.rs",
            &[(
                1,
                "let _ = Command::new(\"echo\"); Command::new(\"sh\").arg(\"-c\").arg(&user);",
            )],
            &[],
        );
        assert!(
            multi_cmd
                .iter()
                .any(|h| h.rule_code == "sec:shell_injection" && h.severity == Severity::Block),
            "expected shell_injection for multi Command::new: {multi_cmd:?}"
        );
    }

    #[test]
    fn high1_adversarial_repetitions_remain_linear_time() {
        let cases = [
            format!("a{}", "/*".repeat(100_000)),
            format!("a{}*/", "/*(".repeat(100_000)),
            "origin:".repeat(100_000),
            format!("{}SELECT * FROM u", "format!(".repeat(100_000)),
            format!("{}/*ok*/", "/*(".repeat(100_000)),
        ];
        let started = std::time::Instant::now();
        for payload in &cases {
            let _ = scan_added_lines("src/stress.rs", &[(1, payload.as_str())], &[]);
        }
        let elapsed = started.elapsed();
        let limit = if cfg!(debug_assertions) {
            std::time::Duration::from_secs(30)
        } else {
            std::time::Duration::from_millis(500)
        };
        assert!(
            elapsed < limit,
            "O(n^2) regression: 100k adversarial payloads took {elapsed:?}"
        );
    }

    #[test]
    fn p3_high1_shell_call_cursor_cache_remains_linear_time() {
        let js_spawn = "spawn()".repeat(100_000);
        let py_run = "run()".repeat(100_000);
        let py_subproc = "subprocess.x ".repeat(100_000);

        let started = std::time::Instant::now();
        let js_hits = scan_added_lines("src/stress.ts", &[(1, js_spawn.as_str())], &[]);
        assert!(js_hits.is_empty(), "{js_hits:?}");

        let py_hits = scan_added_lines(
            "src/stress.py",
            &[
                (1, "from subprocess import run, call"),
                (2, py_run.as_str()),
                (3, py_subproc.as_str()),
            ],
            &[],
        );
        assert!(py_hits.is_empty(), "{py_hits:?}");

        let elapsed = started.elapsed();
        let limit = if cfg!(debug_assertions) {
            std::time::Duration::from_secs(30)
        } else {
            std::time::Duration::from_millis(500)
        };
        assert!(
            elapsed < limit,
            "P3-HIGH-1 O(n^2) regression: 100k shell calls took {elapsed:?}"
        );
    }

    #[test]
    fn p4_high1_python_subprocess_imports_bounded_and_linear() {
        use std::fmt::Write as _;

        // 1) Massive alias list is capped at 32 identifiers.
        let mut many_imports = String::from("from subprocess import ");
        for i in 0..5_000 {
            if i > 0 {
                many_imports.push(',');
            }
            let _ = write!(many_imports, "run as a{i}");
        }
        let body = format!("f({})", "x".repeat(100_000));

        // 2) Non-identifier alias containing ')' is rejected so cursor stays monotonic.
        let bad_alias = format!(
            "from subprocess import run, call as {}run()x",
            "run()x(".repeat(10_000)
        );
        let bad_body = "run()x(".repeat(40_000);

        let started = std::time::Instant::now();
        let hits1 = scan_added_lines(
            "src/stress1.py",
            &[(1, many_imports.as_str()), (2, body.as_str())],
            &[],
        );
        assert!(hits1.is_empty(), "{hits1:?}");
        let hits2 = scan_added_lines(
            "src/stress2.py",
            &[(1, bad_alias.as_str()), (2, bad_body.as_str())],
            &[],
        );
        assert!(hits2.is_empty(), "{hits2:?}");
        let elapsed = started.elapsed();
        let limit = if cfg!(debug_assertions) {
            std::time::Duration::from_secs(30)
        } else {
            std::time::Duration::from_millis(500)
        };
        assert!(
            elapsed < limit,
            "P4-HIGH-1 Python subprocess import O(n^2) regression: took {elapsed:?}"
        );
    }

    #[test]
    fn p4_medium1_vt_before_call_paren_still_blocked() {
        let hits = scan_added_lines(
            "src/app.ts",
            &[
                (1, "execSync\x0b(`rm -rf ${x}`);"),
                (2, "spawn\x0b(cmd, [], { shell: true });"),
                (3, "exec\x0b(`${x}`);"),
            ],
            &[],
        );
        assert_eq!(hits.len(), 3, "{hits:?}");
        assert!(
            hits.iter()
                .all(|h| h.rule_code == "sec:shell_injection" && h.severity == Severity::Block),
            "{hits:?}"
        );
    }

    #[test]
    fn round2_warn_flood_cannot_silence_block_and_bypasses_are_blocked() {
        // 1. 40 Warn lines must never exhaust the Block cap.
        let mut lines: Vec<(usize, &str, bool)> = (1..=40)
            .map(|n| (n, "el.innerHTML = userInput;", true))
            .collect();
        lines.push((41, "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';", true));
        let hits = scan_lines_with_context("src/flood.ts", lines, &[]);
        assert!(
            hits.iter()
                .any(|h| h.rule_code == "sec:tls_disabled" && h.severity == Severity::Block),
            "warn flood hid block hit: {hits:?}"
        );

        // 2. Quote-aware inline block comment containing `(1);` still stripped cleanly.
        let comment_hits = scan_added_lines(
            "src/c.ts",
            &[
                (1, "child.exec /* (1); */ (`rm ${x}`);"),
                (2, "spawn(cmd, [], { shell: '/bin/sh' });"),
                (3, "const q = `SELECT*FROM users WHERE id = ${id}`;"),
                (4, "const f = Function(userInput);"),
                (5, "const e = (0, eval)(userInput);"),
                (6, "app.use(cors({ origin: true, credentials: true }));"),
                (
                    7,
                    "const h = crypto.createHash('md5').update(password).digest('hex'); // etag",
                ),
            ],
            &[],
        );
        let codes: Vec<&str> = comment_hits.iter().map(|h| h.rule_code.as_str()).collect();
        assert!(codes.contains(&"sec:shell_injection"), "{comment_hits:?}");
        assert!(codes.contains(&"sec:sql_injection"), "{comment_hits:?}");
        assert!(codes.contains(&"sec:insecure_cors"), "{comment_hits:?}");
        assert!(codes.contains(&"sec:weak_hash_auth"), "{comment_hits:?}");
        assert!(
            comment_hits
                .iter()
                .filter(|h| h.rule_code == "sec:shell_injection")
                .count()
                >= 4,
            "{comment_hits:?}"
        );

        // 3. Python multi-line subprocess import, aliased module, cache invalidation, and verify=0 / ssl.CERT_NONE.
        let py_hits = scan_lines_with_context(
            "src/p.py",
            [
                (1, "run(cmd, shell=True)", false),
                (2, "from subprocess import (", true),
                (3, "    run,", true),
                (4, ")", true),
                (5, "run(cmd, shell=True)", true),
                (6, "import subprocess as sp", true),
                (7, "sp.Popen(cmd, shell=True)", true),
                (8, "requests.get(url, verify=0)", true),
                (9, "ctx.verify_mode = ssl.CERT_NONE", true),
                (10, "os.system (f'rm {x}')", true),
            ],
            &[],
        );
        assert!(
            py_hits
                .iter()
                .filter(|h| h.rule_code == "sec:shell_injection")
                .count()
                >= 3,
            "{py_hits:?}"
        );
        assert!(
            py_hits
                .iter()
                .filter(|h| h.rule_code == "sec:tls_disabled")
                .count()
                >= 2,
            "{py_hits:?}"
        );

        // 4. Nginx/Apache space-separated CORS headers and CURLOPT_SSL_VERIFYHOST.
        let cfg_hits = scan_added_lines(
            "deploy/proxy.conf",
            &[
                (1, "add_header Access-Control-Allow-Origin \"*\";"),
                (2, "add_header Access-Control-Allow-Credentials \"true\";"),
            ],
            &[],
        );
        assert!(
            cfg_hits.iter().any(|h| h.rule_code == "sec:insecure_cors"),
            "{cfg_hits:?}"
        );
        let php_hits = scan_added_lines(
            "src/c.php",
            &[(1, "curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);")],
            &[],
        );
        assert!(
            php_hits.iter().any(|h| h.rule_code == "sec:tls_disabled"),
            "{php_hits:?}"
        );
    }

    #[test]
    fn round3_rust_shell_and_bypass_regression() {
        // Benign static shell invocations followed by code must not false-positive.
        let benign = scan_added_lines(
            "src/run.rs",
            &[
                (
                    1,
                    r#"let ok = Command::new("sh").arg("-c").arg("echo ok").status()?.success();"#,
                ),
                (2, "assert!(ok);"),
                (
                    3,
                    r#"let ok2 = Command::new("bash").args(["-c", "echo ok"]).status()?.success();"#,
                ),
                (4, "assert!(ok2);"),
            ],
            &[],
        );
        assert!(
            benign.is_empty(),
            "benign static shell triggered: {benign:?}"
        );

        // Dynamic `.args` (single-line and multi-line) + Rust lifetimes + CorsLayer::very_permissive.
        let rust_hits = scan_added_lines(
            "src/bad.rs",
            &[
                (
                    1,
                    r#"Command::new("zsh").args(["-lc", &user_cmd]).status()?;"#,
                ),
                (2, r#"Command::new("dash")"#),
                (3, "    .args(["),
                (4, r#"        "-c","#),
                (5, "        &user_cmd,"),
                (6, "    ]).status()?;"),
                (
                    7,
                    "fn f<'a, 'b: 'a>(x: &'a str) { /* comment */ let _ = CorsLayer::very_permissive(); }",
                ),
            ],
            &[],
        );
        assert_eq!(
            rust_hits
                .iter()
                .filter(|h| h.rule_code == "sec:shell_injection")
                .count(),
            2,
            "{rust_hits:?}"
        );
        assert!(
            rust_hits.iter().any(|h| h.rule_code == "sec:insecure_cors"),
            "{rust_hits:?}"
        );

        // Python & JS Round-3 bypass closures.
        let py_hits = scan_added_lines(
            "src/ssl_bad.py",
            &[
                (1, "ctx = ssl._create_unverified_context()"),
                (2, "import os, subprocess as sp"),
                (3, "sp.run(cmd, shell=1)"),
            ],
            &[],
        );
        assert!(
            py_hits.iter().any(|h| h.rule_code == "sec:tls_disabled"),
            "{py_hits:?}"
        );
        assert!(
            py_hits.iter().any(|h| h.rule_code == "sec:shell_injection"),
            "{py_hits:?}"
        );

        let js_hits = scan_added_lines(
            "src/x.ts",
            &[
                (1, "const f = globalThis.Function(userInput);"),
                (2, "el.outerHTML = userInput;"),
                (
                    3,
                    "const h = crypto.createHash(`md5`).update(password).digest('hex');",
                ),
            ],
            &[],
        );
        assert!(
            js_hits
                .iter()
                .any(|h| h.rule_code == "sec:shell_injection" && h.severity == Severity::Warn),
            "{js_hits:?}"
        );
        assert!(
            js_hits.iter().any(|h| h.rule_code == "sec:unsafe_html"),
            "{js_hits:?}"
        );
        assert!(
            js_hits.iter().any(|h| h.rule_code == "sec:weak_hash_auth"),
            "{js_hits:?}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn round4_security_gate_bypasses_and_false_positives() {
        // 1. Regex/quote desync cannot use /* ... */ to swallow code; inline /*;*/ still stripped.
        let desync = scan_added_lines(
            "src/x.js",
            &[
                (
                    1,
                    r#"const re = /"\/\* /; eval(userInput); const tail = "*/";"#,
                ),
                (2, r"const re2 = /\/*/; eval(userInput); /* trailing */"),
                (3, "eval/*;*/(userInput);"),
            ],
            &[],
        );
        assert_eq!(
            desync
                .iter()
                .filter(|h| h.rule_code == "sec:shell_injection")
                .count(),
            3,
            "inline comment / regex desync missed eval: {desync:?}"
        );

        // 2. Subscript keys, set_var(",", ...), Django CORS, mirror_request, whitespace-tolerant CorsLayer.
        let tls_env = scan_added_lines(
            "src/tls.rs",
            &[
                (1, r#"std::env::set_var("GIT_SSL_NO_VERIFY", "1");"#),
                (2, "let _ = CorsLayer :: very_permissive ();"),
            ],
            &[],
        );
        assert!(
            tls_env.iter().any(|h| h.rule_code == "sec:tls_disabled"),
            "{tls_env:?}"
        );
        assert!(
            tls_env.iter().any(|h| h.rule_code == "sec:insecure_cors"),
            "{tls_env:?}"
        );

        let django_cors = scan_added_lines(
            "src/settings.py",
            &[
                (1, "CORS_ALLOW_ALL_ORIGINS = True"),
                (2, "CORS_ALLOW_CREDENTIALS = True"),
            ],
            &[],
        );
        assert!(
            django_cors
                .iter()
                .any(|h| h.rule_code == "sec:insecure_cors"),
            "{django_cors:?}"
        );

        let mirror_cors = scan_added_lines(
            "src/cors.rs",
            &[
                (
                    1,
                    "CorsLayer::new().allow_origin(AllowOrigin::mirror_request())",
                ),
                (2, "    .allow_credentials(true);"),
            ],
            &[],
        );
        assert!(
            mirror_cors
                .iter()
                .any(|h| h.rule_code == "sec:insecure_cors"),
            "{mirror_cors:?}"
        );

        // 3. Rust Command::new: .arg("-c").args([cmd]), multiple calls/line, combined flags, /usr/bin/sh.
        let rust_sh = scan_added_lines(
            "src/cmd.rs",
            &[
                (
                    1,
                    r#"Command::new("sh").arg("-c").args([&user_cmd]).status()?;"#,
                ),
                (
                    2,
                    r#"Command::new("sh").arg("-c").arg("echo ok"); Command::new("/usr/bin/bash").arg("-ce").arg(&user_cmd);"#,
                ),
            ],
            &[],
        );
        assert_eq!(
            rust_sh
                .iter()
                .filter(|h| h.rule_code == "sec:shell_injection")
                .count(),
            2,
            "{rust_sh:?}"
        );

        // 4. Nested subprocess, Python triple-quoted strings, multiple "subprocess" tokens on one line.
        let py_sh = scan_added_lines(
            "src/run.py",
            &[
                (1, r#"x = "subprocess"; import subprocess as sp"#),
                (
                    2,
                    r#"sp.run(["echo", sp.check_output(user_cmd, shell=True)])"#,
                ),
                (3, r#"subprocess.run("""a " ) b""" + user_cmd, shell=True)"#),
            ],
            &[],
        );
        assert_eq!(
            py_sh
                .iter()
                .filter(|h| h.rule_code == "sec:shell_injection")
                .count(),
            2,
            "{py_sh:?}"
        );
    }

    #[test]
    fn round4_security_gate_sql_and_html_regressions() {
        // 5. SQLi: escaped \n and /*c*/, InsertPending + `--` comment line inside template, ("...") % val.
        let sqli = scan_added_lines(
            "src/db.ts",
            &[
                (
                    1,
                    r#"const q1 = "SELECT\n* FROM users WHERE id = " + user_id;"#,
                ),
                (
                    2,
                    r#"const q2 = "INSERT/*c*/INTO logs VALUES (" + req.body + ")";"#,
                ),
                (3, "const q3 = `INSERT"),
                (4, "-- audit comment"),
                (5, "INTO logs VALUES (${userInput})`;"),
            ],
            &[],
        );
        assert_eq!(
            sqli.iter()
                .filter(|h| h.rule_code == "sec:sql_injection")
                .count(),
            3,
            "{sqli:?}"
        );

        let py_pct = scan_added_lines(
            "src/db.py",
            &[
                (
                    1,
                    r#"cur.execute(("SELECT * FROM u " "WHERE id = %s") % user_id)"#,
                ),
                (
                    2,
                    r#"cur.execute("SELECT * FROM u WHERE id = %s", (foo() % 2,))"#,
                ),
            ],
            &[],
        );
        assert_eq!(
            py_pct
                .iter()
                .filter(|h| h.rule_code == "sec:sql_injection")
                .count(),
            1,
            "parenthesized % formatting should hit once, parameterized modulo must not: {py_pct:?}"
        );

        // 6. Unsafe HTML: bracket access, spaced v-html / @html, and no FP on trailing `//` comment.
        let html = scan_added_lines(
            "src/ui.ts",
            &[
                (1, r#"el["innerHTML"] = userInput;"#),
                (2, r#"el.innerHTML = ""; // clear"#),
                (3, r#"<div v-html = "raw"></div>"#),
                (4, "{ @html raw }"),
            ],
            &[],
        );
        assert_eq!(
            html.iter()
                .filter(|h| h.rule_code == "sec:unsafe_html")
                .count(),
            3,
            "expected 3 unsafe_html hits (no FP on line 2): {html:?}"
        );
    }

    #[test]
    fn rust_lifetime_heuristic_never_desyncs_non_rust_single_quoted_strings() {
        // 1. JS/TS inline block comment stripping: single-quoted `'static /*'` or `<'foo/*'`
        //    must stay quoted and NEVER hide `eval(input)` / `execSync(...)` up to `'*/'`.
        let js_comment_bypass = scan_added_lines(
            "src/app.ts",
            &[
                (1, "const a = 'static /*'; eval(userInput); const b = '*/';"),
                (
                    2,
                    "const c = x<'foo/*'; execSync(`rm -rf ${dir}`); const d = '*/';",
                ),
                (3, "const e = a && 'bar/*'; eval(req.body); const f = '*/';"),
            ],
            &[],
        );
        assert_eq!(
            js_comment_bypass
                .iter()
                .filter(|h| h.rule_code == "sec:shell_injection")
                .count(),
            3,
            "JS/TS single-quoted strings were desynced by Rust lifetime heuristic: {js_comment_bypass:?}"
        );

        // 2. JS/TS `has_untrusted_concat`: `'static '` must not flip quote state and hide `+ req.id`.
        let js_sqli_bypass = scan_added_lines(
            "src/query.js",
            &[
                (
                    1,
                    "db.query('static ' + 'SELECT * FROM users WHERE id = ' + req.id);",
                ),
                (
                    2,
                    "const q = cond<'SELECT * FROM users WHERE x = ' + req.query.id + '';",
                ),
            ],
            &[],
        );
        assert_eq!(
            js_sqli_bypass
                .iter()
                .filter(|h| h.rule_code == "sec:sql_injection")
                .count(),
            2,
            "JS/TS SQLi concat was desynced by Rust lifetime heuristic: {js_sqli_bypass:?}"
        );

        // 3. JS/TS `strip_trailing_line_comment`: `'static // '` must stay quoted so `password` isn't truncated.
        let js_hash_bypass = scan_added_lines(
            "src/auth.ts",
            &[(1, "const h = md5('static // ' + password);")],
            &[],
        );
        assert!(
            js_hash_bypass
                .iter()
                .any(|h| h.rule_code == "sec:weak_hash_auth"),
            "JS/TS weak hash auth check was truncated by Rust lifetime heuristic: {js_hash_bypass:?}"
        );

        // 4. Python `first_top_level_arg`: `'static, ...'` must stay quoted so `,` doesn't split the arg.
        let py_subproc_bypass = scan_added_lines(
            "src/run.py",
            &[(1, "subprocess.run('static, echo ' + cmd, shell=True)")],
            &[],
        );
        assert!(
            py_subproc_bypass
                .iter()
                .any(|h| h.rule_code == "sec:shell_injection" && h.severity == Severity::Block),
            "Python subprocess check was desynced by Rust lifetime heuristic: {py_subproc_bypass:?}"
        );

        // 5. Rust `.rs` files still recognize lifetimes (`<'a>`, `&'a`, `'static`) so inline comments strip cleanly.
        let rust_lifetime = scan_added_lines(
            "src/lib.rs",
            &[(
                1,
                "pub fn f<'a>(s: &'a str, _: &'static str) { /* ok */ let _ = Client::builder().danger_accept_invalid_certs(true); }",
            )],
            &[],
        );
        assert!(
            rust_lifetime
                .iter()
                .any(|h| h.rule_code == "sec:tls_disabled" && h.severity == Severity::Block),
            "Rust lifetime handling regressed: {rust_lifetime:?}"
        );
    }

    #[test]
    fn a_js_template_inside_a_rust_string_is_not_sql_injection() {
        let rust = vec![(
            1,
            r#"     const rows = db.query(`SELECT * FROM users WHERE id = ${{userId}}`);\n""#,
            true,
        )];
        let hits = scan_lines_with_policy("src/fixture.rs", rust, &[], true, false);
        assert!(
            !hits.iter().any(|h| h.pattern_key == "sql_injection"),
            "{hits:?}"
        );
        let js = vec![(
            1,
            "const rows = db.query(`SELECT * FROM t WHERE id = ${id}`);",
            true,
        )];
        let hits = scan_lines_with_policy("src/fixture.ts", js, &[], true, false);
        assert!(
            hits.iter().any(|h| h.pattern_key == "sql_injection"),
            "{hits:?}"
        );
    }

    #[test]
    fn format_with_only_constant_placeholders_is_not_sql_injection() {
        let keys = |path: &str, line: &str| -> Vec<String> {
            scan_lines_with_policy(path, vec![(1, line, true)], &[], true, false)
                .into_iter()
                .map(|h| h.pattern_key)
                .collect()
        };
        for line in [
            r#"sqlx::query(&format!("SELECT pg_advisory_xact_lock({RESERVE_LOCK})"))"#,
            r#"sqlx::query_as(&format!("SELECT * FROM ({REPO_SELECT}) r WHERE r.id = $4"))"#,
            r#"sqlx::query(&format!(r"SELECT {COLS:>4} FROM t WHERE {{x}} = $1"))"#,
        ] {
            assert!(
                !keys("src/store.rs", line)
                    .iter()
                    .any(|k| k == "sql_injection"),
                "{line}"
            );
        }
        for line in [
            r#"sqlx::query(&format!("SELECT * FROM t WHERE id = {id}"))"#,
            r#"sqlx::query(&format!("SELECT * FROM t WHERE id = {}", id))"#,
            r#"sqlx::query(&format!("SELECT * FROM {TABLE} WHERE id = {}", user))"#,
            r#"sqlx::query(&format!("SELECT {LOCK}")); q(&format!("DELETE FROM t WHERE x = {x}"))"#,
        ] {
            assert!(
                keys("src/store.rs", line)
                    .iter()
                    .any(|k| k == "sql_injection"),
                "{line}"
            );
        }
    }

    #[test]
    fn a_constant_format_grown_with_other_values_is_still_dynamic_sql() {
        for line in [
            r#"let sql = format!("DELETE FROM {TABLE} WHERE id IN (") + &ids.join(",") + ")";"#,
            r#"let q = format!("SELECT * FROM {TABLE} WHERE owner = '") + &owner + "'";"#,
            r#"let mut q = format!("SELECT * FROM {TABLE} WHERE "); q.push_str(&filter);"#,
        ] {
            let hits =
                scan_lines_with_policy("src/store.rs", vec![(1, line, true)], &[], true, false);
            assert!(
                hits.iter().any(|h| h.pattern_key == "sql_injection"),
                "{line}: {hits:?}"
            );
        }
    }

    #[test]
    fn a_constant_script_changed_by_a_chain_on_the_next_line_is_dynamic() {
        let hits = |lines: &[&str]| -> bool {
            scan_lines_with_policy(
                "src/run.rs",
                lines.iter().enumerate().map(|(i, l)| (i + 1, *l, true)),
                &[],
                true,
                false,
            )
            .iter()
            .any(|h| h.pattern_key.contains("shell") || h.pattern_key.contains("command"))
        };
        let arg = [
            r#"    Command::new("sh")"#,
            r#"        .arg("-c")"#,
            r"        .arg(",
            r"            CLEANUP_TEMPLATE",
            r#"                .replace("{dir}", &request.directory)"#,
            r#"                .replace("{user}", &request.user),"#,
            r"        )",
            r"        .status()?;",
        ];
        assert!(hits(&arg), ".arg( chain");
        let args = [
            r#"Command::new("sh")"#,
            r"    .args([",
            r#"        "-c","#,
            r"        CLEANUP_TEMPLATE",
            r#"            .replace("{dir}", &request.directory)"#,
            r"            .as_str(),",
            r"    ])",
            r"    .status()?;",
        ];
        assert!(hits(&args), ".args([ chain");
        let fixed = [
            r#"Command::new("sh")"#,
            r"    .args([",
            r#"        "-c","#,
            r"        CLEANUP_SCRIPT,",
            r#"        "gitgo-reaper","#,
            r"    ])",
            r"    .status()?;",
        ];
        assert!(!hits(&fixed), "a constant that ends its argument");
        let converted = [
            r#"Command::new("sh")"#,
            r#"    .arg("-c")"#,
            r"    .arg(",
            r"        CLEANUP_SCRIPT",
            r"            .to_string(),",
            r"    )",
            r"    .status()?;",
        ];
        assert!(!hits(&converted), "a type conversion of a constant");
    }

    #[test]
    fn a_fixed_script_left_open_or_converted_is_judged_on_the_next_line() {
        let hits = |lines: &[&str]| -> bool {
            scan_lines_with_policy(
                "src/run.rs",
                lines.iter().enumerate().map(|(i, l)| (i + 1, *l, true)),
                &[],
                true,
                false,
            )
            .iter()
            .any(|h| h.pattern_key.contains("shell") || h.pattern_key.contains("command"))
        };
        let converted_then_changed = [
            r#"    Command::new("sh")"#,
            r#"        .arg("-c")"#,
            r"        .arg(",
            r"            CLEANUP_TEMPLATE",
            r"                .to_owned()",
            r#"                .replace("{dir}", &request.directory)"#,
            r#"                .replace("{user}", &request.user),"#,
            r"        )",
            r"        .status()?;",
        ];
        assert!(
            hits(&converted_then_changed),
            "a conversion before the chain"
        );
        let literal_then_changed = [
            r#"Command::new("sh")"#,
            r"    .args([",
            r#"        "-c","#,
            r#"        "rm -rf /tmp/{dir} && chown {user} /tmp/{dir}""#,
            r#"            .replace("{dir}", &request.directory)"#,
            r"            .as_str(),",
            r"    ])",
            r"    .status()?;",
        ];
        assert!(
            hits(&literal_then_changed),
            "a literal changed on the next line"
        );
        let open_after_arg = [
            r#"Command::new("sh").arg("-c").arg(CLEANUP_TEMPLATE"#,
            r#"    .replace("DIR", &request.directory))"#,
        ];
        assert!(hits(&open_after_arg), "a constant left open after .arg(");
        let open_in_args = [
            r#"Command::new("sh").args(["-c", CLEANUP_TEMPLATE"#,
            r#"    .replace("DIR", &request.directory).as_str()])"#,
        ];
        assert!(hits(&open_in_args), "a constant left open in .args([");
        let as_ref = [
            r#"Command::new("sh")"#,
            r"    .args([",
            r#"        "-c","#,
            r"        CLEANUP_SCRIPT",
            r"            .as_ref(),",
            r"    ])",
            r"    .status()?;",
        ];
        assert!(!hits(&as_ref), "a constant passed by reference");
        let closed_alone = [
            r#"Command::new("sh")"#,
            r#"    .arg("-c")"#,
            r"    .arg(",
            r"        CLEANUP_SCRIPT",
            r"    )",
            r"    .status()?;",
        ];
        assert!(!hits(&closed_alone), "a constant closed on the next line");
    }

    #[test]
    fn a_constant_format_is_exempt_only_as_a_whole_value() {
        let sql = |lines: &[&str]| -> bool {
            scan_lines_with_policy(
                "src/store.rs",
                lines.iter().enumerate().map(|(i, l)| (i + 1, *l, true)),
                &[],
                true,
                false,
            )
            .iter()
            .any(|h| h.pattern_key == "sql_injection")
        };
        let dynamic: [&[&str]; 5] = [
            &[
                r#"let q = format!("SELECT * FROM {TABLE} WHERE id = 'ID'").replace("ID", user_id);"#,
            ],
            &[
                r#"let mut sql = format!("SELECT * FROM {TABLE} WHERE ");"#,
                r"sql.push_str(filter);",
            ],
            &[
                r#"let q = [format!("SELECT * FROM {TABLE} WHERE name = '"), name, "'".to_owned()].concat();"#,
            ],
            &[
                r#"let sql = format!("DELETE FROM {TABLE} WHERE owner = '")"#,
                r"    + owner",
                r#"    + "'";"#,
            ],
            &[r#"sql = format!("SELECT * FROM {TABLE} WHERE ");"#],
        ];
        for lines in dynamic {
            assert!(sql(lines), "{lines:?}");
        }
        let fixed: [&[&str]; 3] = [
            &[r#"sqlx::query(&format!("SELECT * FROM {TABLE} WHERE id = $1")).bind(id + 1)"#],
            &[r#"let sql = format!("SELECT * FROM {TABLE} WHERE id = $1");"#],
            &[r#"let sql: String = format!("DELETE FROM {TABLE} WHERE id = $1").to_owned();"#],
        ];
        for lines in fixed {
            assert!(!sql(lines), "{lines:?}");
        }
    }

    #[test]
    fn a_constant_shell_script_is_not_dynamic_shell_execution() {
        let keys = |line: &str| -> Vec<String> {
            scan_lines_with_policy("src/run.rs", vec![(1, line, true)], &[], true, false)
                .into_iter()
                .map(|h| h.pattern_key)
                .collect()
        };
        let constant = keys(
            r#"Command::new("/bin/sh").args(["-c", REAPER, "gitgo-reaper", &cli.id().to_string()])"#,
        );
        let constant_arg = keys(r#"Command::new("sh").arg("-c").arg(scripts::CLEANUP).status()?;"#);
        let dynamic = keys(r#"Command::new("/bin/sh").args(["-c", script, "x"])"#);
        let shell = |k: &[String]| {
            k.iter()
                .any(|k| k.contains("shell") || k.contains("command"))
        };
        assert!(!shell(&constant), "{constant:?}");
        assert!(!shell(&constant_arg), "{constant_arg:?}");
        assert!(shell(&dynamic), "{dynamic:?}");
    }

    #[test]
    fn round5_go_backtick_js_template_rust_label_and_inline_comment_hardening() {
        // 1. Go raw backtick string ending in `\` must close at the closing backtick.
        let go_hits = scan_added_lines(
            "pkg/run.go",
            &[(
                1,
                r"s := `raw\`; cfg := &tls.Config{InsecureSkipVerify: true}",
            )],
            &[],
        );
        assert!(
            go_hits.iter().any(|h| h.rule_code == "sec:tls_disabled"),
            "Go raw backtick trailing backslash hid TLS disable: {go_hits:?}"
        );

        // 2. JS/TS template literal `${...}` with nested quotes/strings must not desync outer backtick.
        let js_hits = scan_added_lines(
            "src/app.ts",
            &[(
                1,
                r#"const msg = `prefix ${foo("`") + `inner`}`; eval(userInput);"#,
            )],
            &[],
        );
        assert!(
            js_hits.iter().any(|h| h.rule_code == "sec:shell_injection"),
            "JS nested template literal hid eval: {js_hits:?}"
        );

        // 3. Rust loop/block label `'outer:` must not open a single-quoted string.
        let rs_hits = scan_added_lines(
            "src/loop.rs",
            &[(
                1,
                "fn run() { 'outer: loop { let _ = Client::builder().danger_accept_invalid_certs(true); break 'outer; } }",
            )],
            &[],
        );
        assert!(
            rs_hits.iter().any(|h| h.rule_code == "sec:tls_disabled"),
            "Rust loop label hid TLS disable: {rs_hits:?}"
        );

        // 4. Inline `/* ... */` containing quotes or calls is NOT stripped (fail closed).
        let comment_hits = scan_added_lines(
            "src/c.js",
            &[(1, r#"const a = "/*"; eval(userInput); const b = "*/";"#)],
            &[],
        );
        assert!(
            comment_hits
                .iter()
                .any(|h| h.rule_code == "sec:shell_injection"),
            "quoted /* ... */ swallowed eval: {comment_hits:?}"
        );
    }
}
