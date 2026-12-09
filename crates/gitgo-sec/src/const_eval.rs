//! Conservative, fail-closed static constant-interpolation verifier.
//!
//! Security scanners that operate line-by-line (e.g. flagging Python
//! `obj.exec(f"...")` or JS/TS ``db.prepare(`...${X}...`)``) cannot see
//! module-level constant literal declarations, inline literal-array loops, or
//! literal-only ternary expressions. This module verifies, strictly within the
//! same source file and with zero external assumptions, whether every
//! interpolated expression on a flagged line is provably a compile-time literal
//! constant — eliminating real false positives (such as
//! `SDK_REQUIREMENT = "anthropic>=2.0.0,<3"` followed by
//! `sb.process.exec(f"pip install -q '{SDK_REQUIREMENT}'")`) while preserving
//! 100% of dynamic/untrusted injection detections.

use std::collections::HashSet;
use std::path::Path;

/// Returns `true` only when a `sec:shell_injection` or `sec:sql_injection`
/// finding at 1-based `line_no` in `lines` is provably safe:
///
/// 1. **Python `.exec(f"...")` with module-level string/number literals**:
///    Every `{IDENT}` interpolated into the f-string is assigned exactly once at
///    module top-level to a pure literal, never reassigned, never imported, and
///    never shadowed by a function parameter.
/// 2. **JS/TS SQL database `.exec(...)` misclassified as shell execution**:
///    A `sec:shell_injection` finding from `.exec(` on a database receiver
///    (`db.exec`, `database.exec`, `sqlite.exec`, `conn.exec`, `tx.exec`) whose
///    first argument starts with a SQL statement (`SELECT`, `INSERT`, `UPDATE`,
///    `DELETE`, `ALTER TABLE`, `CREATE TABLE`, `CREATE INDEX`, `DROP TABLE`,
///    `PRAGMA`) is a SQL call (independently governed by `sec:sql_injection`),
///    not a shell command.
/// 3. **JS/TS template-literal SQL/exec with provably constant expressions**:
///    Every `${expr}` on the flagged line is one of:
///    - a ternary `cond ? "lit1" : "lit2"` where both branches are pure literals;
///    - an inline `for (const X of ["lit1", "lit2", ...])` variable on the same
///      line whose array elements are all pure literals; or
///    - a module-level `const X = <pure literal>` never shadowed by any `let`,
///      `var`, or parameter of the same name in the file.
///
/// Any ambiguity, dynamic concatenation, call expression, or non-literal value
/// returns `false` (fail closed: finding stays blocking).
pub fn is_provably_constant_interpolation(
    path: &str,
    lines: &[&str],
    line_no: usize,
    rule_code: &str,
    detail: &str,
) -> bool {
    let Some(line) = lines.get(line_no.saturating_sub(1)).copied() else {
        return false;
    };
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    match ext.as_str() {
        "py" | "pyw" if rule_code == "sec:shell_injection" && detail.contains("`.exec(`") => {
            is_python_const_fstring_exec(lines, line)
        }
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts" => {
            if rule_code == "sec:shell_injection"
                && detail.contains("`.exec(`")
                && is_js_sql_db_exec(line)
            {
                return true;
            }
            if matches!(rule_code, "sec:sql_injection" | "sec:shell_injection")
                && (detail.contains("template literal") || detail.contains("`.exec(`"))
            {
                return is_js_const_template_line(lines, line);
            }
            false
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Python constant f-string verification
// ---------------------------------------------------------------------------

fn is_python_const_fstring_exec(lines: &[&str], line: &str) -> bool {
    let code = strip_py_comment(line).trim();
    let Some(call_args) = extract_dot_exec_args(code) else {
        return false;
    };
    // Reject dynamic `+`, `%`, or `.format(` outside string literals.
    if has_unquoted_py_concat(call_args) {
        return false;
    }
    let Some(idents) = extract_py_fstring_idents(call_args) else {
        return false;
    };
    if idents.is_empty() {
        return false;
    }
    let consts = collect_py_top_level_literal_consts(lines);
    idents
        .iter()
        .all(|ident| consts.contains(ident) && !py_ident_shadowed_or_mutated(lines, ident))
}

fn strip_py_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'\'' || b == b'"' {
            quote = Some(b);
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

/// Extract the argument slice inside the first `.exec(...)` call on `code`.
fn extract_dot_exec_args(code: &str) -> Option<&str> {
    let idx = code.find(".exec(")?;
    let start = idx + ".exec(".len();
    let rest = &code[start..];
    let bytes = rest.as_bytes();
    let mut depth = 1usize;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                quote = None;
            }
        } else {
            match b {
                b'\'' | b'"' | b'`' => quote = Some(b),
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&rest[..i]);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn has_unquoted_py_concat(args: &str) -> bool {
    let bytes = args.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'\'' || b == b'"' {
            quote = Some(b);
        } else if matches!(b, b'+' | b'%') || args[i..].starts_with(".format(") {
            return true;
        }
        i += 1;
    }
    false
}

/// Extract every `{IDENT}` inside all Python f-strings in `args`.
/// Returns `None` if any f-string is malformed, contains a non-identifier
/// expression (calls, indexing, dots, format specs, operators), or if there is
/// no f-string at all.
fn extract_py_fstring_idents(args: &str) -> Option<Vec<String>> {
    let bytes = args.as_bytes();
    let mut idents = Vec::new();
    let mut found_fstring = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if (b == b'f' || b == b'F')
            && bytes.get(i + 1).is_some_and(|&q| q == b'"' || q == b'\'')
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
        {
            let q = bytes[i + 1];
            // Refuse triple-quoted multi-line f-strings (fail closed).
            if bytes.get(i + 2) == Some(&q) && bytes.get(i + 3) == Some(&q) {
                return None;
            }
            found_fstring = true;
            i += 2;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == q {
                    closed = true;
                    i += 1;
                    break;
                }
                if bytes[i] == b'{' {
                    if bytes.get(i + 1) == Some(&b'{') {
                        i += 2;
                        continue;
                    }
                    let expr_start = i + 1;
                    let mut expr_end = expr_start;
                    while expr_end < bytes.len() && bytes[expr_end] != b'}' {
                        if bytes[expr_end] == b'{' {
                            return None;
                        }
                        expr_end += 1;
                    }
                    if expr_end >= bytes.len() {
                        return None;
                    }
                    let expr = args[expr_start..expr_end].trim();
                    if !is_simple_ident(expr) {
                        return None;
                    }
                    idents.push(expr.to_owned());
                    i = expr_end + 1;
                    continue;
                }
                i += 1;
            }
            if !closed {
                return None;
            }
            continue;
        }
        // Skip non-f string literals so we don't confuse `f"` inside another string.
        if b == b'"' || b == b'\'' {
            let q = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    found_fstring.then_some(idents)
}

/// Collect top-level (indent 0) Python bindings assigned to a pure string or
/// numeric literal (`NAME = "lit"` or `NAME: str = "lit"`). Any name assigned
/// more than once at top level is disqualified.
fn collect_py_top_level_literal_consts(lines: &[&str]) -> HashSet<String> {
    let mut consts = HashSet::new();
    let mut seen_any = HashSet::new();
    for &raw in lines {
        if raw.starts_with([' ', '\t']) {
            continue;
        }
        let code = strip_py_comment(raw).trim_end();
        if code.is_empty() {
            continue;
        }
        let Some(eq_idx) = find_single_eq(code) else {
            continue;
        };
        let lhs = code[..eq_idx].trim();
        let name = lhs.split(':').next().unwrap_or(lhs).trim();
        if !is_simple_ident(name) {
            continue;
        }
        let rhs = code[eq_idx + 1..].trim();
        if !seen_any.insert(name.to_owned()) {
            // Assigned more than once at module scope: never treat as constant.
            consts.remove(name);
            continue;
        }
        if is_pure_py_literal(rhs) {
            consts.insert(name.to_owned());
        }
    }
    consts
}

fn is_pure_py_literal(rhs: &str) -> bool {
    if is_pure_quoted_literal(rhs) {
        return true;
    }
    // Raw string `r"..."` or `r'...'` (no interpolation).
    if let Some(rest) = rhs.strip_prefix('r').or_else(|| rhs.strip_prefix('R'))
        && is_pure_quoted_literal(rest)
    {
        return true;
    }
    is_pure_number_literal(rhs)
}

/// Returns `true` if `ident` is reassigned anywhere (indented or unindented
/// augmented assignment), imported, bound by a `for` loop, or declared as a
/// `def`/`lambda` parameter anywhere in the file.
fn py_ident_shadowed_or_mutated(lines: &[&str], ident: &str) -> bool {
    let mut top_assignments = 0usize;
    for &raw in lines {
        let code = strip_py_comment(raw).trim();
        if code.is_empty() {
            continue;
        }
        // Check imports mentioning `ident`.
        if (code.starts_with("import ") || code.starts_with("from "))
            && contains_whole_word(code, ident)
        {
            return true;
        }
        // Check `def foo(...ident...)` or `async def foo(...ident...)`.
        if (code.starts_with("def ") || code.starts_with("async def "))
            && let Some(open) = code.find('(')
            && let Some(close) = code[open..].rfind(')')
            && contains_whole_word(&code[open + 1..open + close], ident)
        {
            return true;
        }
        // Check `lambda ...ident...:`.
        if let Some(lpos) = code.find("lambda ")
            && let Some(colon) = code[lpos..].find(':')
            && contains_whole_word(&code[lpos + 7..lpos + colon], ident)
        {
            return true;
        }
        // Check `for ident in ...` or `with ... as ident:`.
        if (code.starts_with("for ") || code.starts_with("async for "))
            && let Some(in_pos) = code.find(" in ")
            && contains_whole_word(&code[..in_pos], ident)
        {
            return true;
        }
        if let Some(as_pos) = code.find(" as ")
            && contains_whole_word(&code[as_pos + 4..], ident)
        {
            return true;
        }
        // Check `global ident` / `nonlocal ident`.
        if (code.starts_with("global ") || code.starts_with("nonlocal "))
            && contains_whole_word(code, ident)
        {
            return true;
        }
        // Check assignments (`=` / `+=` at top paren depth 0, or walrus `:=` at any depth).
        if let Some(eq_idx) = find_any_assign_eq(code) {
            let lhs = code[..eq_idx].trim();
            let lhs_name = lhs.split(':').next().unwrap_or(lhs).trim();
            if contains_whole_word(lhs_name, ident) {
                if raw.starts_with([' ', '\t']) || !is_simple_ident(lhs_name) {
                    return true;
                }
                top_assignments += 1;
                if top_assignments > 1 {
                    return true;
                }
            }
        }
    }
    top_assignments != 1
}

// ---------------------------------------------------------------------------
// JS/TS SQL DB `.exec(` & constant template literal verification
// ---------------------------------------------------------------------------

/// Detect SQL database handle `.exec(...)` (e.g. `db.exec("ALTER TABLE ...")`)
/// which is a database query rather than a shell command execution.
fn is_js_sql_db_exec(line: &str) -> bool {
    let trimmed = line.trim();
    let Some(idx) = trimmed.find(".exec(") else {
        return false;
    };
    let before = trimmed[..idx].trim_end();
    let recv = before
        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(
        recv.as_str(),
        "db" | "database" | "sqlite" | "conn" | "connection" | "tx" | "trx" | "client" | "pool"
    ) {
        return false;
    }
    let Some(args) = extract_dot_exec_args(trimmed) else {
        return false;
    };
    let arg_trimmed = args
        .trim_start()
        .trim_start_matches(['`', '"', '\''])
        .trim_start()
        .to_ascii_uppercase();
    [
        "SELECT ",
        "INSERT ",
        "UPDATE ",
        "DELETE ",
        "ALTER TABLE ",
        "CREATE TABLE ",
        "CREATE INDEX ",
        "CREATE UNIQUE INDEX ",
        "DROP TABLE ",
        "DROP INDEX ",
        "PRAGMA ",
        "BEGIN",
        "COMMIT",
        "ROLLBACK",
    ]
    .iter()
    .any(|kw| arg_trimmed.starts_with(kw))
}

fn is_js_const_template_line(lines: &[&str], line: &str) -> bool {
    let code = strip_js_line_comment(line).trim();
    let Some(exprs) = extract_js_template_exprs(code) else {
        return false;
    };
    if exprs.is_empty() {
        return false;
    }
    // Fail closed if dynamic `+` concatenation sits outside template/string literals on the line.
    if has_unquoted_js_plus(code) {
        return false;
    }
    let inline_loop_const = extract_inline_js_literal_for_of(code);
    let file_consts = collect_js_top_level_literal_consts(lines);

    exprs.iter().all(|expr| {
        let expr = expr.trim();
        if is_pure_js_literal_ternary(expr) {
            return true;
        }
        if let Some(ref loop_var) = inline_loop_const
            && expr == loop_var
        {
            return true;
        }
        is_simple_ident(expr) && file_consts.contains(expr) && !js_ident_shadowed(lines, expr)
    })
}

fn strip_js_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
        } else if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn has_unquoted_js_plus(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
        } else if b == b'+' {
            return true;
        }
        i += 1;
    }
    false
}

/// Extract every `${...}` expression from `code` (handling multi-line template
/// lines that may start mid-template without an opening backtick on `code`).
fn extract_js_template_exprs(code: &str) -> Option<Vec<String>> {
    let bytes = code.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] == b'$' && bytes[i + 1] == b'{' {
            let start = i + 2;
            let mut j = start;
            let mut depth = 1usize;
            let mut quote: Option<u8> = None;
            while j < bytes.len() && depth > 0 {
                let b = bytes[j];
                if let Some(q) = quote {
                    if b == b'\\' {
                        j = (j + 2).min(bytes.len());
                        continue;
                    }
                    if b == q {
                        quote = None;
                    }
                } else {
                    match b {
                        b'\'' | b'"' | b'`' => quote = Some(b),
                        b'{' => depth += 1,
                        b'}' => depth -= 1,
                        _ => {}
                    }
                }
                if depth > 0 {
                    j += 1;
                }
            }
            if depth != 0 {
                return None;
            }
            out.push(code[start..j].trim().to_owned());
            i = j + 1;
        } else {
            i += 1;
        }
    }
    Some(out)
}

/// Match `cond ? <pure literal> : <pure literal>` where NEITHER branch contains
/// dynamic variables or interpolation (e.g. `known ? "AND device = ?" : ""`).
fn is_pure_js_literal_ternary(expr: &str) -> bool {
    let Some(q_idx) = find_unquoted_byte(expr, b'?') else {
        return false;
    };
    let after_q = &expr[q_idx + 1..];
    let Some(colon_idx) = find_unquoted_byte(after_q, b':') else {
        return false;
    };
    let then_branch = after_q[..colon_idx].trim();
    let else_branch = after_q[colon_idx + 1..].trim();
    is_pure_js_literal(then_branch) && is_pure_js_literal(else_branch)
}

/// Match `for (const IDENT of ["a", "b", ...])` on the same line, returning
/// `Some(IDENT)` only when every element inside `[...]` is a pure literal.
fn extract_inline_js_literal_for_of(code: &str) -> Option<String> {
    let for_pos = code
        .find("for (const ")
        .or_else(|| code.find("for(const "))?;
    let after_const = code[for_pos..].split_once("const ")?.1.trim_start();
    let of_pos = after_const.find(" of ")?;
    let var = after_const[..of_pos].trim();
    if !is_simple_ident(var) {
        return None;
    }
    let after_of = after_const[of_pos + 4..].trim_start();
    let rest = after_of.strip_prefix('[')?;
    let close = find_unquoted_byte(rest, b']')?;
    let elems = &rest[..close];
    let mut count = 0usize;
    for part in split_unquoted_commas(elems) {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        if !is_pure_js_literal(item) {
            return None;
        }
        count += 1;
    }
    (count > 0).then(|| var.to_owned())
}

fn collect_js_top_level_literal_consts(lines: &[&str]) -> HashSet<String> {
    let mut consts = HashSet::new();
    for &raw in lines {
        if raw.starts_with([' ', '\t']) {
            continue;
        }
        let code = strip_js_line_comment(raw).trim();
        let rest = code
            .strip_prefix("export const ")
            .or_else(|| code.strip_prefix("const "));
        let Some(rest) = rest else {
            continue;
        };
        let Some(eq_idx) = find_single_eq(rest) else {
            continue;
        };
        let lhs = rest[..eq_idx].trim();
        let name = lhs.split(':').next().unwrap_or(lhs).trim();
        if !is_simple_ident(name) {
            continue;
        }
        let rhs = rest[eq_idx + 1..]
            .trim()
            .trim_end_matches(';')
            .trim()
            .strip_suffix(" as const")
            .unwrap_or(rest[eq_idx + 1..].trim().trim_end_matches(';').trim())
            .trim();
        if is_pure_js_literal(rhs) {
            consts.insert(name.to_owned());
        }
    }
    consts
}

/// Fail closed if any `let`/`var`, parameter list, or non-top-level `const`
/// declares the same identifier in the file.
fn js_ident_shadowed(lines: &[&str], ident: &str) -> bool {
    let mut top_const_count = 0usize;
    for &raw in lines {
        let code = strip_js_line_comment(raw).trim();
        if code.is_empty() {
            continue;
        }
        if let Some(rest) = code
            .strip_prefix("let ")
            .or_else(|| code.strip_prefix("var "))
            .or_else(|| code.strip_prefix("export let "))
            .or_else(|| code.strip_prefix("export var "))
            && rest
                .split(['=', ':', ';', ','])
                .next()
                .is_some_and(|n| n.trim() == ident)
        {
            return true;
        }
        if let Some(rest) = code
            .strip_prefix("const ")
            .or_else(|| code.strip_prefix("export const "))
            && rest
                .split(['=', ':', ';', ','])
                .next()
                .is_some_and(|n| n.trim() == ident)
        {
            if raw.starts_with([' ', '\t']) {
                return true;
            }
            top_const_count += 1;
            if top_const_count > 1 {
                return true;
            }
        }
        if (code.contains("function ") || code.contains("=>"))
            && let Some(open) = code.find('(')
            && let Some(close) = code[open..].find(')')
            && contains_whole_word(&code[open + 1..open + close], ident)
        {
            return true;
        }
    }
    top_const_count != 1
}

fn is_pure_js_literal(raw: &str) -> bool {
    is_pure_quoted_literal(raw) || is_pure_number_literal(raw)
}

// ---------------------------------------------------------------------------
// Shared lexical helpers
// ---------------------------------------------------------------------------

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_simple_ident(s: &str) -> bool {
    !s.is_empty() && s.as_bytes()[0].is_ascii_alphabetic() && s.bytes().all(is_ident_byte)
        || (s.len() >= 2 && s.as_bytes()[0] == b'_' && s.bytes().all(is_ident_byte))
}

fn contains_whole_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = haystack[from..].find(word) {
        let pos = from + rel;
        let end = pos + word.len();
        let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let after_ok = end >= bytes.len() || !is_ident_byte(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        from = pos + 1;
    }
    false
}

/// True for a single single-quoted or double-quoted literal with no unescaped
/// matching quote inside (e.g. `"anthropic>=2.0.0,<3"`, `""`, `'foo'`).
fn is_pure_quoted_literal(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 2 {
        return false;
    }
    let q = bytes[0];
    if q != b'"' && q != b'\'' {
        return false;
    }
    if bytes[bytes.len() - 1] != q {
        return false;
    }
    let mut i = 1usize;
    while i < bytes.len() - 1 {
        if bytes[i] == b'\\' {
            if i + 1 >= bytes.len() - 1 {
                return false;
            }
            i += 2;
            continue;
        }
        if bytes[i] == q {
            return false;
        }
        i += 1;
    }
    true
}

fn is_pure_number_literal(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'_' | b'.'))
        && s.bytes().any(|b| b.is_ascii_digit())
}

fn find_single_eq(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                quote = None;
            }
        } else {
            match b {
                b'\'' | b'"' | b'`' => quote = Some(b),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b'=' if depth == 0
                    && bytes.get(i + 1) != Some(&b'=')
                    && bytes.get(i + 1) != Some(&b'>')
                    && (i == 0
                        || !matches!(
                            bytes[i - 1],
                            b'!' | b'<' | b'>' | b':' | b'+' | b'-' | b'*' | b'/'
                        )) =>
                {
                    return Some(i);
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn find_any_assign_eq(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                quote = None;
            }
        } else {
            match b {
                b'\'' | b'"' | b'`' => quote = Some(b),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b'=' if bytes.get(i + 1) != Some(&b'=')
                    && bytes.get(i + 1) != Some(&b'>')
                    && (i == 0 || !matches!(bytes[i - 1], b'!' | b'<' | b'>')) =>
                {
                    // Keyword arguments inside calls (`func(timeout=180)`) are at depth > 0
                    // and are not variable assignments; walrus `:=` assigns at any depth.
                    let is_walrus = i > 0 && bytes[i - 1] == b':';
                    if depth == 0 || is_walrus {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn find_unquoted_byte(s: &str, target: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
        } else if b == target {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn split_unquoted_commas(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
        } else if b == b',' {
            parts.push(&s[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_const_fstring_exec_allows_module_literal_and_blocks_all_dynamic_cases() {
        let safe = [
            "SDK_REQUIREMENT = \"anthropic>=2.0.0,<3\"",
            "def _spawn():",
            "    sb.process.exec(f\"pip install -q '{SDK_REQUIREMENT}'\", timeout=180)",
        ];
        assert!(is_provably_constant_interpolation(
            "daytona_webhook.py",
            &safe,
            3,
            "sec:shell_injection",
            "line 3: dynamic shell command execution via interpolated `.exec(`",
        ));

        // Adversarial 1: env var RHS (not a literal) MUST remain blocking.
        let from_env = [
            "SDK_REQUIREMENT = os.environ['SDK']",
            "def _spawn():",
            "    sb.process.exec(f\"pip install -q '{SDK_REQUIREMENT}'\")",
        ];
        assert!(!is_provably_constant_interpolation(
            "daytona_webhook.py",
            &from_env,
            3,
            "sec:shell_injection",
            "line 3: dynamic shell command execution via interpolated `.exec(`",
        ));

        // Adversarial 2: reassigned variable MUST remain blocking.
        let reassigned = [
            "SDK_REQUIREMENT = \"anthropic>=2.0.0,<3\"",
            "def _spawn(user_pkg):",
            "    SDK_REQUIREMENT = user_pkg",
            "    sb.process.exec(f\"pip install -q '{SDK_REQUIREMENT}'\")",
        ];
        assert!(!is_provably_constant_interpolation(
            "daytona_webhook.py",
            &reassigned,
            4,
            "sec:shell_injection",
            "line 4: dynamic shell command execution via interpolated `.exec(`",
        ));

        // Adversarial 3: shadowed by function parameter MUST remain blocking.
        let shadowed = [
            "SDK_REQUIREMENT = \"anthropic>=2.0.0,<3\"",
            "def _spawn(SDK_REQUIREMENT):",
            "    sb.process.exec(f\"pip install -q '{SDK_REQUIREMENT}'\")",
        ];
        assert!(!is_provably_constant_interpolation(
            "daytona_webhook.py",
            &shadowed,
            3,
            "sec:shell_injection",
            "line 3: dynamic shell command execution via interpolated `.exec(`",
        ));

        // Adversarial 3b: walrus `:=` inside expression MUST remain blocking.
        let walrus = [
            "SDK_REQUIREMENT = \"anthropic>=2.0.0,<3\"",
            "def _spawn(req):",
            "    if (SDK_REQUIREMENT := req.args.get('pkg')):",
            "        sb.process.exec(f\"pip install -q '{SDK_REQUIREMENT}'\", timeout=180)",
        ];
        assert!(!is_provably_constant_interpolation(
            "daytona_webhook.py",
            &walrus,
            4,
            "sec:shell_injection",
            "line 4: dynamic shell command execution via interpolated `.exec(`",
        ));

        // Adversarial 4: mixing a constant and a dynamic variable MUST remain blocking.
        let mixed = [
            "SDK_REQUIREMENT = \"anthropic>=2.0.0,<3\"",
            "def _spawn(extra):",
            "    sb.process.exec(f\"pip install '{SDK_REQUIREMENT}' {extra}\")",
        ];
        assert!(!is_provably_constant_interpolation(
            "daytona_webhook.py",
            &mixed,
            3,
            "sec:shell_injection",
            "line 3: dynamic shell command execution via interpolated `.exec(`",
        ));

        // Adversarial 5: dynamic `+` concat MUST remain blocking.
        let concat = [
            "SDK_REQUIREMENT = \"anthropic>=2.0.0,<3\"",
            "def _spawn(extra):",
            "    sb.process.exec(f\"pip install '{SDK_REQUIREMENT}'\" + extra)",
        ];
        assert!(!is_provably_constant_interpolation(
            "daytona_webhook.py",
            &concat,
            3,
            "sec:shell_injection",
            "line 3: dynamic shell command execution via interpolated `.exec(`",
        ));
    }

    #[test]
    fn js_ts_const_templates_and_db_exec_allow_provable_constants_and_block_injections() {
        // 1. db.exec(`ALTER TABLE ... ${col}`) with inline literal array
        let db_lines = [
            "function migrate(db: DatabaseSync) {",
            "  for (const col of [\"mailbox\", \"binding\", \"device\"]) if (!otp.has(col)) db.exec(`ALTER TABLE otp_challenges ADD COLUMN ${col} TEXT`);",
            "}",
        ];
        assert!(is_provably_constant_interpolation(
            "src/server/db.ts",
            &db_lines,
            2,
            "sec:shell_injection",
            "line 2: dynamic shell command execution via interpolated `.exec(`",
        ));
        assert!(is_provably_constant_interpolation(
            "src/server/db.ts",
            &db_lines,
            2,
            "sec:sql_injection",
            "line 2: dynamic SQL query built with JS/TS template literal `${...}` interpolation",
        ));

        // 2. Module-level numeric const in SQL LIMIT and pure literal ternary
        let otp_lines = [
            "const LIVE_CODES = 3;",
            "function query(d: DatabaseSync, known: string | null) {",
            "  d.prepare(`SELECT id FROM otp ORDER BY created_at DESC LIMIT ${LIVE_CODES}`);",
            "  d.prepare(`SELECT * FROM otp WHERE mailbox = ? ${known ? \"AND device = ?\" : \"\"}`);",
            "}",
        ];
        assert!(is_provably_constant_interpolation(
            "src/server/otp.ts",
            &otp_lines,
            3,
            "sec:sql_injection",
            "line 3: dynamic SQL query built with JS/TS template literal `${...}` interpolation",
        ));
        assert!(is_provably_constant_interpolation(
            "src/server/otp.ts",
            &otp_lines,
            4,
            "sec:sql_injection",
            "line 4: dynamic SQL query built with multi-line template literal `${...}` interpolation",
        ));

        // Adversarial 1: real SQL injection MUST stay blocking!
        let sqli = [
            "function getUser(db: DatabaseSync, id: string) {",
            "  return db.prepare(`SELECT * FROM users WHERE id = ${id}`).get();",
            "}",
        ];
        assert!(!is_provably_constant_interpolation(
            "src/users.ts",
            &sqli,
            2,
            "sec:sql_injection",
            "line 2: dynamic SQL query built with JS/TS template literal `${...}` interpolation",
        ));

        // Adversarial 2: ternary with a non-literal branch MUST stay blocking!
        let bad_ternary = [
            "function q(db: DatabaseSync, filter: string) {",
            "  return db.prepare(`SELECT * FROM users ${filter ? filter : \"\"}`);",
            "}",
        ];
        assert!(!is_provably_constant_interpolation(
            "src/users.ts",
            &bad_ternary,
            2,
            "sec:sql_injection",
            "line 2: dynamic SQL query built with JS/TS template literal `${...}` interpolation",
        ));

        // Adversarial 3: child_process.exec with user input MUST stay blocking!
        let rce = [
            "function run(dir: string) {",
            "  cp.exec(`ls ${dir}`);",
            "}",
        ];
        assert!(!is_provably_constant_interpolation(
            "src/run.ts",
            &rce,
            2,
            "sec:shell_injection",
            "line 2: dynamic shell command execution via interpolated `.exec(`",
        ));
    }
}
