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
    // Fail closed on block comments or multi-statement lines (`;` followed by more code).
    if line.contains("/*") || line.contains("*/") {
        return false;
    }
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
            let Some(stripped_lines) = strip_js_comments_across_lines(lines) else {
                return false;
            };
            let Some(stripped_line) = stripped_lines.get(line_no.saturating_sub(1)) else {
                return false;
            };
            if stripped_line.trim().is_empty() {
                return false;
            }
            if rule_code == "sec:shell_injection"
                && detail.contains("`.exec(`")
                && is_js_sql_db_exec(stripped_line)
            {
                return true;
            }
            if matches!(rule_code, "sec:sql_injection" | "sec:shell_injection")
                && (detail.contains("template literal") || detail.contains("`.exec(`"))
            {
                let stripped_refs: Vec<&str> = stripped_lines.iter().map(String::as_str).collect();
                return is_js_const_template_line(&stripped_refs, stripped_line, detail);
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
    if has_unquoted_internal_semicolon(code) {
        return false;
    }
    let Some(calls) = extract_all_dot_exec_calls(code) else {
        return false;
    };
    if calls.len() != 1 {
        return false;
    }
    let call_args = calls[0].1;
    // Reject dynamic `+`, `%`, or `.format(` outside string literals.
    if has_unquoted_py_concat(call_args) {
        return false;
    }
    // Require the entire first argument of `.exec(...)` to be a single f-string
    // literal so a dynamic command cannot be masked by another arg or ternary.
    let (first_arg, rest_args) = split_first_call_arg(call_args);
    let Some(mut idents) = extract_single_py_fstring_idents(first_arg) else {
        return false;
    };
    if idents.is_empty() {
        return false;
    }
    if let Some(rest) = rest_args {
        let Some(rest_idents) = extract_py_fstring_idents(rest) else {
            return false;
        };
        idents.extend(rest_idents);
    }
    let consts = collect_py_top_level_literal_consts(lines);
    idents
        .iter()
        .all(|ident| consts.contains(ident) && !py_ident_shadowed_or_mutated(lines, ident))
}

/// Splits `args` at the first unquoted top-level `,` (outside `()`, `[]`, `{}`),
/// returning `(first_arg, rest_after_comma)`.
fn split_first_call_arg(args: &str) -> (&str, Option<&str>) {
    let bytes = args.as_bytes();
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
                b',' if depth == 0 => return (&args[..i], Some(&args[i + 1..])),
                _ => {}
            }
        }
        i += 1;
    }
    (args, None)
}

/// Strips JS/TS `// ...` and multi-line `/* ... */` comments across `lines`
/// (respecting string/template literals), replacing comment text with spaces so
/// line numbers and leading indentation of real code stay preserved.
/// Returns `None` if an unclosed `/*` block comment reaches EOF (fail closed).
fn strip_js_comments_across_lines(lines: &[&str]) -> Option<Vec<String>> {
    let mut out = Vec::with_capacity(lines.len());
    let mut in_block = false;
    for &raw in lines {
        let bytes = raw.as_bytes();
        let mut buf = String::with_capacity(raw.len());
        let mut quote: Option<u8> = None;
        let mut i = 0usize;
        while i < bytes.len() {
            if in_block {
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    in_block = false;
                    buf.push(' ');
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            let b = bytes[i];
            if let Some(q) = quote {
                if b == b'\\' && i + 1 < bytes.len() {
                    let next_char_end = raw[i + 1..]
                        .chars()
                        .next()
                        .map_or(bytes.len(), |c| i + 1 + c.len_utf8());
                    buf.push_str(&raw[i..next_char_end]);
                    i = next_char_end;
                    continue;
                }
                if b == q {
                    quote = None;
                }
                let ch = raw[i..].chars().next()?;
                buf.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if matches!(b, b'\'' | b'"' | b'`') {
                quote = Some(b);
                buf.push(b as char);
                i += 1;
                continue;
            }
            if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                break;
            }
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                in_block = true;
                buf.push(' ');
                i += 2;
                continue;
            }
            let ch = raw[i..].chars().next()?;
            buf.push(ch);
            i += ch.len_utf8();
        }
        out.push(buf);
    }
    (!in_block).then_some(out)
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

/// True if an unquoted `;` has non-whitespace code after it on `code`
/// (i.e. multiple statements on one line).
fn has_unquoted_internal_semicolon(code: &str) -> bool {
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
        } else if b == b';' && !code[i + 1..].trim().is_empty() {
            return true;
        }
        i += 1;
    }
    false
}

/// Extracts every unquoted `.exec(...)` call on `code` as `(dot_idx, args_slice)`.
/// Returns `None` if any `.exec(` call is unclosed on `code`.
fn extract_all_dot_exec_calls(code: &str) -> Option<Vec<(usize, &str)>> {
    let bytes = code.as_bytes();
    let mut calls = Vec::new();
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
            i += 1;
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
            i += 1;
            continue;
        }
        if code[i..].starts_with(".exec(") {
            let start = i + ".exec(".len();
            let rest = &code[start..];
            let rbytes = rest.as_bytes();
            let mut depth = 1usize;
            let mut inner_quote: Option<u8> = None;
            let mut j = 0usize;
            let mut end_rel = None;
            while j < rbytes.len() {
                let rb = rbytes[j];
                if let Some(q) = inner_quote {
                    if rb == b'\\' {
                        j = (j + 2).min(rbytes.len());
                        continue;
                    }
                    if rb == q {
                        inner_quote = None;
                    }
                } else {
                    match rb {
                        b'\'' | b'"' | b'`' => inner_quote = Some(rb),
                        b'(' => depth += 1,
                        b')' => {
                            depth -= 1;
                            if depth == 0 {
                                end_rel = Some(j);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                j += 1;
            }
            let close = end_rel?;
            let args = &rest[..close];
            calls.push((i, args));
            // Also fail closed if a nested `.exec(` appears inside `args`.
            if has_unquoted_dot_exec(args) {
                return None;
            }
            i = start + close + 1;
            continue;
        }
        i += 1;
    }
    Some(calls)
}

fn has_unquoted_dot_exec(code: &str) -> bool {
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
        } else if code[i..].starts_with(".exec(") {
            return true;
        }
        i += 1;
    }
    false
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

/// If `bytes[pos..]` begins a Python f-string (`f"`, `F'`, `rf"`, `fr'`, etc.)
/// not preceded by an identifier byte, returns the prefix length (1 or 2).
fn py_fstring_prefix_len(bytes: &[u8], pos: usize) -> Option<usize> {
    if pos > 0 && is_ident_byte(bytes[pos - 1]) {
        return None;
    }
    let b0 = *bytes.get(pos)?;
    let b1 = *bytes.get(pos + 1)?;
    if matches!(b0, b'f' | b'F') && matches!(b1, b'"' | b'\'') {
        return Some(1);
    }
    if matches!(
        (b0.to_ascii_lowercase(), b1.to_ascii_lowercase()),
        (b'r', b'f') | (b'f', b'r')
    ) && bytes.get(pos + 2).is_some_and(|&q| q == b'"' || q == b'\'')
    {
        return Some(2);
    }
    None
}

/// Parses one Python f-string starting at `pos` in `s`, returning
/// `(end_exclusive, extracted_idents)`. Returns `None` if malformed,
/// triple-quoted, or containing any non-identifier `{...}` expression.
fn parse_py_fstring_at(s: &str, pos: usize) -> Option<(usize, Vec<String>)> {
    let bytes = s.as_bytes();
    let prefix_len = py_fstring_prefix_len(bytes, pos)?;
    let quote_pos = pos + prefix_len;
    let q = bytes[quote_pos];
    // Refuse triple-quoted multi-line f-strings (fail closed).
    if bytes.get(quote_pos + 1) == Some(&q) && bytes.get(quote_pos + 2) == Some(&q) {
        return None;
    }
    let mut idents = Vec::new();
    let mut i = quote_pos + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 1 >= bytes.len() {
                return None;
            }
            i += 2;
            continue;
        }
        if bytes[i] == q {
            return Some((i + 1, idents));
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
            let expr = s[expr_start..expr_end].trim();
            if !is_simple_ident(expr) {
                return None;
            }
            idents.push(expr.to_owned());
            i = expr_end + 1;
            continue;
        }
        if bytes[i] == b'}' {
            if bytes.get(i + 1) == Some(&b'}') {
                i += 2;
                continue;
            }
            return None;
        }
        i += 1;
    }
    None
}

/// Requires `arg` (trimmed) to be a single complete Python f-string literal
/// (regular or raw: `f"..."`, `rf"..."`, `fr"..."`, etc.) with only simple
/// `{IDENT}` interpolations.
fn extract_single_py_fstring_idents(arg: &str) -> Option<Vec<String>> {
    let trimmed = arg.trim();
    let (end, idents) = parse_py_fstring_at(trimmed, 0)?;
    (end == trimmed.len()).then_some(idents)
}

/// Extract every `{IDENT}` inside all Python f-strings (including `rf`/`fr` raw
/// f-strings) in `args`. Returns `None` if any f-string is malformed,
/// triple-quoted, or contains a non-identifier expression.
fn extract_py_fstring_idents(args: &str) -> Option<Vec<String>> {
    let bytes = args.as_bytes();
    let mut idents = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if py_fstring_prefix_len(bytes, i).is_some() {
            let (end, found) = parse_py_fstring_at(args, i)?;
            idents.extend(found);
            i = end;
            continue;
        }
        // Skip non-f string literals so we don't confuse `f"` inside another string.
        let b = bytes[i];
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
    Some(idents)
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
/// `def`/`lambda` parameter (single- or multi-line) anywhere in the file.
fn py_ident_shadowed_or_mutated(lines: &[&str], ident: &str) -> bool {
    let mut top_assignments = 0usize;
    for (line_idx, &raw) in lines.iter().enumerate() {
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
        // Check single-line and multi-line `def foo(...ident...)` / `async def foo(...ident...)`.
        if (code.starts_with("def ") || code.starts_with("async def "))
            && let Some(open) = code.find('(')
        {
            let Some(params) = collect_py_paren_group(lines, line_idx, open) else {
                // Unclosed parameter list: fail closed.
                return true;
            };
            if contains_whole_word(&params, ident) {
                return true;
            }
        }
        // Check `lambda ...ident...:`.
        if let Some(lpos) = code.find("lambda ")
            && let Some(colon) = code[lpos..].find(':')
            && contains_whole_word(&code[lpos + 7..lpos + colon], ident)
        {
            return true;
        }
        // Check `for ident in ...` (loops, comprehensions, generators) and `case ident:` (`match`).
        if has_py_for_binding(lines, line_idx, code, ident)
            || has_py_case_binding(lines, line_idx, code, ident)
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

/// Returns `true` if `code` binds `ident` in a Python `for <target> in ...`
/// clause anywhere outside string literals (statement loops, `async for`, list/
/// dict/set comprehensions, and generator expressions).
fn has_py_for_binding(_lines: &[&str], _line_idx: usize, code: &str, ident: &str) -> bool {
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
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            i += 1;
            continue;
        }
        let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
        if before_ok
            && code[i..].starts_with("for")
            && bytes.get(i + 3).is_some_and(u8::is_ascii_whitespace)
        {
            let rest = &code[i + 4..];
            let target = find_unquoted_keyword(rest, "in").map_or(rest, |in_pos| &rest[..in_pos]);
            if contains_whole_word(target, ident) {
                return true;
            }
            i += 4;
            continue;
        }
        i += 1;
    }
    false
}

/// Returns `true` if `code` is a Python `match`/`case` pattern binding `ident`
/// (e.g. `case TBL:` or `case [a, TBL]:`).
fn has_py_case_binding(_lines: &[&str], _line_idx: usize, code: &str, ident: &str) -> bool {
    let Some(rest) = code.strip_prefix("case") else {
        return false;
    };
    if !rest.as_bytes().first().is_some_and(u8::is_ascii_whitespace) {
        return false;
    }
    let after_case = rest.trim_start();
    let before_colon =
        find_unquoted_byte(after_case, b':').map_or(after_case, |c| &after_case[..c]);
    let pattern =
        find_unquoted_keyword(before_colon, "if").map_or(before_colon, |p| &before_colon[..p]);
    contains_whole_word(pattern, ident)
}

/// Finds the byte offset of whole keyword `kw` in `s` outside single/double quotes.
fn find_unquoted_keyword(s: &str, kw: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let kw_len = kw.len();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i + kw_len <= bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            i += 1;
            continue;
        }
        let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
        let after_ok = i + kw_len == bytes.len() || !is_ident_byte(bytes[i + kw_len]);
        if before_ok && after_ok && s[i..].starts_with(kw) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Collects the contents inside `(...)` starting at `open_in_trimmed` on
/// `lines[start_line]`, scanning across subsequent lines until matching `)`.
fn collect_py_paren_group(
    lines: &[&str],
    start_line: usize,
    open_in_trimmed: usize,
) -> Option<String> {
    let mut out: Vec<u8> = Vec::new();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    for (offset, &raw) in lines[start_line..].iter().enumerate() {
        let code = strip_py_comment(raw).trim();
        let slice = if offset == 0 {
            &code[open_in_trimmed..]
        } else {
            out.push(b' ');
            code
        };
        let bytes = slice.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = quote {
                out.push(b);
                if b == b'\\' && i + 1 < bytes.len() {
                    out.push(bytes[i + 1]);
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
                b'\'' | b'"' => {
                    quote = Some(b);
                    if depth > 0 {
                        out.push(b);
                    }
                }
                b'(' => {
                    if depth > 0 {
                        out.push(b'(');
                    }
                    depth += 1;
                }
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(String::from_utf8_lossy(&out).into_owned());
                    }
                    out.push(b')');
                }
                _ => {
                    if depth > 0 {
                        out.push(b);
                    }
                }
            }
            i += 1;
        }
    }
    None
}

// ---------------------------------------------------------------------------
// JS/TS SQL DB `.exec(` & constant template literal verification
// ---------------------------------------------------------------------------

/// Detect SQL database handle `.exec(...)` (e.g. `db.exec("ALTER TABLE ...")`)
/// which is a database query rather than a shell command execution.
/// Fails closed if the line has multiple statements (`;`), block comments, or
/// more than one `.exec(` call.
fn is_js_sql_db_exec(line: &str) -> bool {
    let trimmed = strip_js_line_comment(line).trim();
    if trimmed.contains("/*") || trimmed.contains("*/") || has_unquoted_internal_semicolon(trimmed)
    {
        return false;
    }
    let Some(calls) = extract_all_dot_exec_calls(trimmed) else {
        return false;
    };
    if calls.len() != 1 {
        return false;
    }
    let (idx, args) = calls[0];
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

fn is_js_const_template_line(lines: &[&str], line: &str, detail: &str) -> bool {
    let code = strip_js_line_comment(line).trim();
    if code.contains("/*") || code.contains("*/") || has_unquoted_internal_semicolon(code) {
        return false;
    }
    // Fail closed if more than one `.exec(` call sits on the line (or one is unclosed).
    let exec_calls = match extract_all_dot_exec_calls(code) {
        Some(calls) if calls.len() <= 1 => calls,
        _ => return false,
    };
    // For `.exec(` findings (or any `.exec(` call on this line), require the
    // ENTIRE first argument of `.exec(...)` to be a single template literal so a
    // dynamic command cannot be masked by a constant template in another arg
    // (e.g. `child_process.exec(userCmd, { cwd: \`/tmp/${SAFE}\` })`).
    if detail.contains("`.exec(`") || exec_calls.len() == 1 {
        let Some(&(_, call_args)) = exec_calls.first() else {
            return false;
        };
        let (first_arg, _) = split_first_call_arg(call_args);
        if !is_single_js_template_literal(first_arg.trim()) {
            return false;
        }
    }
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

/// Returns `true` if `arg` is a single JS template literal `` `...` `` spanning
/// the entire expression (allowing nested `${...}` blocks, rejecting ternaries
/// or trailing tokens outside the closing backtick).
fn is_single_js_template_literal(arg: &str) -> bool {
    let bytes = arg.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'`' {
        return false;
    }
    let mut i = 1usize;
    let mut expr_depth = 0usize;
    let mut inner_quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if expr_depth == 0 {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                expr_depth = 1;
                i += 2;
                continue;
            }
            if b == b'`' {
                return i + 1 == bytes.len();
            }
        } else if let Some(q) = inner_quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                inner_quote = None;
            }
        } else {
            match b {
                b'\'' | b'"' | b'`' => inner_quote = Some(b),
                b'{' => expr_depth += 1,
                b'}' => expr_depth -= 1,
                _ => {}
            }
        }
        i += 1;
    }
    false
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

/// Match `for (const IDENT of ["a", "b", ...])` at statement start on the same
/// line, returning `Some(IDENT)` only when every element inside `[...]` is a
/// pure literal and `)` immediately closes the `for (...)` header (rejecting
/// string-literal lookalikes and chained methods like `["a"].concat(user)`).
fn extract_inline_js_literal_for_of(code: &str) -> Option<String> {
    let trimmed = code.trim_start();
    let after_const = trimmed
        .strip_prefix("for (const ")
        .or_else(|| trimmed.strip_prefix("for(const "))?
        .trim_start();
    let of_pos = after_const.find(" of ")?;
    let var = after_const[..of_pos].trim();
    if !is_simple_ident(var) {
        return None;
    }
    let after_of = after_const[of_pos + 4..].trim_start();
    let rest = after_of.strip_prefix('[')?;
    let close = find_unquoted_byte(rest, b']')?;
    // Require `)` immediately after `]` (optional whitespace only) so chained
    // calls like `["a"].concat(userInput)` fail closed.
    if !rest[close + 1..].trim_start().starts_with(')') {
        return None;
    }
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

/// Fail closed if any `let`/`var`, destructuring, multi-declarator, `for (... of/in ...)`,
/// `catch (...)`, bare arrow param (`IDENT =>`), class/object method param, multi-line
/// parameter list, or non-top-level `const` declares `ident` in the file.
#[allow(
    clippy::too_many_lines,
    reason = "checks all JS/TS shadowing forms across single- and multi-line declarations"
)]
fn js_ident_shadowed(lines: &[&str], ident: &str) -> bool {
    let mut top_const_count = 0usize;
    for (line_idx, &raw) in lines.iter().enumerate() {
        let code = strip_js_line_comment(raw).trim();
        if code.is_empty() {
            continue;
        }
        // Imports mentioning `ident` could bind it.
        if code.starts_with("import ") && contains_whole_word(code, ident) {
            return true;
        }
        // Check every `const`, `let`, or `var` declaration anywhere on the line
        // (including `for (const/let/var ... of/in ...)`, destructuring, and
        // multi-declarator statements like `let a = 1, TBL = ...`).
        if let Some(is_sole_top_const) = check_js_var_decls(lines, line_idx, raw, code, ident) {
            if is_sole_top_const {
                top_const_count += 1;
                if top_const_count > 1 {
                    return true;
                }
            } else {
                return true;
            }
        }
        // Bare arrow parameters: `TBL =>` or `async TBL =>`.
        if has_js_bare_arrow_param(code, ident) {
            return true;
        }
        // Parenthesized parameter lists (single- or multi-line):
        // functions, arrow functions, class/object methods (`foo(TBL) {`), and `catch (TBL)`.
        if has_js_paren_param_or_catch(lines, line_idx, code, ident) {
            return true;
        }
    }
    top_const_count != 1
}

/// Checks all `const`/`let`/`var` keywords on `code`.
/// Returns:
/// - `None` if no declaration on this line binds `ident`,
/// - `Some(true)` if the ONLY binding is a single top-level (indent 0,
///   non-destructured) `const ident = ...` declaration,
/// - `Some(false)` if any shadowing/mutable/destructured/nested binding of `ident` occurs.
fn check_js_var_decls(
    lines: &[&str],
    line_idx: usize,
    raw: &str,
    code: &str,
    ident: &str,
) -> Option<bool> {
    let bytes = code.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    let mut saw_top_const = false;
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
            i += 1;
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
            i += 1;
            continue;
        }
        let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
        if before_ok {
            let matched = [("const", 5usize), ("let", 3usize), ("var", 3usize)]
                .into_iter()
                .find_map(|(kw, kw_len)| {
                    if !code[i..].starts_with(kw) {
                        return None;
                    }
                    let next_byte = bytes.get(i + kw_len).copied();
                    // Keyword must be followed by ASCII whitespace or end-of-line (e.g. `let\nTBL = ...`).
                    match next_byte {
                        None => Some((kw, kw_len)),
                        Some(b) if b.is_ascii_whitespace() => Some((kw, kw_len + 1)),
                        Some(_) => None,
                    }
                });
            if let Some((kw, kw_len)) = matched {
                let after = code[i + kw_len..].trim_start();
                // Support multi-line destructuring, multi-line multi-declarators
                // (`let a = 1,\n  TBL = req.query.tbl;`), and newline-after-keyword (`let\n  TBL = x`).
                let needs_multiline = after.is_empty()
                    || after.starts_with(['{', '['])
                    || after.trim_end().ends_with(',');
                let decl_text = if needs_multiline {
                    collect_js_decl_span(lines, line_idx, after)
                } else {
                    after.to_owned()
                };
                if js_decl_binds_ident(&decl_text, ident) {
                    let is_simple_top_const = kw == "const"
                        && !raw.starts_with([' ', '\t'])
                        && (i == 0 || code[..i].trim() == "export")
                        && !after.starts_with(['{', '['])
                        && after
                            .split(['=', ':', ';', ','])
                            .next()
                            .is_some_and(|n| n.trim() == ident);
                    if is_simple_top_const && !saw_top_const {
                        saw_top_const = true;
                    } else {
                        return Some(false);
                    }
                }
                i += kw_len;
                continue;
            }
        }
        i += 1;
    }
    saw_top_const.then_some(true)
}

fn collect_js_decl_span(lines: &[&str], start_line: usize, first_after: &str) -> String {
    let mut out = String::from(first_after);
    let mut depth = 0i32;
    let scan_str = |s: &str, d: &mut i32| {
        let mut quote: Option<u8> = None;
        let bytes = s.as_bytes();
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
                    b'{' | b'[' | b'(' => *d += 1,
                    b'}' | b']' | b')' => *d -= 1,
                    _ => {}
                }
            }
            i += 1;
        }
    };
    scan_str(first_after, &mut depth);
    let mut expects_more = first_after.is_empty() || first_after.trim_end().ends_with(',');
    for &extra in lines[start_line + 1..].iter().take(24) {
        if depth <= 0 && !expects_more {
            break;
        }
        let cleaned = strip_js_line_comment(extra).trim();
        out.push(' ');
        out.push_str(cleaned);
        scan_str(cleaned, &mut depth);
        expects_more = cleaned.is_empty() || cleaned.ends_with(',');
    }
    out
}

/// Returns `true` if any declarator LHS in `after_kw` (supporting destructuring,
/// multi-declarator `a = 1, TBL = 2`, and `for (... of/in ...)`) binds `ident`.
fn js_decl_binds_ident(after_kw: &str, ident: &str) -> bool {
    let bytes = after_kw.as_bytes();
    let mut quote: Option<u8> = None;
    let mut depth = 0usize;
    let mut in_init = false;
    let mut lhs_start = 0usize;
    let mut i = 0usize;

    let lhs_matches = |raw_lhs: &str| -> bool {
        let trimmed = raw_lhs.trim();
        if trimmed.is_empty() {
            return false;
        }
        if trimmed.starts_with(['{', '[']) {
            // Destructuring pattern: `{ TBL }`, `{ a: TBL }`, `[a, TBL]`.
            contains_whole_word(trimmed, ident)
        } else {
            // Plain binding (strip optional TypeScript `: Type` annotation).
            let name = trimmed.split(':').next().unwrap_or(trimmed).trim();
            name == ident
        }
    };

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
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' | b'`' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                if depth == 0 {
                    // End of enclosing `for (...)` header.
                    if !in_init && lhs_matches(&after_kw[lhs_start..i]) {
                        return true;
                    }
                    return false;
                }
                depth -= 1;
            }
            b'=' if depth == 0
                && !in_init
                && bytes.get(i + 1) != Some(&b'=')
                && bytes.get(i + 1) != Some(&b'>') =>
            {
                if lhs_matches(&after_kw[lhs_start..i]) {
                    return true;
                }
                in_init = true;
            }
            b',' if depth == 0 => {
                if !in_init && lhs_matches(&after_kw[lhs_start..i]) {
                    return true;
                }
                in_init = false;
                lhs_start = i + 1;
            }
            b';' if depth == 0 => {
                if !in_init && lhs_matches(&after_kw[lhs_start..i]) {
                    return true;
                }
                return false;
            }
            b' ' | b'\t' if depth == 0 && !in_init => {
                let tail = &after_kw[i..];
                if tail.starts_with(" of ")
                    || tail.starts_with(" in ")
                    || tail.starts_with("\tof ")
                    || tail.starts_with("\tin ")
                {
                    return lhs_matches(&after_kw[lhs_start..i]);
                }
            }
            _ => {}
        }
        i += 1;
    }
    !in_init && lhs_matches(&after_kw[lhs_start..])
}

/// Detects unquoted bare arrow parameter `IDENT =>` (including `async IDENT =>`).
fn has_js_bare_arrow_param(code: &str, ident: &str) -> bool {
    let bytes = code.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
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
        } else if b == b'=' && bytes[i + 1] == b'>' {
            let before = code[..i].trim_end();
            let param_start = before
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                .map_or(0, |pos| pos + 1);
            let param = &before[param_start..];
            if param == ident {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Detects single-line and multi-line parameter lists for functions, arrows,
/// class/object methods (`foo(TBL) {`), and `catch (TBL)`.
fn has_js_paren_param_or_catch(lines: &[&str], line_idx: usize, code: &str, ident: &str) -> bool {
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
            i += 1;
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'(' {
            let before = code[..i].trim_end();
            let word_start = before
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                .map_or(0, |pos| pos + 1);
            let prev_word = &before[word_start..];
            let is_control_kw = matches!(prev_word, "if" | "while" | "for" | "switch" | "with");
            let is_catch = prev_word == "catch";
            let is_fn_header = prev_word == "function"
                || before.ends_with("function*")
                || before
                    .strip_suffix(prev_word)
                    .is_some_and(|head| head.trim_end().ends_with("function"));

            let Some((params, tail)) = collect_js_paren_group_and_tail(lines, line_idx, i) else {
                // Unclosed paren on a declaration header: fail closed if ident appears after `(`.
                if (is_fn_header || is_catch) && contains_whole_word(&code[i + 1..], ident) {
                    return true;
                }
                i += 1;
                continue;
            };
            let tail_trimmed = tail.trim_start();
            let is_arrow = tail_is_arrow_or_body(tail_trimmed, true);
            let is_method_body = !is_control_kw
                && !prev_word.is_empty()
                && !matches!(prev_word, "return" | "throw" | "await" | "typeof" | "new")
                && tail_is_arrow_or_body(tail_trimmed, false);
            if (is_catch || is_fn_header || is_arrow || is_method_body)
                && contains_whole_word(&params, ident)
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Returns `true` if `tail` (the code immediately following `)` of a parameter list)
/// starts with `=>` (when `arrow_only`) or `{` (when `!arrow_only`), allowing an
/// optional TS `: ReturnType` annotation in between.
fn tail_is_arrow_or_body(tail: &str, arrow_only: bool) -> bool {
    let t = tail.trim_start();
    if t.starts_with("=>") {
        return true;
    }
    if !arrow_only && t.starts_with('{') {
        return true;
    }
    // Optional TypeScript return type `: Foo<Bar> =>` or `: Foo<Bar> {`.
    if let Some(rest) = t.strip_prefix(':') {
        let bytes = rest.as_bytes();
        let mut angle = 0usize;
        let mut paren = 0usize;
        let mut brace = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'<' => angle += 1,
                b'>' if i > 0 && bytes[i - 1] == b'=' && angle == 0 && paren == 0 && brace == 0 => {
                    return true;
                }
                b'>' => angle = angle.saturating_sub(1),
                b'(' => paren += 1,
                b')' => paren = paren.saturating_sub(1),
                b'{' if angle == 0 && paren == 0 && brace == 0 => return !arrow_only,
                b'{' => brace += 1,
                b'}' => brace = brace.saturating_sub(1),
                b';' if angle == 0 && paren == 0 && brace == 0 => return false,
                _ => {}
            }
            i += 1;
        }
    }
    false
}

/// Scans across lines from `(` at `open_in_trimmed` on `lines[start_line]` to
/// its matching `)`, returning `(inside_parens, tail_on_closing_line)`.
fn collect_js_paren_group_and_tail(
    lines: &[&str],
    start_line: usize,
    open_in_trimmed: usize,
) -> Option<(String, String)> {
    let mut out: Vec<u8> = Vec::new();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    for (offset, &raw) in lines[start_line..].iter().take(48).enumerate() {
        let code = strip_js_line_comment(raw).trim();
        let slice = if offset == 0 {
            &code[open_in_trimmed..]
        } else {
            out.push(b' ');
            code
        };
        let bytes = slice.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = quote {
                out.push(b);
                if b == b'\\' && i + 1 < bytes.len() {
                    out.push(bytes[i + 1]);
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
                b'\'' | b'"' | b'`' => {
                    quote = Some(b);
                    if depth > 0 {
                        out.push(b);
                    }
                }
                b'(' => {
                    if depth > 0 {
                        out.push(b'(');
                    }
                    depth += 1;
                }
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        let mut tail = slice[i + 1..].trim().to_owned();
                        if tail.is_empty()
                            && let Some(&next_line) = lines.get(start_line + offset + 1)
                        {
                            strip_js_line_comment(next_line)
                                .trim()
                                .clone_into(&mut tail);
                        }
                        return Some((String::from_utf8_lossy(&out).into_owned(), tail));
                    }
                    out.push(b')');
                }
                _ => {
                    if depth > 0 {
                        out.push(b);
                    }
                }
            }
            i += 1;
        }
    }
    None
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

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "covers all MED-2 multi-exec, comment, semicolon, Python, and JS shadowing bypasses"
    )]
    fn med2_const_eval_fails_closed_on_multi_exec_comments_semicolons_and_shadowing_bypasses() {
        // 1. Multiple `.exec(` calls, `;` statement separator, or block comment `/*` on line.
        for bad_line in [
            "db.exec(\"SELECT 1\"); cp.exec(`rm -rf ${userInput}`);",
            "db.exec(\"SELECT 1\") && cp.exec(`rm -rf ${userInput}`)",
            "db.exec(\"SELECT 1\") /* comment */",
        ] {
            let src = [bad_line];
            assert!(
                !is_provably_constant_interpolation(
                    "src/db.ts",
                    &src,
                    1,
                    "sec:shell_injection",
                    "line 1: dynamic shell command execution via interpolated `.exec(`",
                ),
                "must fail closed on: {bad_line}"
            );
        }

        let py_multi = [
            "SDK_REQUIREMENT = \"anthropic>=2.0.0,<3\"",
            "def _spawn(evil):",
            "    sb.process.exec(f\"pip install '{SDK_REQUIREMENT}'\"); sb.process.exec(evil)",
            "    sb.process.exec(f\"pip install '{SDK_REQUIREMENT}'\") or sb.process.exec(evil)",
        ];
        for line_no in [3, 4] {
            assert!(
                !is_provably_constant_interpolation(
                    "run.py",
                    &py_multi,
                    line_no,
                    "sec:shell_injection",
                    "line: dynamic shell command execution via interpolated `.exec(`",
                ),
                "python multi-call line {line_no} must fail closed"
            );
        }

        // 2. Python multi-line `def` parameter shadowing.
        let py_multiline_def = [
            "SDK_REQUIREMENT = \"anthropic>=2.0.0,<3\"",
            "def _spawn(",
            "    timeout,",
            "    SDK_REQUIREMENT,",
            "):",
            "    sb.process.exec(f\"pip install -q '{SDK_REQUIREMENT}'\")",
        ];
        assert!(!is_provably_constant_interpolation(
            "run.py",
            &py_multiline_def,
            6,
            "sec:shell_injection",
            "line 6: dynamic shell command execution via interpolated `.exec(`",
        ));

        // 3. JS/TS shadowing bypasses: bare arrow param, class/object method, multi-line
        // param list, `catch (TBL)`, `for (const/let/var TBL of/in ...)`, destructuring,
        // and multi-declarator lines.
        let js_bypasses: &[(&str, &[&str], usize)] = &[
            (
                "bare arrow param",
                &[
                    "const TBL = \"users\";",
                    "const q = TBL => db.prepare(`SELECT * FROM ${TBL}`);",
                ],
                2,
            ),
            (
                "class method param",
                &[
                    "const TBL = \"users\";",
                    "class Repo {",
                    "  query(TBL: string) {",
                    "    return db.prepare(`SELECT * FROM ${TBL}`);",
                    "  }",
                    "}",
                ],
                4,
            ),
            (
                "multi-line param list",
                &[
                    "const TBL = \"users\";",
                    "function run(",
                    "  db: DatabaseSync,",
                    "  TBL: string,",
                    ") {",
                    "  return db.prepare(`SELECT * FROM ${TBL}`);",
                    "}",
                ],
                6,
            ),
            (
                "catch binding",
                &[
                    "const TBL = \"users\";",
                    "try { run(); } catch (TBL) {",
                    "  db.prepare(`SELECT * FROM ${TBL}`);",
                    "}",
                ],
                3,
            ),
            (
                "for-of binding",
                &[
                    "const TBL = \"users\";",
                    "for (const TBL of untrusted) {",
                    "  db.prepare(`SELECT * FROM ${TBL}`);",
                    "}",
                ],
                3,
            ),
            (
                "for-in let binding",
                &[
                    "const TBL = \"users\";",
                    "for (let TBL in untrusted) {",
                    "  db.prepare(`SELECT * FROM ${TBL}`);",
                    "}",
                ],
                3,
            ),
            (
                "object destructuring",
                &[
                    "const TBL = \"users\";",
                    "function run(req: any) {",
                    "  const { TBL } = req.body;",
                    "  return db.prepare(`SELECT * FROM ${TBL}`);",
                    "}",
                ],
                4,
            ),
            (
                "array destructuring",
                &[
                    "const TBL = \"users\";",
                    "function run(args: string[]) {",
                    "  const [TBL] = args;",
                    "  return db.prepare(`SELECT * FROM ${TBL}`);",
                    "}",
                ],
                4,
            ),
            (
                "multi-declarator line",
                &[
                    "const TBL = \"users\";",
                    "function run(x: string) {",
                    "  let a = 1, TBL = x;",
                    "  return db.prepare(`SELECT * FROM ${TBL}`);",
                    "}",
                ],
                4,
            ),
        ];
        for (label, src, line_no) in js_bypasses {
            assert!(
                !is_provably_constant_interpolation(
                    "src/db.ts",
                    src,
                    *line_no,
                    "sec:sql_injection",
                    "dynamic SQL query built with JS/TS template literal `${...}` interpolation",
                ),
                "JS shadowing bypass `{label}` must fail closed"
            );
        }
    }

    #[test]
    fn round2_const_eval_closes_multiline_comments_declarators_for_of_exec_and_py_comprehension() {
        // 1a. Multi-line `/* ... */` wrapping a fake top-level const must NOT be harvested.
        let commented_const = &[
            "/*",
            "const TBL = \"users\";",
            "*/",
            "function run(TBL: string) {",
            "  return db.prepare(`SELECT * FROM ${TBL}`);",
            "}",
        ];
        assert!(!is_provably_constant_interpolation(
            "src/db.ts",
            commented_const,
            5,
            "sec:sql_injection",
            "dynamic SQL query built with JS/TS template literal `${...}` interpolation",
        ));

        // 1b. Block comment containing `)` inside multi-line param list must not hide shadowing param.
        let comment_paren = &[
            "const TBL = \"users\";",
            "function q(",
            "  a /* 1) */,",
            "  TBL: string",
            ") {",
            "  return db.prepare(`SELECT * FROM ${TBL}`);",
            "}",
        ];
        assert!(!is_provably_constant_interpolation(
            "src/db.ts",
            comment_paren,
            6,
            "sec:sql_injection",
            "dynamic SQL query built with JS/TS template literal `${...}` interpolation",
        ));

        // 2. Multi-line multi-declarator (`let a = 1,\n  TBL = req.query.tbl;`) must be caught.
        let multiline_decl = &[
            "const TBL = \"users\";",
            "function run(req: any) {",
            "  let a = 1,",
            "    TBL = req.query.tbl;",
            "  return db.prepare(`SELECT * FROM ${TBL}`);",
            "}",
        ];
        assert!(!is_provably_constant_interpolation(
            "src/db.ts",
            multiline_decl,
            5,
            "sec:sql_injection",
            "dynamic SQL query built with JS/TS template literal `${...}` interpolation",
        ));

        // 3a. `for (const ...)` inside a string literal must not authorize interpolation.
        let string_for_of = &[
            "function run(col: string) {",
            "  return log(\"for (const col of ['a'])\", db.prepare(`SELECT * FROM ${col}`));",
            "}",
        ];
        assert!(!is_provably_constant_interpolation(
            "src/db.ts",
            string_for_of,
            2,
            "sec:sql_injection",
            "dynamic SQL query built with JS/TS template literal `${...}` interpolation",
        ));

        // 3b. Chained `.concat(userInput)` after literal array in `for..of` must fail closed.
        let concat_for_of =
            &["for (const col of [\"a\"].concat(userInput)) db.prepare(`SELECT ${col}`);"];
        assert!(!is_provably_constant_interpolation(
            "src/db.ts",
            concat_for_of,
            1,
            "sec:sql_injection",
            "dynamic SQL query built with JS/TS template literal `${...}` interpolation",
        ));

        // 4a. JS `.exec(userCmd, { cwd: \`/tmp/${SAFE}\` })` must fail closed.
        let js_exec_dynamic_first = &[
            "const SAFE = \"build\";",
            "child_process.exec(userCmd, { cwd: `/tmp/${SAFE}` });",
        ];
        assert!(!is_provably_constant_interpolation(
            "src/run.ts",
            js_exec_dynamic_first,
            2,
            "sec:shell_injection",
            "dynamic command passed to `.exec(`",
        ));
    }

    #[test]
    fn round2_const_eval_closes_python_exec_and_comprehension_bypasses() {
        // 4b. Python `.exec(user_cmd, cwd=f"/app/{SAFE}")`, ternary, `rf"{user_cmd}"`,
        //     and comprehension shadowing must all fail closed.
        for (label, py_src) in [
            (
                "dynamic first arg with constant cwd",
                &[
                    "SAFE = \"build\"",
                    "sb.process.exec(user_cmd, cwd=f\"/app/{SAFE}\")",
                ][..],
            ),
            (
                "ternary first arg",
                &[
                    "SAFE = \"build\"",
                    "sb.process.exec(f\"cmd {SAFE}\" if cond else user_cmd)",
                ][..],
            ),
            (
                "raw f-string with dynamic ident",
                &[
                    "SAFE = \"build\"",
                    "sb.process.exec(rf\"{user_cmd}\", cwd=f\"{SAFE}\")",
                ][..],
            ),
            (
                "comprehension shadowing",
                &[
                    "SDK_REQUIREMENT = \"stripe==12.0.0\"",
                    "res = [sb.process.exec(f\"pip install {SDK_REQUIREMENT}\") for SDK_REQUIREMENT in user_pkgs]",
                ][..],
            ),
        ] {
            assert!(
                !is_provably_constant_interpolation(
                    "scripts/run.py",
                    py_src,
                    2,
                    "sec:shell_injection",
                    "dynamic command passed to `.exec(`",
                ),
                "Python bypass `{label}` must fail closed"
            );
        }
    }
}
