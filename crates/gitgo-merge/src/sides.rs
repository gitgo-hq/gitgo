//! Checks that read both sides of a merge. A result can apply without a
//! conflict and still be broken in a way neither side was:
//!
//! * a JSON, TOML or YAML file that parsed on the target and no longer does,
//!   or an object that now has a key twice (`malformed`, `duplicate_key`);
//! * a code file whose brackets balanced on both sides and do not after the
//!   merge (`unbalanced`);
//! * a name one side stopped defining that the other side starts to use: a
//!   function renamed on the target while the branch adds calls to it
//!   (`dangling_reference`);
//! * a `Cargo.lock` that lists one package twice (`duplicate_package`), and
//!   a lock file both sides changed (`lockfile_merged`);
//! * commits that declare a breaking change (`breaking_change`);
//! * new uses of a name the result marks deprecated (`deprecated_use`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;

use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};

use crate::comments;
use crate::gate::Problem;
use crate::git::{Change, Repo, clip};
use crate::policy::Policy;
use crate::{Error, Oid};

/// Files larger than this are not read.
const MAX_TEXT: u64 = 4 << 20;
/// Changed files read per side, at most.
const MAX_FILES: usize = 2000;
/// Names looked up in the result, at most.
const MAX_NAMES: usize = 40;

/// Searches of the merged tree for those names, [`MAX_NAMES`] at a time.
const NAME_SEARCHES: usize = 3;
/// Bytes read per check, at most: a fork years behind its target changes
/// thousands of files, and the rest go unread.
const BUDGET: u64 = 96 << 20;
/// Code files larger than this are not read for names (generated code).
const MAX_CODE: u64 = 1 << 20;

/// Whether dependency lockfiles in this merge are also checked by an external
/// dependency scanner (such as `gitgo check --deps`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DepsCheckMode {
    /// No external dependency check ran.
    #[default]
    Unchecked,
    /// Offline dependency checks ran, without OSV security advisory lookups.
    Offline,
    /// Online dependency checks (including OSV security advisory lookups) ran.
    Online,
}

/// Runs every check for merging `tip` into `target`, giving `result`
/// (`result == tip` for a fast-forward). A check that can hold the branch
/// and cannot finish (git failed, or ran out of time) is an error: the
/// train defers the branch and never merges it unchecked. A check that only
/// ever warns reports that it could not run as a warning.
pub fn check(
    repo: &Repo,
    policy: &Policy,
    target: &Oid,
    tip: &Oid,
    result: &Oid,
) -> Result<Vec<Problem>, Error> {
    check_with_deps_mode(repo, policy, target, tip, result, DepsCheckMode::Unchecked)
}

/// Like [`check`], with an explicit [`DepsCheckMode`] indicating whether an
/// external dependency scanner (offline or online OSV lookup) also runs.
pub fn check_with_deps_mode(
    repo: &Repo,
    policy: &Policy,
    target: &Oid,
    tip: &Oid,
    result: &Oid,
    deps_check: DepsCheckMode,
) -> Result<Vec<Problem>, Error> {
    let mut problems = Vec::new();
    let merged = result != tip;
    let base = repo.merge_bases(target, tip)?.into_iter().next();
    files(
        repo,
        policy,
        base.as_ref(),
        target,
        tip,
        result,
        merged,
        deps_check,
        &mut problems,
    )?;
    if !policy.allow_breaking {
        breaking(repo, target, tip, &mut problems)?;
    }
    if let Some(base) = base {
        names(
            repo,
            policy,
            &base,
            target,
            tip,
            result,
            merged,
            &mut problems,
        )?;
    }
    Ok(problems)
}

// ---------------------------------------------------------------------------
// Files the merge leaves malformed.

/// How a file is read for structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Json,
    Toml,
    Yaml,
    /// Code whose brackets must balance.
    Code,
}

fn kind(path: &str) -> Option<Kind> {
    let base = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let ext = base.rsplit_once('.').map_or("", |(_, e)| e);
    match ext {
        "json" | "jsonc" => Some(Kind::Json),
        // `.eslintrc`, `.babelrc`: JSON, or YAML ([`kind_for`]).
        "eslintrc" | "babelrc" | "jshintrc" | "swcrc" if base.starts_with('.') => Some(Kind::Json),
        "toml" => Some(Kind::Toml),
        "lock" if base == "cargo.lock" || base == "poetry.lock" || base == "uv.lock" => {
            Some(Kind::Toml)
        }
        "yaml" | "yml" => Some(Kind::Yaml),
        "rs" | "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs" | "go" | "java"
        | "kt" | "kts" | "scala" | "swift" | "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh"
        | "cs" | "php" | "dart" | "py" | "css" | "scss" | "less" => Some(Kind::Code),
        _ => None,
    }
}

/// [`kind`], with an extensionless rc file (`.eslintrc`) read as YAML
/// unless it starts like JSON.
fn kind_for(path: &str, text: &str) -> Option<Kind> {
    let k = kind(path)?;
    let t = text.trim_start_matches('\u{feff}').trim_start();
    Some(
        if rc_name(path) && !t.is_empty() && !t.starts_with(['{', '/']) {
            Kind::Yaml
        } else {
            k
        },
    )
}

/// A dotfile with no extension (`.eslintrc`): [`kind_for`] may read it as
/// YAML whatever its name says.
fn rc_name(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|b| b.starts_with('.') && !b[1..].contains('.'))
}

/// A structured file too big or too deep to parse ([`level`] reads it as
/// fine): reported as not checked.
fn unparsed(kind: Kind, text: &str) -> bool {
    kind != Kind::Code
        && (nesting(text, kind == Kind::Json) > MAX_NESTING
            || (kind == Kind::Yaml
                && (text.len().saturating_mul(yaml_depth(text)) > YAML_WORK
                    || yaml_flow_too_complex(text))))
}

/// Test data that may be broken on purpose: `tests/fixtures/bad.json`.
fn fixture(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.split('/').any(|part| {
        matches!(
            part,
            "fixtures" | "fixture" | "testdata" | "test-data" | "test_data" | "__fixtures__"
        )
    }) || ["invalid", "malformed", "broken", "bad"]
        .iter()
        .any(|w| lower.rsplit('/').next().unwrap_or(&lower).contains(w))
}

/// How well a text reads as its kind: 2 strictly, 1 only leniently (JSON
/// with comments or trailing commas), 0 not at all, with the line of the
/// first error.
fn level(kind: Kind, path: &str, text: &str) -> (u8, Option<usize>) {
    // Editors on Windows start files with a byte-order mark; readers skip it.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // A template (cookiecutter, Helm, Jinja) is not data until filled in.
    if kind != Kind::Code && templated(path, text) {
        return (2, None);
    }
    data_level(kind, path, text)
}

/// [`level`] for a text read as data, template markers or not.
fn data_level(kind: Kind, path: &str, text: &str) -> (u8, Option<usize>) {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // Parsers slow down past a few hundred levels (a 200 KB YAML flow
    // sequence nested 100 000 deep took minutes), and libyaml's cost grows
    // with tokens times depth (a 4 MB YAML nested 250 deep in blocks takes
    // minutes): not parsed. A YAML file is still read line by line for a
    // top-level key written twice, which drops a whole section, so padding
    // a file past the limit does not hide one.
    if unparsed(kind, text) {
        return match kind {
            Kind::Yaml => yaml_top_twice(text).map_or((2, None), |line| (0, Some(line))),
            _ => (2, None),
        };
    }
    match kind {
        Kind::Json => match json_dups(text) {
            Ok(_) => (2, None),
            Err(line) => match json_dups(&jsonc_to_json(text)) {
                Ok(_) => (1, Some(line)),
                Err(_) => (0, Some(line)),
            },
        },
        Kind::Toml => match toml::from_str::<toml::Table>(text) {
            Ok(_) => (2, None),
            // Too deep for the parser is not the same as wrong.
            Err(e) if too_deep(&e.to_string()) => (2, None),
            Err(e) => (0, Some(e.span().map_or(0, |s| line_at(text, s.start)))),
        },
        Kind::Yaml => match yaml_ok(text) {
            YamlCheck::Ok => (2, None),
            YamlCheck::TooDeep => yaml_top_twice(text).map_or((2, None), |line| (0, Some(line))),
            YamlCheck::Err(line) => (0, Some(line)),
        },
        Kind::Code => (u8::from(balanced(path, text)) * 2, None),
    }
}

/// A path or text with template markers outside GitHub's `${{ … }}`
/// expressions (which sit inside YAML strings and parse as they are). A
/// marker inside a string (`"Hello {{name}}"` in a locale file) is text:
/// the file is still data, and still checked.
fn templated(path: &str, text: &str) -> bool {
    if path.contains("{{") || path.contains("{%") {
        return true;
    }
    let mut rest = text;
    let mut plain = String::new();
    while let Some(i) = rest.find("${{") {
        plain.push_str(&rest[..i]);
        rest = rest[i..].find("}}").map_or("", |j| &rest[i + j + 2..]);
    }
    plain.push_str(rest);
    if !plain.contains("{{") && !plain.contains("{%") {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".json") || lower.ends_with(".jsonc") || lower.ends_with(".json5") {
        return marker_outside_strings(&plain, false);
    }
    if lower.ends_with(".toml") {
        return marker_outside_strings(&plain, true);
    }
    // YAML: a template puts its markers where a value or a line starts
    // (`a: {{ .Values.x }}`, `{{- if … }}`); `Hello {{name}}` is a plain
    // string. Jinja's `{% … %}` is never data. A comment (`# owner: {{ team
    // }}`) is neither.
    plain.lines().any(|l| {
        let l = yaml_uncommented(l);
        let t = l.trim_start();
        let t = t.strip_prefix("- ").unwrap_or(t).trim_start();
        t.starts_with("{{")
            || t.contains("{%")
            || t.split_once(':')
                .is_some_and(|(_, v)| v.trim_start().starts_with("{{"))
    })
}

/// A YAML line without its comment: from a `#` that starts the line or
/// follows a space or tab.
fn yaml_uncommented(line: &str) -> &str {
    let b = line.as_bytes();
    (0..b.len())
        .find(|&i| b[i] == b'#' && (i == 0 || b[i - 1] == b' ' || b[i - 1] == b'\t'))
        .map_or(line, |i| &line[..i])
}

/// Whether `{{` or `{%` stands outside the double-quoted (and with
/// `single`, single-quoted) strings and the comments of `text`: TOML's `#`
/// with `single`, JSONC's `//` and `/* */` without.
fn marker_outside_strings(text: &str, single: bool) -> bool {
    let b = text.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
    let to_line_end = |i: usize| {
        b[i..]
            .iter()
            .position(|&c| c == b'\n')
            .map_or(b.len(), |n| i + n)
    };
    while i < b.len() {
        match quote {
            Some(q) => {
                if b[i] == b'\\' && q == b'"' {
                    i += 1;
                } else if b[i] == q || b[i] == b'\n' {
                    quote = None;
                }
            }
            None => {
                if b[i] == b'"' || (single && b[i] == b'\'') {
                    quote = Some(b[i]);
                } else if (single && b[i] == b'#')
                    || (!single && b[i] == b'/' && b.get(i + 1) == Some(&b'/'))
                {
                    i = to_line_end(i);
                    continue;
                } else if !single && b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                    i = text[i + 2..].find("*/").map_or(b.len(), |n| i + 2 + n + 2);
                    continue;
                } else if b[i] == b'{' && matches!(b.get(i + 1), Some(b'{' | b'%')) {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Brackets nested deeper than this are not parsed.
const MAX_NESTING: usize = 256;

/// The deepest `[`/`{` nesting in `text`. In JSON, brackets inside strings
/// do not count; elsewhere they do (a quote in a YAML plain scalar is not a
/// string, and an overcount only skips a file).
fn nesting(text: &str, json: bool) -> usize {
    let (mut depth, mut max) = (0usize, 0usize);
    let (mut in_string, mut escaped) = (false, false);
    for b in text.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' if json => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                max = max.max(depth);
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    max
}

/// Bytes times depth past which a YAML file is not parsed.
const YAML_WORK: usize = 64 << 20;
const YAML_MAX_FLOW_TOKENS: usize = 200_000;
const YAML_MAX_FLOW_WORK: usize = 2_000_000;

/// How deep a YAML file nests: brackets, or blocks by indentation.
fn yaml_depth(text: &str) -> usize {
    let indent = text
        .lines()
        .map(|l| l.len() - l.trim_start_matches([' ', '-', '?']).len())
        .max()
        .unwrap_or(0);
    nesting(text, false).max(indent / 2 + 1)
}

/// Guards against `saphyr-parser` flow-collection lookahead blowup on
/// deeply nested or comma-flooded flow payloads.
fn yaml_flow_too_complex(text: &str) -> bool {
    let mut depth = 0usize;
    let mut flow_tokens = 0usize;
    let mut flow_work = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for line in text.lines() {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut prev_allows_quote = true;
        let mut prev_was_space = true;
        while i < bytes.len() {
            let b = bytes[i];
            if in_double {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_double = false;
                    prev_allows_quote = false;
                    prev_was_space = false;
                }
                i += 1;
                continue;
            }
            if in_single {
                if b == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    in_single = false;
                    prev_allows_quote = false;
                    prev_was_space = false;
                }
                i += 1;
                continue;
            }
            if b == b'#' && prev_was_space {
                break;
            }
            match b {
                b'"' if prev_allows_quote => in_double = true,
                b'\'' if prev_allows_quote => in_single = true,
                b'[' | b'{' => {
                    depth += 1;
                    flow_tokens = flow_tokens.saturating_add(1);
                    flow_work = flow_work.saturating_add(depth);
                }
                b']' | b'}' => {
                    if depth > 0 {
                        flow_tokens = flow_tokens.saturating_add(1);
                        flow_work = flow_work.saturating_add(depth);
                        depth -= 1;
                        if depth == 0 {
                            flow_tokens = 0;
                            flow_work = 0;
                        }
                    }
                }
                b',' | b':' | b'?' if depth > 0 => {
                    flow_tokens = flow_tokens.saturating_add(1);
                    flow_work = flow_work.saturating_add(depth);
                }
                _ => {}
            }
            if flow_tokens > YAML_MAX_FLOW_TOKENS || flow_work > YAML_MAX_FLOW_WORK {
                return true;
            }
            prev_was_space = matches!(b, b' ' | b'\t');
            prev_allows_quote = matches!(b, b' ' | b'\t' | b':' | b'[' | b'{' | b',' | b'-' | b'?');
            i += 1;
        }
    }
    false
}

fn starts_block_scalar(line: &str) -> Option<usize> {
    let trimmed = yaml_uncommented(line).trim_end_matches([' ', '\t']);
    let value = trimmed
        .split_once(':')
        .map(|(_, v)| v.trim_start_matches([' ', '\t']))
        .or_else(|| {
            trimmed
                .trim_start_matches(' ')
                .strip_prefix("- ")
                .map(|v| v.trim_start_matches([' ', '\t']))
        })?;
    let first = value.as_bytes().first().copied()?;
    if !matches!(first, b'|' | b'>') {
        return None;
    }
    let after = &value[1..];
    if after
        .bytes()
        .all(|b| matches!(b, b'+' | b'-' | b'1'..=b'9'))
        && after.len() <= 2
    {
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        let digit = after
            .bytes()
            .find(|b| matches!(b, b'1'..=b'9'))
            .map(|b| usize::from(b - b'0'));
        Some(indent.saturating_add(digit.unwrap_or(1)))
    } else {
        None
    }
}

fn scan_yaml_delimiters(
    line: &str,
    depth: &mut usize,
    in_single: &mut bool,
    in_double: &mut bool,
    escaped: &mut bool,
) {
    let bytes = line.as_bytes();
    let mut idx = 0usize;
    let mut prev_allows_quote = true;
    let mut prev_was_space = true;
    while idx < bytes.len() {
        let b = bytes[idx];
        if *in_double {
            if *escaped {
                *escaped = false;
            } else if b == b'\\' {
                *escaped = true;
            } else if b == b'"' {
                *in_double = false;
                prev_allows_quote = false;
                prev_was_space = false;
            }
            idx += 1;
            continue;
        }
        if *in_single {
            if b == b'\'' {
                if bytes.get(idx + 1) == Some(&b'\'') {
                    idx += 2;
                    continue;
                }
                *in_single = false;
                prev_allows_quote = false;
                prev_was_space = false;
            }
            idx += 1;
            continue;
        }
        if b == b'#' && prev_was_space {
            break;
        }
        match b {
            b'"' if prev_allows_quote => *in_double = true,
            b'\'' if prev_allows_quote => *in_single = true,
            b'[' | b'{' => *depth += 1,
            b']' | b'}' => *depth = depth.saturating_sub(1),
            _ => {}
        }
        prev_was_space = matches!(b, b' ' | b'\t');
        prev_allows_quote = matches!(b, b' ' | b'\t' | b':' | b'[' | b'{' | b',' | b'-' | b'?');
        idx += 1;
    }
}

/// The line of a top-level key written a second time in one YAML document,
/// read line by line in one pass (for files too big or deep to parse).
/// Lines inside a flow `[ ]`/`{ }` or block scalar (`|`/`>`) that spans lines
/// are skipped, and each `---` starts a new document.
fn yaml_top_twice(text: &str) -> Option<usize> {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut block_min: Option<usize> = None;
    let mut block_indent: Option<usize> = None;
    for (i, line) in text.lines().enumerate() {
        if let Some(min) = block_min {
            let spaces = line.bytes().take_while(|&b| b == b' ').count();
            let blank = line.bytes().all(|b| b == b' ' || b == b'\t');
            if blank || spaces >= block_indent.unwrap_or(min) {
                if !blank && block_indent.is_none() {
                    block_indent = Some(spaces);
                }
                continue;
            }
            block_min = None;
            block_indent = None;
        }
        let open = depth > 0 || in_single || in_double;
        scan_yaml_delimiters(
            line,
            &mut depth,
            &mut in_single,
            &mut in_double,
            &mut escaped,
        );
        if open {
            continue;
        }
        if line.starts_with("---") || line.starts_with("...") {
            seen.clear();
            depth = 0;
            in_single = false;
            in_double = false;
            escaped = false;
            continue;
        }
        if let Some(key) = top_key(line)
            && key != "<<"
            && !seen.insert(key)
        {
            return Some(i + 1);
        }
        if depth == 0 && !in_single && !in_double {
            block_min = starts_block_scalar(line);
            block_indent = None;
        }
    }
    None
}

/// A YAML line's key when it starts at the margin: `key:` then a space or
/// the end of the line, or a quoted key whole.
fn top_key(line: &str) -> Option<&str> {
    let first = line.chars().next()?;
    if first.is_whitespace()
        || matches!(
            first,
            '#' | '-' | '{' | '[' | '?' | '%' | '&' | '*' | '!' | '|' | '>' | '@' | '`'
        )
    {
        return None;
    }
    let colon_then = |rest: &str| rest.is_empty() || rest.starts_with([' ', '\t']);
    if first == '"' || first == '\'' {
        let end = line[1..].find(first)? + 1;
        let rest = line[end + 1..].trim_start_matches([' ', '\t']);
        return (rest.starts_with(':') && colon_then(&rest[1..])).then(|| &line[..=end]);
    }
    let i = line
        .find(": ")
        .or_else(|| line.strip_suffix(':').map(str::len))?;
    let i = line.find(":\t").map_or(i, |t| t.min(i));
    colon_then(&line[i + 1..]).then(|| line[..i].trim_end())
}

/// A parser's error for nesting deeper than it follows.
fn too_deep(message: &str) -> bool {
    message.contains("recursion limit") || message.contains("nested too deep")
}

fn line_at(text: &str, byte: usize) -> usize {
    text.get(..byte.min(text.len()))
        .map_or(0, |t| t.matches('\n').count() + 1)
}

enum YamlCheck {
    Ok,
    TooDeep,
    Err(usize),
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum YamlKey {
    Null,
    Str(String),
}

fn yaml_ok(text: &str) -> YamlCheck {
    use saphyr_parser::{Event, Parser, ScalarStyle};
    enum Frame {
        Seq,
        Map {
            expect_key: bool,
            keys: HashSet<YamlKey>,
        },
    }
    let mut stack: Vec<Frame> = Vec::new();
    let mut anchors: std::collections::HashMap<usize, YamlKey> = std::collections::HashMap::new();
    for item in Parser::new_from_str(text) {
        match item {
            Ok((Event::MappingStart(..), _)) => {
                if let Some(Frame::Map { expect_key, .. }) = stack.last_mut() {
                    *expect_key = !*expect_key;
                }
                stack.push(Frame::Map {
                    expect_key: true,
                    keys: HashSet::new(),
                });
                if stack.len() > 128 {
                    return YamlCheck::TooDeep;
                }
            }
            Ok((Event::SequenceStart(..), _)) => {
                if let Some(Frame::Map { expect_key, .. }) = stack.last_mut() {
                    *expect_key = !*expect_key;
                }
                stack.push(Frame::Seq);
                if stack.len() > 128 {
                    return YamlCheck::TooDeep;
                }
            }
            Ok((Event::MappingEnd | Event::SequenceEnd, _)) => {
                stack.pop();
            }
            Ok((Event::Scalar(raw, style, anchor, _), span)) => {
                let is_merge = style == ScalarStyle::Plain && raw == "<<";
                let key = if style == ScalarStyle::Plain
                    && matches!(raw.as_ref(), "" | "~" | "null" | "Null" | "NULL")
                {
                    YamlKey::Null
                } else {
                    YamlKey::Str(raw.into_owned())
                };
                if anchor != 0 && anchors.len() < 16_384 {
                    anchors.insert(anchor, key.clone());
                }
                if let Some(Frame::Map { expect_key, keys }) = stack.last_mut() {
                    if *expect_key && !is_merge && !keys.insert(key) {
                        return YamlCheck::Err(span.start.line());
                    }
                    *expect_key = !*expect_key;
                }
            }
            Ok((Event::Alias(id), span)) => {
                if let Some(Frame::Map { expect_key, keys }) = stack.last_mut() {
                    if *expect_key
                        && let Some(key) = anchors.get(&id)
                        && !keys.insert(key.clone())
                    {
                        return YamlCheck::Err(span.start.line());
                    }
                    *expect_key = !*expect_key;
                }
            }
            Ok(_) => {}
            Err(e) => return YamlCheck::Err(e.marker().line()),
        }
    }
    YamlCheck::Ok
}

/// Keys a JSON object has twice (serde keeps the last and says nothing),
/// or the line of the first syntax error.
fn json_dups(text: &str) -> Result<Vec<String>, usize> {
    let mut d = serde_json::Deserializer::from_str(text);
    let mut dups = Vec::new();
    match DupKeys(&mut dups)
        .deserialize(&mut d)
        .and_then(|()| d.end())
    {
        // Deeper than serde_json follows (128): not known to be wrong.
        Err(e) if !too_deep(&e.to_string()) => Err(e.line()),
        _ => Ok(dups),
    }
}

/// Walks a JSON value only to record keys an object holds twice.
struct DupKeys<'a>(&'a mut Vec<String>);

impl<'de> DeserializeSeed<'de> for DupKeys<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for DupKeys<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(DupKeys(&mut *self.0))?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = HashSet::new();
        while let Some(k) = map.next_key::<String>()? {
            map.next_value_seed(DupKeys(&mut *self.0))?;
            if !seen.insert(k.clone()) && self.0.len() < 5 && !self.0.contains(&k) {
                self.0.push(k);
            }
        }
        Ok(())
    }
}

/// JSON with comments and trailing commas (`tsconfig.json`, VS Code
/// settings) as plain JSON.
fn jsonc_to_json(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_str = false;
    while let Some(c) = chars.next() {
        if in_str {
            out.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                out.push(c);
            }
            '/' if chars.peek() == Some(&'/') => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut prev = ' ';
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                    }
                    if prev == '*' && n == '/' {
                        break;
                    }
                    prev = n;
                }
            }
            _ => out.push(c),
        }
    }
    // Trailing commas: a comma followed only by space before `}` or `]`.
    let bytes: Vec<char> = out.chars().collect();
    let mut fixed = String::with_capacity(out.len());
    let mut in_str = false;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if in_str {
            fixed.push(c);
            if c == '\\' && i + 1 < bytes.len() {
                fixed.push(bytes[i + 1]);
                i += 1;
            } else if c == '"' {
                in_str = false;
            }
        } else if c == '"' {
            in_str = true;
            fixed.push(c);
        } else if c == ',' {
            let next = bytes[i + 1..].iter().find(|n| !n.is_whitespace());
            if !matches!(next, Some('}' | ']')) {
                fixed.push(c);
            }
        } else {
            fixed.push(c);
        }
        i += 1;
    }
    fixed
}

/// Whether a code file's brackets balance outside its comments and
/// strings, never closing more than is open.
fn balanced(path: &str, text: &str) -> bool {
    let syn = comments::syntax(path);
    let lines: Vec<&str> = text.lines().collect();
    let mut depth = [0i64; 3];
    for code in comments::code_only(&lines, &syn) {
        for ch in comments::bare(&code, &syn).chars() {
            let (i, d) = match ch {
                '(' => (0, 1),
                ')' => (0, -1),
                '[' => (1, 1),
                ']' => (1, -1),
                '{' => (2, 1),
                '}' => (2, -1),
                _ => continue,
            };
            depth[i] += d;
            if depth[i] < 0 {
                return false;
            }
        }
    }
    depth == [0, 0, 0]
}

/// `(name, version, source)` entries a `Cargo.lock` lists more than once.
fn cargo_lock_dups(text: &str) -> BTreeSet<String> {
    let Ok(t) = toml::from_str::<toml::Table>(text) else {
        return BTreeSet::new();
    };
    let mut seen = HashSet::new();
    let mut dups = BTreeSet::new();
    for p in t
        .get("package")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
    {
        let field = |k: &str| p.get(k).and_then(toml::Value::as_str).unwrap_or("");
        let key = (field("name"), field("version"), field("source"));
        if !seen.insert(key) {
            dups.insert(format!("{} {}", key.0, key.1));
        }
    }
    dups
}

/// Lock files whose merge by lines is not a lock file anyone resolved. By
/// shape, so the next package manager's needs no change here: `*.lock`,
/// `*.lockb`, `*.lockfile`, and a data file (JSON, YAML, TOML, …) named
/// `*.lock.*`, `*-lock.*` or `*_lock.*` (`packages.lock.json`,
/// `.terraform.lock.hcl`, `pnpm-lock.yaml`); and the few named otherwise
/// (`go.sum`).
fn lockfile(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    let lower = base.to_ascii_lowercase();
    // `x-lock.json` is a lock file, `spin-lock.ts` source: a data format.
    let data = |ext: &str| {
        matches!(
            ext,
            "json" | "json5" | "yaml" | "yml" | "toml" | "xml" | "txt" | "hcl" | "ini" | "cfg"
        )
    };
    let shaped = lower.rsplit_once('.').is_some_and(|(stem, ext)| {
        data(ext)
            && (stem.ends_with("-lock")
                || stem.ends_with("_lock")
                || stem.ends_with(".lock")
                || stem == "lock")
    });
    lower.ends_with(".lock")
        || lower.ends_with(".lockb")
        || lower.ends_with(".lockfile")
        || shaped
        || matches!(
            base,
            "go.sum"
                | "go.work.sum"
                | "npm-shrinkwrap.json"
                | "shrinkwrap.yaml"
                | "Package.resolved"
                | "Cartfile.resolved"
                | "cabal.project.freeze"
                | "Manifest.toml"
                | "gems.locked"
                | "packages.config"
        )
}

/// The version of each changed path on each side, read in batches.
struct Versions {
    path: String,
    target: Option<Vec<u8>>,
    tip: Option<Vec<u8>>,
    result: Vec<u8>,
}

/// Whether `path` is a dependency lockfile.
pub fn is_lockfile(path: &str) -> bool {
    lockfile(path)
}

/// Manifest file names (or suffix patterns starting with `.`) that normally
/// accompany a change to `lockfile_path`.
pub fn corresponding_manifests(lockfile_path: &str) -> &'static [&'static str] {
    let base = lockfile_path.rsplit('/').next().unwrap_or(lockfile_path);
    match base {
        "pnpm-lock.yaml"
        | "package-lock.json"
        | "npm-shrinkwrap.json"
        | "yarn.lock"
        | "bun.lock"
        | "bun.lockb"
        | "shrinkwrap.yaml" => &["package.json"],
        "Cargo.lock" => &["Cargo.toml"],
        "go.sum" => &["go.mod"],
        "go.work.sum" => &["go.work", "go.mod"],
        "poetry.lock" | "uv.lock" | "pdm.lock" | "pylock.toml" => &["pyproject.toml"],
        "Pipfile.lock" => &["Pipfile"],
        "Gemfile.lock" | "gems.locked" => &["Gemfile", "gems.rb"],
        "composer.lock" => &["composer.json"],
        "mix.lock" => &["mix.exs"],
        "pubspec.lock" => &["pubspec.yaml"],
        "Package.resolved" => &["Package.swift"],
        "Podfile.lock" => &["Podfile"],
        "Cartfile.resolved" => &["Cartfile"],
        "flake.lock" => &["flake.nix"],
        "gradle.lockfile" => &[
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle",
            "settings.gradle.kts",
        ],
        "packages.lock.json" | "packages.config" => {
            &[".csproj", ".fsproj", ".vbproj", "Directory.Packages.props"]
        }
        ".terraform.lock.hcl" => &[".tf"],
        "Manifest.toml" => &["Project.toml"],
        _ => &[],
    }
}

fn path_matches_manifest(path: &str, expected: &[&str]) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    expected.iter().any(|m| {
        if m.starts_with('.') {
            base.ends_with(m)
        } else {
            base == *m
        }
    })
}

/// Largest lock file read to list the versions it moved.
const MAX_LOCK: u64 = 64 << 20;

/// Cumulative file-count and byte budget for lock-file diffing, matching
/// [`MAX_FILES`] and [`BUDGET`] in [`files`].
struct LockBudget {
    files_read: usize,
    max_files: usize,
    bytes_spent: u64,
    max_bytes: u64,
}

fn read_lock_side(
    repo: &Repo,
    rev: &Oid,
    path: &str,
    budget: &mut LockBudget,
) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let Some(entry) = repo.file_at(rev, path).map_err(|e| e.to_string())? else {
        return Ok(BTreeMap::new());
    };
    if !entry.mode.starts_with("100") {
        return Err(format!("{path} is not a regular file"));
    }
    let size = match repo
        .object_sizes(&[&entry.oid])
        .map_err(|e| e.to_string())?
        .first()
    {
        Some(Some((kind, sz))) if kind == "blob" => *sz,
        Some(Some((kind, _))) => return Err(format!("{path} is a {kind}, not a blob")),
        _ => return Err(format!("no object for {path}")),
    };
    if size > MAX_LOCK {
        return Err(format!("{path} is over {} MiB", MAX_LOCK >> 20));
    }
    if budget.bytes_spent.saturating_add(size) > budget.max_bytes {
        return Err(format!(
            "lockfile read budget ({} MiB) exceeded",
            budget.max_bytes >> 20
        ));
    }
    budget.bytes_spent = budget.bytes_spent.saturating_add(size);
    let bytes = repo
        .blob(&entry.oid, MAX_LOCK)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("{path} is over {} MiB", MAX_LOCK >> 20))?;
    let decoded = crate::gate::text_of(&bytes);
    let text = decoded.strip_prefix('\u{feff}').unwrap_or(&decoded);
    let mut versions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for p in gitgo_inventory::parse_lockfile(path, text)? {
        versions.entry(p.name).or_default().insert(p.version);
    }
    Ok(versions)
}

/// `name old -> new` for each package whose locked versions differ between
/// `from` and `to` in the lock file `path`, by name. A side without the file
/// has no versions (`(none)`). Errors when a side cannot be read or parsed,
/// is not a regular file, or exceeds the cumulative lock-file budget.
fn moved_versions(
    repo: &Repo,
    path: &str,
    from: &Oid,
    to: &Oid,
    budget: &mut LockBudget,
) -> Result<Vec<String>, String> {
    if budget.files_read >= budget.max_files {
        return Err(format!(
            "lockfile count budget ({}) exceeded",
            budget.max_files
        ));
    }
    budget.files_read += 1;
    let old = read_lock_side(repo, from, path, budget)?;
    let new = read_lock_side(repo, to, path, budget)?;
    let names: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    let show = |v: Option<&BTreeSet<String>>| {
        v.map_or_else(
            || "(none)".to_owned(),
            |v| v.iter().cloned().collect::<Vec<_>>().join(", "),
        )
    };
    Ok(names
        .into_iter()
        .filter(|n| old.get(*n) != new.get(*n))
        .map(|n| format!("{n} {} -> {}", show(old.get(n)), show(new.get(n))))
        .collect())
}

/// The first few moves, then how many more.
fn summarize_moves(moved: &[String]) -> String {
    const SHOWN: usize = 5;
    let mut out = moved
        .iter()
        .take(SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join("; ");
    if moved.len() > SHOWN {
        let _ = write!(out, "; and {} more", moved.len() - SHOWN);
    }
    out
}

/// Lock-file checks: flags dependency lockfiles modified by the merge, blocks
/// git line-merged lockfiles edited on both sides (unless overridden via
/// `policy.ignore_paths`), and warns when a branch edits a lockfile without
/// touching any corresponding manifest.
#[allow(
    clippy::too_many_arguments,
    reason = "merge context passed down from check"
)]
fn lock_files(
    repo: &Repo,
    policy: &Policy,
    base: Option<&Oid>,
    target: &Oid,
    tip: &Oid,
    result: &Oid,
    merged: bool,
    changes: &[Change],
    deps_check: DepsCheckMode,
    problems: &mut Vec<Problem>,
) -> Result<(), Error> {
    // Versions a lock file now pins are not looked up in any advisory here
    // unless online dependency checking is enabled. The warning names the
    // packages whose locked version moved and the command that checks them.
    let check_cmd = format!("gitgo check --base {} --deps .", policy.target);
    let how = match deps_check {
        DepsCheckMode::Online => None,
        DepsCheckMode::Offline => Some("offline mode did not check security advisories"),
        DepsCheckMode::Unchecked => Some("not checked here against security advisories"),
    };
    if let Some(how) = how {
        let mut budget = LockBudget {
            files_read: 0,
            max_files: MAX_FILES,
            bytes_spent: 0,
            max_bytes: BUDGET,
        };
        for c in changes
            .iter()
            .filter(|c| c.status != 'D' && lockfile(c.path()))
        {
            let what = match moved_versions(repo, c.path(), target, result, &mut budget) {
                Ok(moved) if moved.is_empty() => {
                    "changes the lock file (no registry version change parsed)".to_owned()
                }
                Ok(moved) => format!("locked versions moved: {}", summarize_moves(&moved)),
                Err(e) => format!("could not read the locked versions: {e}"),
            };
            problems.push(Problem::warn(
                "dependencies_unchecked",
                Some(c.path()),
                format!("{what}; {how}. Run `{check_cmd}` to check them."),
            ));
        }
    }
    let branch_changes: Vec<Change> = match base {
        Some(b) => repo.diff_tree(b, tip)?,
        None => changes.to_vec(),
    };
    let branch_paths: BTreeSet<&str> = branch_changes.iter().map(Change::path).collect();
    for c in branch_changes
        .iter()
        .filter(|c| c.status != 'D' && lockfile(c.path()))
    {
        let expected = corresponding_manifests(c.path());
        if !expected.is_empty()
            && !branch_paths
                .iter()
                .any(|p| path_matches_manifest(p, expected))
        {
            problems.push(Problem::warn(
                "lockfile_without_manifest",
                Some(c.path()),
                format!(
                    "modified without any {} change in this branch (possible accidental `git commit -a` or unintended lockfile churn)",
                    expected.join(" / ")
                ),
            ));
        }
    }
    // A lock file both sides changed since they forked, merged line by line.
    if merged && let Some(base) = base {
        let target_locks: BTreeSet<String> = repo
            .diff_tree(base, target)?
            .into_iter()
            .map(|c| c.path().to_owned())
            .filter(|p| lockfile(p))
            .collect();
        let branch_locks: BTreeSet<String> = branch_changes
            .iter()
            .map(|c| c.path().to_owned())
            .filter(|p| lockfile(p))
            .collect();
        let touched: BTreeSet<&str> = changes.iter().map(Change::path).collect();
        for p in target_locks
            .intersection(&branch_locks)
            .filter(|p| touched.contains(p.as_str()))
        {
            let detail = "both sides changed it and git merged it line by line; regenerate it instead of text-merging".into();
            if policy.ignored_path(p) {
                problems.push(Problem::warn("lockfile_merged", Some(p), detail));
            } else {
                problems.push(Problem::block("lockfile_merged", Some(p), detail));
            }
        }
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "one pass over the changed paths with merge context"
)]
fn files(
    repo: &Repo,
    policy: &Policy,
    base: Option<&Oid>,
    target: &Oid,
    tip: &Oid,
    result: &Oid,
    merged: bool,
    deps_check: DepsCheckMode,
    problems: &mut Vec<Problem>,
) -> Result<(), Error> {
    let changes = repo.diff_tree(target, result)?;
    lock_files(
        repo, policy, base, target, tip, result, merged, &changes, deps_check, problems,
    )?;
    let mut eligible: Vec<&Change> = changes
        .iter()
        .filter(|c| c.status != 'D' && c.new_mode.starts_with("100"))
        .filter(|c| kind(c.path()).is_some())
        .collect();
    if eligible.is_empty() {
        return Ok(());
    }
    // Settings and manifests first, shallow before deep: 2000 generated
    // files added ahead of `package.json` do not push it past the limits.
    eligible.sort_by_key(|c| {
        (
            kind(c.path()) == Some(Kind::Code),
            c.path().matches('/').count(),
        )
    });
    let (candidates, over) = eligible.split_at(eligible.len().min(MAX_FILES));
    let has_old = |c: &Change| c.status != 'A' && c.old_mode.starts_with("100");
    // Code is checked only for what a real merge did to a file both sides
    // have: left unread, a code file new on the branch, or any code file in
    // a fast-forward, hides nothing.
    let matters = |c: &Change| {
        kind(c.path()) != Some(Kind::Code) || rc_name(c.path()) || (merged && has_old(c))
    };
    // Three versions of each file at most: keep within the byte budget.
    let sizes = repo.object_sizes(&candidates.iter().map(|c| &c.new_oid).collect::<Vec<_>>())?;
    let mut spent = 0u64;
    let mut wanted: Vec<&Change> = Vec::new();
    let mut skipped: Vec<&str> = over
        .iter()
        .filter(|c| matters(c))
        .map(|c| c.path())
        .collect();
    for (c, s) in candidates.iter().zip(sizes) {
        match s {
            Some((_, n)) if n <= MAX_TEXT && spent + 3 * n <= BUDGET => {
                spent += 3 * n;
                wanted.push(*c);
            }
            // Too big, past the budget, or not in this clone.
            _ if matters(c) => skipped.push(c.path()),
            _ => {}
        }
    }
    // The tip's version where it differs from the result.
    let tip_side: HashMap<String, Option<Oid>> = if merged {
        repo.diff_tree(tip, result)?
            .into_iter()
            .filter(|c| c.status != 'D')
            .map(|c| {
                let old =
                    (c.status != 'A' && c.old_mode.starts_with("100")).then_some(c.old_oid.clone());
                (c.path().to_owned(), old)
            })
            .collect()
    } else {
        HashMap::new()
    };
    for group in wanted.chunks(64) {
        let mut oids: Vec<&Oid> = Vec::new();
        for c in group {
            oids.push(&c.new_oid);
            if has_old(c) {
                oids.push(&c.old_oid);
            }
            if let Some(Some(t)) = tip_side.get(c.path()) {
                oids.push(t);
            }
        }
        let mut bodies = repo.blobs(&oids, MAX_TEXT)?.into_iter();
        for c in group {
            let result_body = bodies.next().flatten();
            let target_body = if has_old(c) {
                bodies.next().flatten()
            } else {
                None
            };
            let on_tip = matches!(tip_side.get(c.path()), Some(Some(_)));
            let tip_body = match tip_side.get(c.path()) {
                Some(Some(_)) => bodies.next().flatten(),
                // Not on the tip: it came from the target.
                Some(None) => None,
                // Same as the result.
                None => result_body.clone(),
            };
            // A version too big to read or not in this clone: compared with
            // nothing, the file would read as new or as fine.
            let (Some(result_body), false, false) = (
                result_body,
                has_old(c) && target_body.is_none(),
                on_tip && tip_body.is_none(),
            ) else {
                if matters(c) {
                    skipped.push(c.path());
                }
                continue;
            };
            let v = Versions {
                path: c.path().to_owned(),
                target: target_body,
                tip: tip_body,
                result: result_body,
            };
            file_problems(&v, target, merged, problems);
        }
    }
    // What was not read may be the file the merge breaks: the branch waits
    // (`not_scanned` defers it), never merges unchecked.
    if let Some(first) = skipped
        .iter()
        .min_by_key(|p| (kind(p) == Some(Kind::Code), p.matches('/').count()))
    {
        problems.push(Problem::block(
            "not_scanned",
            None,
            format!(
                "structure of {} file(s) not checked (too big, past what one run reads, or not in this clone), e.g. `{first}`; a person merges it",
                skipped.len()
            ),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_lines, reason = "one block per kind of file")]
fn file_problems(v: &Versions, target: &Oid, merged: bool, problems: &mut Vec<Problem>) {
    let text = |b: &[u8]| -> Option<String> {
        (!b.contains(&0)).then(|| String::from_utf8_lossy(b).into_owned())
    };
    let Some(result) = text(&v.result) else {
        return;
    };
    let Some(k) = kind_for(&v.path, &result) else {
        return;
    };
    let target_text = v.target.as_deref().and_then(text);
    let tip_text = v.tip.as_deref().and_then(text);
    let path = v.path.as_str();
    let short = target.short();
    if k == Kind::Code {
        // Only the merge's own doing: both sides balanced, the result not.
        if merged
            && let (Some(t), Some(b)) = (&target_text, &tip_text)
            && balanced(path, t)
            && balanced(path, b)
            && !balanced(path, &result)
        {
            problems.push(Problem::block(
                "unbalanced",
                Some(path),
                "brackets balance on both sides and not after the merge: the merge left the code malformed".into(),
            ));
        }
        // Both sides added the same top-level function or class (`export
        // function slug` twice): a SyntaxError in a module, an error in TS.
        if merged
            && family(path) == Some(Family::Js)
            && let (Some(t), Some(b)) = (&target_text, &tip_text)
        {
            let (on_target, on_tip) = (js_twice(t), js_twice(b));
            for name in js_twice(&result)
                .difference(&on_target)
                .filter(|n| !on_tip.contains(*n))
                .take(3)
            {
                problems.push(Problem::block(
                    "duplicate_definition",
                    Some(path),
                    format!("`{name}` is declared twice after the merge (each side added one)"),
                ));
            }
        }
        return;
    }
    // A file that was data on the target stays data: markers a merge adds
    // (a template, or a comment that only looks like one) do not switch
    // its checks off.
    // Data is what parses as data, template markers or not (a `{% raw %}`
    // in a quoted string or a block scalar is text).
    let data_before = target_text
        .as_deref()
        .is_some_and(|t| data_level(k, path, t).0 == 2);
    let (now, err_line) = if data_before {
        data_level(k, path, &result)
    } else {
        level(k, path, &result)
    };
    if !data_before && templated(path, &result) {
        problems.push(Problem::warn(
            "not_checked",
            Some(path),
            "a template (`{{ … }}`, `{% … %}`): not checked as data until it is filled in".into(),
        ));
    } else if unparsed(k, &result) {
        // Read only for a top-level key written twice: whatever else the
        // merge broke in it goes unseen, so the branch waits.
        problems.push(Problem::block(
            "not_scanned",
            Some(path),
            "nested too deep or too large to parse: only checked for a top-level key written twice; a person merges it"
                .into(),
        ));
    }
    let before = target_text.as_deref().map(|t| level(k, path, t).0);
    let tip_level = tip_text.as_deref().map(|t| level(k, path, t).0);
    let at = err_line.map_or(String::new(), |l| format!(" (line {l})"));
    let what = match k {
        Kind::Json => "JSON",
        Kind::Toml => "TOML",
        Kind::Yaml => "YAML",
        Kind::Code => "code",
    };
    match before {
        Some(b) if now < b => {
            let detail = if merged && tip_level.is_some_and(|t| t >= b) {
                format!("valid {what} on {short} and on the branch, not after the merge{at}")
            } else {
                format!("valid {what} on {short}, not after this merge{at}")
            };
            problems.push(Problem::block("malformed", Some(path), detail));
        }
        None if now == 0 && !fixture(path) => {
            problems.push(Problem::block(
                "malformed",
                Some(path),
                format!("a new file that is not valid {what}{at}"),
            ));
        }
        _ => {}
    }
    // JSON with comments (`tsconfig.json`, `.eslintrc`) is read without them.
    let dups_of = |t: &str| match level(k, path, t).0 {
        2 => json_dups(t).ok(),
        1 => json_dups(&jsonc_to_json(t)).ok(),
        _ => None,
    };
    if k == Kind::Json && now >= 1 && !unparsed(k, &result) {
        let had: BTreeSet<String> = target_text
            .as_deref()
            .and_then(dups_of)
            .unwrap_or_default()
            .into_iter()
            .collect();
        if let Some(dups) = dups_of(&result) {
            for key in dups.iter().filter(|k| !had.contains(*k)).take(3) {
                problems.push(Problem::block(
                    "duplicate_key",
                    Some(path),
                    format!(
                        "an object has key `{}` twice; JSON readers keep one and drop the other",
                        clip(key, 80)
                    ),
                ));
            }
        }
    }
    if path.rsplit('/').next() == Some("Cargo.lock") {
        let had = target_text
            .as_deref()
            .map(cargo_lock_dups)
            .unwrap_or_default();
        for d in cargo_lock_dups(&result).difference(&had).take(3) {
            problems.push(Problem::block(
                "duplicate_package",
                Some(path),
                format!("lists `{d}` twice"),
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// Breaking changes the branch declares.

/// Whether a commit message declares a breaking change (Conventional
/// Commits: `feat!:` / `feat(api)!:`, or a `BREAKING CHANGE:` footer).
pub fn declares_breaking(subject: &str, body: &str) -> bool {
    // A squash or merge commit lists the commits or pull request it brings
    // in, one subject a line (`* feat!: …`).
    bang(subject)
        || body.lines().any(|l| {
            let l = l.trim_start();
            let l = l
                .strip_prefix("* ")
                .or_else(|| l.strip_prefix("- "))
                .unwrap_or(l);
            bang(l)
                || [
                    "BREAKING CHANGE:",
                    "BREAKING CHANGES:",
                    "BREAKING-CHANGE:",
                    "BREAKING-CHANGES:",
                ]
                .iter()
                .any(|m| l.starts_with(m))
        })
}

/// `type(scope)!:` with a lower-case type: "Wow!: done" is not one.
fn bang(subject: &str) -> bool {
    subject.split_once(':').is_some_and(|(head, _)| {
        let Some(head) = head.trim_end().strip_suffix('!') else {
            return false;
        };
        let (ty, scope) = head.split_once('(').unwrap_or((head, ""));
        !ty.is_empty()
            && ty.chars().all(|c| c.is_ascii_lowercase())
            && (scope.is_empty() || scope.ends_with(')'))
    })
}

/// Commits read for breaking-change marks, at most.
const MAX_COMMITS: usize = 5000;

fn breaking(
    repo: &Repo,
    target: &Oid,
    tip: &Oid,
    problems: &mut Vec<Problem>,
) -> Result<(), Error> {
    let not = format!("^{target}");
    // One more than is read: that one says the limit was hit.
    let limit = format!("--max-count={}", MAX_COMMITS + 1);
    let range = [limit.as_str(), tip.as_str(), not.as_str()];
    let count: usize = repo
        .text(&[&["rev-list", "--count"][..], &range[..]].concat())?
        .parse()
        .map_err(|e| Error::Git(format!("git rev-list --count: {e}")))?;
    // Whole messages, one NUL after each: a message can hold any other
    // byte, so no other separator can be trusted.
    let out = repo.ok(&[&["log", "-z", "--format=%B"][..], &range[..]].concat())?;
    let text = String::from_utf8_lossy(&out);
    let text = text.strip_suffix('\0').unwrap_or(&text);
    let messages: Vec<&str> = if count == 0 {
        Vec::new()
    } else {
        text.split('\0').collect()
    };
    // A message with a NUL in it splits in two: what it says cannot be
    // told apart, so a person looks.
    if messages.len() != count {
        problems.push(Problem::block(
            "breaking_change",
            None,
            "a commit message could not be read for breaking changes (it holds a NUL byte); a person merges it, or the train runs with --allow-breaking".into(),
        ));
        return Ok(());
    }
    // `%s` and `%b` as git makes them: the first paragraph on one line, then
    // the rest.
    let commits: Vec<(String, &str)> = messages
        .iter()
        .map(|m| {
            let m = m.trim_start_matches('\n');
            let (head, body) = m.split_once("\n\n").unwrap_or((m, ""));
            (head.lines().collect::<Vec<_>>().join(" "), body)
        })
        .collect();
    // The older commits were never read: one of them may declare a breaking
    // change. Held until a person merges it, as a declared one is.
    if commits.len() > MAX_COMMITS {
        problems.push(Problem::block(
            "breaking_change",
            None,
            format!(
                "too many commits to check for breaking changes (over {MAX_COMMITS}); a person merges it, or the train runs with --allow-breaking"
            ),
        ));
    }
    let found: Vec<String> = commits
        .iter()
        .take(MAX_COMMITS)
        .filter(|(s, b)| declares_breaking(s.trim(), b))
        .map(|(s, _)| format!("`{}`", clip(&crate::gate::redact(s.trim()), 80)))
        .collect();
    if !found.is_empty() {
        problems.push(Problem::block(
            "breaking_change",
            None,
            format!(
                "declares a breaking change in {} commit(s): {}; a person merges it, or the train runs with --allow-breaking",
                found.len(),
                found.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
            ),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Names one side removed and the other uses.

/// Languages whose names can refer to each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Family {
    Rust,
    Js,
    Py,
    Go,
    Jvm,
    Cs,
    Rb,
    Php,
    Swift,
}

fn family(path: &str) -> Option<Family> {
    let ext = path.rsplit_once('.').map_or("", |(_, e)| e);
    Some(match ext {
        "rs" => Family::Rust,
        "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs" | "vue" | "svelte" => {
            Family::Js
        }
        "py" | "pyi" => Family::Py,
        "go" => Family::Go,
        "java" | "kt" | "kts" | "scala" => Family::Jvm,
        "cs" => Family::Cs,
        "rb" => Family::Rb,
        "php" => Family::Php,
        "swift" => Family::Swift,
        _ => return None,
    })
}

fn keywords(f: Family) -> &'static [&'static str] {
    match f {
        Family::Rust => &[
            "fn",
            "struct",
            "enum",
            "trait",
            "type",
            "const",
            "static",
            "mod",
            "union",
            "macro_rules",
        ],
        Family::Js => &[
            "function",
            "class",
            "interface",
            "type",
            "enum",
            "const",
            "let",
            "var",
            "namespace",
        ],
        Family::Py => &["def", "class"],
        Family::Go => &["func", "type", "var", "const"],
        Family::Jvm => &[
            "class",
            "interface",
            "enum",
            "record",
            "fun",
            "object",
            "trait",
            "def",
        ],
        Family::Cs => &["class", "interface", "enum", "record", "struct", "delegate"],
        Family::Rb => &["def", "class", "module"],
        Family::Php => &["function", "class", "interface", "trait", "enum"],
        Family::Swift => &["func", "class", "struct", "enum", "protocol", "typealias"],
    }
}

/// Words after a keyword that are not the name: `const fn f`, `static mut
/// X`, `def self.f`.
const NOT_NAMES: &[&str] = &[
    "mut",
    "async",
    "unsafe",
    "extern",
    "fn",
    "const",
    "static",
    "self",
    "function",
    "class",
    "readonly",
    "abstract",
    "final",
    "open",
    "data",
    "sealed",
    "inline",
    "suspend",
    "override",
    "private",
    "public",
    "protected",
    "internal",
    "def",
    "enum",
    "type",
    "struct",
    "default",
    "export",
    "declare",
    "partial",
    "case",
    "annotation",
    "companion",
    "value",
];

fn ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Names a line of code defines.
fn defined(code: &str, f: Family) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = code.chars().collect();
    let kws = keywords(f);
    let mut i = 0;
    while i < chars.len() {
        if !ident_start(chars[i]) || (i > 0 && (ident_char(chars[i - 1]) || chars[i - 1] == '.')) {
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && ident_char(chars[i]) {
            i += 1;
        }
        let word: String = chars[start..i].iter().collect();
        if !kws.contains(&word.as_str()) {
            continue;
        }
        // The name: the next word, past a Go receiver `(s *T)`, a `!`, a
        // `*` (generators) and words that are not names.
        let mut j = i;
        for _ in 0..4 {
            while j < chars.len() && matches!(chars[j], ' ' | '\t' | '!' | '*' | '.' | '&') {
                j += 1;
            }
            if f == Family::Go && word == "func" && chars.get(j) == Some(&'(') {
                let mut depth = 0;
                while j < chars.len() {
                    match chars[j] {
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                j += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                continue;
            }
            if !chars.get(j).is_some_and(|c| ident_start(*c)) {
                break;
            }
            let s = j;
            while j < chars.len() && ident_char(chars[j]) {
                j += 1;
            }
            let name: String = chars[s..j].iter().collect();
            if NOT_NAMES.contains(&name.as_str()) || kws.contains(&name.as_str()) {
                continue;
            }
            if name.len() >= 2 {
                out.push(name);
            }
            break;
        }
    }
    // `const fn f`: both words lead to one name.
    out.dedup();
    out
}

/// JS/TS names declared twice in one scope: `class`, `const` and `let` in
/// any block (a `SyntaxError`: the module does not load), `function` at the
/// top. TS overload signatures (`function f(a: string): void;`) and `var`,
/// `interface`, `namespace` (which may repeat) do not count. Scopes are
/// read from the braces of the code outside strings and comments.
fn js_twice(text: &str) -> BTreeSet<String> {
    let syn = comments::syntax("x.js");
    let lines: Vec<&str> = text.lines().collect();
    let code = comments::code_only(&lines, &syn);
    let mut seen: HashMap<(usize, String), usize> = HashMap::new();
    // Open scopes, innermost last; 0 is the module.
    let mut scopes = vec![0usize];
    let mut next = 1usize;
    for part in &code {
        let line = comments::bare(part, &syn);
        let mut t = line.trim();
        for p in ["export ", "default ", "async ", "abstract ", "declare "] {
            t = t.strip_prefix(p).unwrap_or(t);
        }
        let first = t.split(|c: char| !ident_char(c)).next().unwrap_or("");
        let top = scopes.len() == 1;
        let overload = first == "function" && t.ends_with(';') && !t.contains('{');
        let counts = match first {
            "class" | "const" | "let" => true,
            "function" => top && !overload,
            _ => false,
        };
        if counts && let Some(name) = defined(t, Family::Js).into_iter().next() {
            let scope = *scopes.last().unwrap_or(&0);
            *seen.entry((scope, name)).or_default() += 1;
        }
        for c in line.chars() {
            match c {
                '{' => {
                    scopes.push(next);
                    next += 1;
                }
                '}' if scopes.len() > 1 => {
                    scopes.pop();
                }
                _ => {}
            }
        }
    }
    seen.into_iter()
        .filter(|(_, n)| *n > 1)
        .map(|((_, k), _)| k)
        .collect()
}

/// An indented `var`/`let`/`const` (JS, Go): a binding local to a block.
fn local_binding(line: &str, indented: bool, f: Family) -> bool {
    if !indented {
        return false;
    }
    let t = line.trim_start();
    let t = t.strip_prefix("export ").unwrap_or(t);
    let first = t.split(|c: char| !ident_char(c)).next().unwrap_or("");
    match f {
        Family::Js => matches!(first, "const" | "let" | "var"),
        Family::Go => matches!(first, "var" | "const"),
        // A method or a nested function: not a name another module imports.
        Family::Py => matches!(first, "def" | "async" | "class"),
        _ => false,
    }
}

/// A Python module-level constant, `NAME = …` (or `NAME: T = …`): a name
/// other modules import (`config.MAX_RETRIES`). Given a line at the
/// margin. Upper case only: a module's `logger` is often a function's too.
fn py_global(line: &str) -> Option<&str> {
    let end = line.find(|c: char| !ident_char(c)).unwrap_or(line.len());
    let name = &line[..end];
    if name.len() < 2
        || !name.chars().next().is_some_and(ident_start)
        || name.chars().any(char::is_lowercase)
        || !name.chars().any(char::is_uppercase)
    {
        return None;
    }
    let rest = line[end..].trim_start();
    let rest = match rest.strip_prefix(':') {
        Some(annotated) => &annotated[annotated.find('=')?..],
        None => rest,
    };
    (rest.starts_with('=') && !rest.starts_with("==")).then_some(name)
}

/// A line that brings names in from elsewhere: `import`, `from … import`,
/// `use`, `require(…)`, `using`, `#include`, `export { … } from`.
fn imports(line: &str) -> bool {
    let t = line.trim_start();
    [
        "import ", "import{", "from ", "use ", "pub use ", "using ", "#include", "export {",
        "export *",
    ]
    .iter()
    .any(|p| t.starts_with(p))
        || line.contains("require(")
        || line.contains("import(")
}

/// An import from a file in the same repository: a relative JS/TS path
/// (`from "./api"`, `require('../x')`), a Rust `crate::`, `super::` or
/// `self::` path, a Python relative `from .models import`.
fn local_import(line: &str) -> bool {
    let t = line.trim_start();
    let t = t
        .strip_prefix("pub(crate) ")
        .or_else(|| t.strip_prefix("pub "))
        .unwrap_or(t);
    ["use crate::", "use super::", "use self::", "from ."]
        .iter()
        .any(|p| t.starts_with(p))
        || ["\"./", "'./", "`./", "\"../", "'../", "`../"]
            .iter()
            .any(|q| line.contains(q))
}

/// Identifiers in a line of code, outside strings.
fn words(code: &str) -> impl Iterator<Item = &str> {
    code.split(|c: char| !ident_char(c))
        .filter(|w| w.len() >= 2 && w.starts_with(ident_start))
}

/// One side's net change since the fork, per language family: lines added
/// and removed (by count), read from whole files.
#[derive(Default)]
struct Side {
    /// Names whose definition the side removed, with a path.
    removed_defs: BTreeMap<(Family, String), String>,
    /// Names the side defines on lines it added.
    added_defs: HashSet<(Family, String)>,
    /// Words on added code lines, past those on removed ones, with a path.
    new_uses: BTreeMap<(Family, String), String>,
    /// Changed code files not read (past the count, size or byte limits),
    /// with the first one.
    unread: (usize, Option<String>),
}

#[allow(
    clippy::too_many_lines,
    reason = "one pass that reads both sides' blobs in batches"
)]
fn side(repo: &Repo, base: &Oid, to: &Oid) -> Result<Side, Error> {
    let mut listed: Vec<Change> = repo
        .diff_tree(base, to)?
        .into_iter()
        .filter(|c| family(c.path()).is_some() && !crate::policy::node_modules(c.path()))
        .collect();
    let mut unread: Vec<String> = listed
        .iter()
        .skip(MAX_FILES)
        .map(|c| c.path().to_owned())
        .collect();
    listed.truncate(MAX_FILES);
    let new_sizes = repo.object_sizes(&listed.iter().map(|c| &c.new_oid).collect::<Vec<_>>())?;
    let old_sizes = repo.object_sizes(&listed.iter().map(|c| &c.old_oid).collect::<Vec<_>>())?;
    let mut spent = 0u64;
    let size = |s: &Option<(String, u64)>| s.as_ref().map_or(0, |(_, n)| *n);
    let mut changes: Vec<Change> = Vec::new();
    for (c, (n, o)) in listed.into_iter().zip(new_sizes.iter().zip(&old_sizes)) {
        if size(n) > MAX_CODE || size(o) > MAX_CODE || spent + size(n) + size(o) > BUDGET {
            unread.push(c.path().to_owned());
            continue;
        }
        spent += size(n) + size(o);
        changes.push(c);
    }
    let mut found = Side {
        unread: (unread.len(), unread.into_iter().next()),
        ..Side::default()
    };
    let mut removed_words: HashMap<(Family, String), i64> = HashMap::new();
    let mut added_words: HashMap<(Family, String), (i64, String)> = HashMap::new();
    let old = |c: &Change| c.status != 'A' && c.old_mode.starts_with("100");
    let new = |c: &Change| c.status != 'D' && c.new_mode.starts_with("100");
    let mut removed_def_names: Vec<((Family, String), String)> = Vec::new();
    for group in changes.chunks(64) {
        let mut oids = Vec::new();
        for c in group {
            if old(c) {
                oids.push(&c.old_oid);
            }
            if new(c) {
                oids.push(&c.new_oid);
            }
        }
        let mut bodies = repo.blobs(&oids, MAX_TEXT)?.into_iter();
        for c in group {
            let before = if old(c) {
                bodies.next().flatten()
            } else {
                None
            };
            let after = if new(c) {
                bodies.next().flatten()
            } else {
                None
            };
            let Some(f) = family(c.path()) else {
                continue;
            };
            let path = c.path().to_owned();
            // Each line's code, trimmed, and the code lines that start at
            // the margin somewhere in the file (the rest are inside a block).
            let lines_of = |b: &Option<Vec<u8>>| -> (Vec<String>, HashSet<String>) {
                let Some(b) = b else {
                    return (Vec::new(), HashSet::new());
                };
                if b.contains(&0) {
                    return (Vec::new(), HashSet::new());
                }
                let text = String::from_utf8_lossy(b);
                let syn = comments::syntax(&path);
                let lines: Vec<&str> = text.lines().collect();
                let code: Vec<String> = comments::code_only(&lines, &syn)
                    .iter()
                    .map(|l| comments::bare(l, &syn))
                    .collect();
                let margin = lines
                    .iter()
                    .zip(&code)
                    .filter(|(l, _)| !l.starts_with([' ', '\t']))
                    .map(|(_, c)| c.clone())
                    .collect();
                (code, margin)
            };
            let ((before_lines, at_margin), (after_lines, after_margin)) =
                (lines_of(&before), lines_of(&after));
            let mut count: HashMap<&str, i64> = HashMap::new();
            for l in &before_lines {
                *count.entry(l.as_str()).or_default() -= 1;
            }
            for l in &after_lines {
                *count.entry(l.as_str()).or_default() += 1;
            }
            for (line, n) in count {
                if n == 0 || line.is_empty() {
                    continue;
                }
                if n < 0 {
                    // A local variable (`var err error` in a Go function, a
                    // `const` inside a JS one) is gone with its scope; only
                    // top-level bindings are shared.
                    if !local_binding(line, !at_margin.contains(line), f) {
                        for name in defined(line, f) {
                            removed_def_names.push(((f, name), path.clone()));
                        }
                    }
                    if f == Family::Py
                        && at_margin.contains(line)
                        && let Some(name) = py_global(line)
                    {
                        removed_def_names.push(((f, name.to_owned()), path.clone()));
                    }
                    for w in words(line) {
                        *removed_words.entry((f, w.to_owned())).or_default() -= n;
                    }
                } else {
                    for name in defined(line, f) {
                        found.added_defs.insert((f, name));
                    }
                    if f == Family::Py
                        && after_margin.contains(line)
                        && let Some(name) = py_global(line)
                    {
                        found.added_defs.insert((f, name.to_owned()));
                    }
                    for w in words(line) {
                        let e = added_words
                            .entry((f, w.to_owned()))
                            .or_insert_with(|| (0, path.clone()));
                        e.0 += n;
                    }
                }
            }
        }
    }
    for (key, path) in removed_def_names {
        if !found.added_defs.contains(&key) {
            found.removed_defs.entry(key).or_insert(path);
        }
    }
    for (key, (n, path)) in added_words {
        if n > removed_words.get(&key).copied().unwrap_or(0) {
            found.new_uses.insert(key, path);
        }
    }
    Ok(found)
}

/// Names the result tree defines among `names` (any language), and the
/// names it holds at all.
/// Built, vendored or minified code a search of the whole tree skips: it
/// defines and uses nothing the merge can break, and one minified bundle can
/// hold millions of matches.
const NOT_SOURCE: &[&str] = &[
    ":(exclude,glob)**/*.min.*",
    ":(exclude,glob)**/dist/**",
    ":(exclude,glob)**/build/**",
    ":(exclude,glob)**/vendor/**",
    ":(exclude,glob)**/node_modules/**",
];

/// Lines longer than this are generated or minified; they are not read.
const MAX_LINE: usize = 2000;

/// How long one search of the whole tree may take.
const GREP_TIME: std::time::Duration = std::time::Duration::from_secs(20);

/// Test hook: in a debug build, a file named this in the git directory makes
/// every search of the whole tree run out of time at once. A real timeout
/// takes [`GREP_TIME`]; release builds never look for the file.
pub const GREP_TIMEOUT_HOOK: &str = "gitgo-merge-test-grep-timeout";

#[cfg(debug_assertions)]
fn grep_times_out_for_tests(repo: &Repo) -> bool {
    repo.common_dir().join(GREP_TIMEOUT_HOOK).exists()
}

#[cfg(not(debug_assertions))]
fn grep_times_out_for_tests(_: &Repo) -> bool {
    false
}

/// `git grep` over `result`, past [`NOT_SOURCE`], within [`GREP_TIME`].
/// `None` when it runs out of time.
fn grep_tree<'a>(
    repo: &Repo,
    mut args: Vec<&'a str>,
    result: &'a Oid,
) -> Result<Option<crate::git::Output>, Error> {
    if grep_times_out_for_tests(repo) {
        return Ok(None);
    }
    args.push(result.as_str());
    args.push("--");
    args.extend_from_slice(NOT_SOURCE);
    // The only pathspecs are the constant globs of [`NOT_SOURCE`]. Read
    // literally (the runner's default) they name no file, the search finds
    // nothing, and every name check passes unseen.
    let opts = crate::git::Opts {
        timeout: Some(GREP_TIME),
        pathspec_magic: true,
        ..Default::default()
    };
    match repo.run_with(&args, &opts) {
        Ok(out) => Ok(Some(out)),
        Err(Error::Timeout(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Names the result defines (or imports), then names it uses.
type Found = (HashSet<String>, HashSet<String>);

/// Which of `names` the result defines (or imports) and which it uses, or
/// `None` when the search ran out of time.
fn in_result(
    repo: &Repo,
    result: &Oid,
    names: &BTreeSet<&str>,
    removed_from: &HashMap<&str, &str>,
) -> Result<Option<Found>, Error> {
    let mut args = vec!["grep", "-I", "-z", "-w", "-F"];
    for n in names {
        args.push("-e");
        args.push(n);
    }
    let Some(out) = grep_tree(repo, args, result)? else {
        return Ok(None);
    };
    // 1: no line matched.
    if out.code != Some(0) && out.code != Some(1) {
        return Err(Error::Git(format!(
            "git grep failed: {}",
            clip(&out.stderr, 200)
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut defs = HashSet::new();
    let mut present = HashSet::new();
    let all = [
        Family::Rust,
        Family::Js,
        Family::Py,
        Family::Go,
        Family::Jvm,
        Family::Cs,
        Family::Rb,
        Family::Php,
        Family::Swift,
    ];
    for (at, content) in grep_records(&text) {
        // `<commit>:<path>` NUL `<line>`: only code counts, not a README
        // that mentions `fn helper`.
        if family(at).is_none() {
            continue;
        }
        for w in words(content) {
            if names.contains(w) {
                present.insert(w.to_owned());
            }
        }
        // An import from a package binds the name as much as a definition
        // does (main swapped its own `debounce` for lodash's). One from a
        // file in this repository (`from "./api"`) binds it only if that
        // file still defines it, which the definitions below answer.
        if imports(content) && !local_import(content) {
            for w in words(content) {
                // `from app.users import get_user` where `app/users.py`
                // lost it: an import from the file that no longer has it.
                let from_there = removed_from.get(w).is_some_and(|p| {
                    let mut parts = p.rsplit('/');
                    let file = parts.next().unwrap_or(p);
                    let stem = file.split('.').next().unwrap_or(file);
                    // `app/users/__init__.py`, `users/index.ts`: imported
                    // by the folder's name.
                    let stem = if matches!(stem, "__init__" | "index" | "mod") {
                        parts.next().unwrap_or(stem)
                    } else {
                        stem
                    };
                    words(content).any(|x| x == stem)
                });
                if names.contains(w) && !from_there {
                    defs.insert(w.to_owned());
                }
            }
        }
        // A generated line is still a use; it defines nothing.
        if content.len() > MAX_LINE {
            continue;
        }
        // In Python only the margin defines a module's names: an indented
        // `def get_user(self)` is some class's method.
        if family(at) == Some(Family::Py) {
            if !content.starts_with([' ', '\t']) {
                if let Some(name) = py_global(content).filter(|n| names.contains(n)) {
                    defs.insert(name.to_owned());
                }
                for d in defined(content, Family::Py) {
                    if names.contains(d.as_str()) {
                        defs.insert(d);
                    }
                }
            }
            continue;
        }
        for f in all {
            for d in defined(content, f) {
                if names.contains(d.as_str()) {
                    defs.insert(d);
                }
            }
        }
    }
    Ok(Some((defs, present)))
}

/// `git grep -z` output as (`<commit>:<path>`, line) pairs: the name runs
/// to the NUL (a path may hold a newline), the line to the newline.
fn grep_records(text: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut rest = text;
    std::iter::from_fn(move || {
        let nul = rest.find('\0')?;
        let at = &rest[..nul];
        let after = &rest[nul + 1..];
        let (line, next) = after.split_once('\n').unwrap_or((after, ""));
        rest = next;
        Some((at, line))
    })
}

/// Deprecation marks, by the names they mark, in the result; `NotChecked`
/// when the search ran out of time or git failed (never "none marked").
fn deprecated(repo: &Repo, result: &Oid) -> crate::checked::Checked<HashSet<String>> {
    use crate::checked::Checked;
    let marks = [
        "#[deprecated",
        "@deprecated",
        "@Deprecated",
        "[Obsolete",
        "@available(*, deprecated",
        "Deprecated:",
        "DeprecationWarning",
    ];
    // At most 50 marks a file: a deprecated API is marked once or twice.
    let mut args = vec!["grep", "-I", "-z", "-A4", "-F", "-m", "50"];
    for m in &marks {
        args.push("-e");
        args.push(m);
    }
    let out = match grep_tree(repo, args, result) {
        Ok(Some(out)) => out,
        Ok(None) => {
            return Checked::not_checked(format!(
                "the search for deprecation marks ran past {}s",
                GREP_TIME.as_secs()
            ));
        }
        Err(e) => return Checked::not_checked(clip(&e.to_string(), 200)),
    };
    match out.code {
        Some(0) => {}
        // No line matched: nothing is marked.
        Some(1) => return Checked::Checked(HashSet::new()),
        _ => {
            return Checked::not_checked(format!(
                "git grep failed: {}",
                clip(out.stderr.trim(), 200)
            ));
        }
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let all = [
        Family::Rust,
        Family::Js,
        Family::Py,
        Family::Go,
        Family::Jvm,
        Family::Cs,
        Family::Rb,
        Family::Php,
        Family::Swift,
    ];
    let mut names = HashSet::new();
    for group in text.split("\n--\n") {
        // `<commit>:<path>` NUL `<line>`; marks in a changelog or a README
        // mark nothing.
        let lines: Vec<&str> = group
            .lines()
            .filter_map(|l| l.split_once('\0'))
            .filter(|(at, l)| family(at).is_some() && l.len() <= MAX_LINE)
            .map(|(_, l)| l)
            .collect();
        let Some(at) = lines
            .iter()
            .position(|l| marks.iter().any(|m| l.contains(m)))
        else {
            continue;
        };
        'group: for l in &lines[at..] {
            for f in all {
                if let Some(n) = defined(l, f).into_iter().next() {
                    names.insert(n);
                    break 'group;
                }
            }
        }
    }
    Checked::Checked(names)
}

#[allow(
    clippy::too_many_arguments,
    reason = "the three commits and both sides"
)]
fn names(
    repo: &Repo,
    policy: &Policy,
    base: &Oid,
    target: &Oid,
    tip: &Oid,
    result: &Oid,
    merged: bool,
    problems: &mut Vec<Problem>,
) -> Result<(), Error> {
    let branch = match side(repo, base, tip) {
        Ok(b) => b,
        // A fast-forward reads it only for the deprecation warning.
        Err(e) if !merged => {
            problems.push(Problem::warn(
                "not_checked",
                None,
                format!(
                    "new uses of deprecated names were not looked for: {}",
                    clip(&e.to_string(), 200)
                ),
            ));
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    if merged {
        dangling(repo, policy, base, target, result, &branch, problems)?;
    }
    deprecated_uses(repo, result, &branch, problems);
    Ok(())
}

/// Names one side removed and the other uses that nothing in the result
/// defines. A search that runs out of time is an error: what it did not
/// read may hold the very use that breaks.
fn dangling(
    repo: &Repo,
    policy: &Policy,
    base: &Oid,
    target: &Oid,
    result: &Oid,
    branch: &Side,
    problems: &mut Vec<Problem>,
) -> Result<(), Error> {
    let main = side(repo, base, target)?;
    // A code file left unread may remove a definition or add a use: the
    // branch waits.
    for (who, s) in [(policy.target.as_str(), &main), ("the branch", branch)] {
        if let (n @ 1.., Some(first)) = &s.unread {
            problems.push(Problem::block(
                "not_scanned",
                None,
                format!(
                    "{n} code file(s) {who} changed were not read for names one side removed and the other uses (size or count limits), e.g. `{first}`; a person merges it"
                ),
            ));
        }
    }
    // (name, removed by, path removed, used by, path used)
    let mut found: Vec<(String, &str, String, &str, String)> = Vec::new();
    let t = policy.target.as_str();
    for (key, path) in &main.removed_defs {
        if let Some(used) = branch.new_uses.get(key) {
            found.push((key.1.clone(), t, path.clone(), "the branch", used.clone()));
        }
    }
    for (key, path) in &branch.removed_defs {
        if let Some(used) = main.new_uses.get(key) {
            found.push((key.1.clone(), "the branch", path.clone(), t, used.clone()));
        }
    }
    found.sort();
    found.dedup_by(|a, b| a.0 == b.0);
    // A few searches of the merged tree, not one per name: names past
    // them are reported as not looked up.
    // Names past them may be the ones left dangling: the branch waits.
    if found.len() > MAX_NAMES * NAME_SEARCHES {
        problems.push(Problem::block(
            "not_scanned",
            None,
            format!(
                "{} names one side removed and the other uses were not looked up (over {}); a person merges it",
                found.len() - MAX_NAMES * NAME_SEARCHES,
                MAX_NAMES * NAME_SEARCHES
            ),
        ));
        found.truncate(MAX_NAMES * NAME_SEARCHES);
    }
    for chunk in found.chunks(MAX_NAMES) {
        let wanted: BTreeSet<&str> = chunk.iter().map(|f| f.0.as_str()).collect();
        let removed_from: HashMap<&str, &str> =
            chunk.iter().map(|f| (f.0.as_str(), f.2.as_str())).collect();
        let Some((defs, present)) = in_result(repo, result, &wanted, &removed_from)? else {
            return Err(Error::Timeout(format!(
                "the search of the merged tree for {} name(s) one side removed and the other uses ran past {}s",
                wanted.len(),
                GREP_TIME.as_secs()
            )));
        };
        for (name, remover, def_path, user, use_path) in chunk {
            if defs.contains(name) || !present.contains(name) {
                continue;
            }
            problems.push(Problem::block(
                "dangling_reference",
                Some(use_path),
                format!(
                    "`{name}`: {remover} removed its definition (in {def_path}) and {user} adds uses of it; the merged code refers to a name nothing defines"
                ),
            ));
        }
    }
    Ok(())
}

/// New uses of what the result marks deprecated. Only ever a warning: a
/// search that cannot run says so and holds nothing.
fn deprecated_uses(repo: &Repo, result: &Oid, branch: &Side, problems: &mut Vec<Problem>) {
    if branch.new_uses.is_empty() {
        return;
    }
    let marked = match deprecated(repo, result) {
        crate::checked::Checked::Checked(m) => m,
        crate::checked::Checked::NotChecked(why) => {
            problems.push(Problem::warn(
                "not_checked",
                None,
                format!("could not search for deprecated uses: {why}"),
            ));
            return;
        }
    };
    let mut warned = 0;
    for ((f, name), path) in &branch.new_uses {
        if warned >= 5 {
            break;
        }
        if marked.contains(name) && !branch.added_defs.contains(&(*f, name.clone())) {
            problems.push(Problem::warn(
                "deprecated_use",
                Some(path),
                format!("adds uses of `{name}`, which is marked deprecated"),
            ));
            warned += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A footer after a 0x1E byte in the body: split on that byte, the
    // footer was dropped and the branch merged.
    #[test]
    fn a_breaking_footer_after_a_record_separator_byte_is_still_read() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-merge-footer-{}-{}",
            std::process::id(),
            crate::now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let msg = "fix: tidy\n\n\u{1e}\nBREAKING CHANGE: the old API is gone\n";
        let stream = format!(
            "commit refs/heads/main\nmark :1\ncommitter T <t@example.test> 1700000000 +0000\ndata 5\nbase\n\n\
             commit refs/heads/b\nmark :2\ncommitter T <t@example.test> 1700000001 +0000\ndata {}\n{msg}\nfrom :1\n\n",
            msg.len()
        );
        let out = std::process::Command::new("git")
            .args(["init", "-q", "-b", "main"])
            .current_dir(&dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env_remove("GIT_DIR")
            .output()
            .unwrap();
        assert!(out.status.success());
        let mut child = std::process::Command::new("git")
            .args(["fast-import", "--quiet"])
            .current_dir(&dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env_remove("GIT_DIR")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write as _;
            child
                .stdin
                .take()
                .unwrap()
                .write_all(stream.as_bytes())
                .unwrap();
        }
        assert!(child.wait().unwrap().success());
        let repo = Repo::open(&dir).unwrap();
        let (main, b) = (repo.commit("main").unwrap(), repo.commit("b").unwrap());
        let mut problems = Vec::new();
        breaking(&repo, &main, &b, &mut problems).unwrap();
        assert!(
            problems
                .iter()
                .any(|p| p.code == "breaking_change" && p.detail.contains("fix: tidy")),
            "{problems:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn grep_records_keep_a_newline_in_a_path() {
        let text = "HEAD:a.rs\nb.txt\0fn helper() {}\nHEAD:c.rs\0use x;\n";
        let got: Vec<(&str, &str)> = grep_records(text).collect();
        assert_eq!(
            got,
            [
                ("HEAD:a.rs\nb.txt", "fn helper() {}"),
                ("HEAD:c.rs", "use x;")
            ]
        );
    }

    // A branch with more commits than one run reads: the oldest, past the
    // limit, declares a breaking change. Before, it went unread and the
    // branch merged.
    #[test]
    fn a_branch_with_more_commits_than_are_read_is_held_for_breaking_changes() {
        use std::fmt::Write as _;
        let dir = std::env::temp_dir().join(format!(
            "gitgo-merge-breaking-{}-{}",
            std::process::id(),
            crate::now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str], stdin: Option<&str>| -> String {
            use std::io::Write as _;
            let mut child = std::process::Command::new("git")
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env_remove("GIT_DIR")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut pipe = child.stdin.take().unwrap();
            pipe.write_all(stdin.unwrap_or("").as_bytes()).unwrap();
            drop(pipe);
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "git {args:?}");
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        git(&["init", "-q", "-b", "main"], None);
        let mut stream = String::from(
            "commit refs/heads/main\nmark :1\ncommitter T <t@example.test> 1700000000 +0000\ndata 5\nbase\n\nM 644 inline a.txt\ndata 2\na\n\n",
        );
        for i in 0..=MAX_COMMITS {
            let msg = if i == 0 {
                "feat!: drop the old API"
            } else {
                "chore: a step"
            };
            let _ = write!(
                stream,
                "commit refs/heads/long\nmark :{}\ncommitter T <t@example.test> {} +0000\ndata {}\n{msg}\nfrom :{}\n\n",
                i + 2,
                1_700_000_001 + i,
                msg.len(),
                i + 1
            );
        }
        git(&["fast-import", "--quiet"], Some(&stream));
        let repo = Repo::open(&dir).unwrap();
        let main = repo.commit("main").unwrap();
        let long = repo.commit("long").unwrap();
        let mut problems = Vec::new();
        breaking(&repo, &main, &long, &mut problems).unwrap();
        assert!(
            problems
                .iter()
                .any(|p| p.code == "breaking_change" && p.detail.contains("too many commits")),
            "{problems:?}"
        );
        // Exactly as many as are read: every one of them is read.
        let oldest = repo.commit(&format!("long~{MAX_COMMITS}")).unwrap();
        let mut problems = Vec::new();
        breaking(&repo, &oldest, &long, &mut problems).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_yaml_too_big_to_parse_still_shows_a_top_level_key_twice() {
        use std::fmt::Write as _;
        let mut big = String::from("openapi: 3.0.0\npaths:\n");
        let mut i = 0;
        while big.len() < 3_000_000 {
            let _ = writeln!(big, "  /r{i}:");
            for d in 2..24 {
                let _ = writeln!(big, "{}k{d}:", "  ".repeat(d));
            }
            let _ = writeln!(big, "{}v: {i}", "  ".repeat(24));
            i += 1;
        }
        assert_eq!(level(Kind::Yaml, "api.yaml", &big), (2, None));
        let twice = format!("x-owner: a\n{big}x-owner: b\n");
        let (ok, line) = level(Kind::Yaml, "api.yaml", &twice);
        assert_eq!(ok, 0);
        assert_eq!(line, Some(twice.lines().count()));
        // Each document has its own keys; flow text, quotes and comments.
        assert_eq!(yaml_top_twice("a: 1\n---\na: 2\n"), None);
        assert_eq!(yaml_top_twice("a: [\nb: 1,\n]\nb: 2\n"), None);
        assert_eq!(yaml_top_twice("\"a b\": 1\n'a b': 2\n"), None);
        assert_eq!(yaml_top_twice("\"a b\": 1\n\"a b\": 2\n"), Some(2));
        assert_eq!(
            yaml_top_twice("# a: 1\na: 2\nurl: http://x\nb:\n  a: 3\n"),
            None
        );
        assert_eq!(yaml_top_twice("a:\n  x: 1\nb: 2\na: 3\n"), Some(4));
        assert_eq!(yaml_top_twice("<<: *x\n<<: *y\n"), None);
    }

    #[test]
    fn breaking_marks() {
        assert!(declares_breaking("feat!: drop v1", ""));
        assert!(declares_breaking("feat(api)!: drop v1", ""));
        assert!(declares_breaking("change", "x\n\nBREAKING CHANGE: v1 gone"));
        assert!(!declares_breaking("fix: handle a!: b", ""));
        assert!(!declares_breaking("Wow!: nice", ""));
        assert!(declares_breaking("change", "BREAKING CHANGES: v1 gone"));
        assert!(declares_breaking("feat(public api)!: drop v1", ""));
        assert!(declares_breaking(
            "Merge pull request #12 from a/b",
            "feat!: drop v1"
        ));
        assert!(declares_breaking(
            "Squash (#3)",
            "* fix: x\n* refactor(db)!: y"
        ));
        assert!(!declares_breaking("so it goes!: x", ""));
        assert!(!declares_breaking(
            "fix: breaking change in docs",
            "mentions BREAKING CHANGE: inline? no"
        ));
    }

    #[test]
    fn json_levels() {
        assert_eq!(level(Kind::Json, "a.json", "{\"a\": 1}").0, 2);
        assert_eq!(level(Kind::Json, "a.json", "{\"a\": 1,}").0, 1);
        assert_eq!(level(Kind::Json, "a.json", "// c\n{\"a\": [1, 2,],}").0, 1);
        assert_eq!(level(Kind::Json, "a.json", "{\"a\": 1 \"b\": 2}").0, 0);
        assert_eq!(
            json_dups("{\"a\": 1, \"b\": {\"a\": 2}, \"a\": 3}"),
            Ok(vec!["a".to_owned()])
        );
        assert_eq!(json_dups("{\"s\": \"// not a comment,]\"}"), Ok(vec![]));
        assert_eq!(level(Kind::Json, "a.json", "{\"s\": \"// x\", }").0, 1);
    }

    #[test]
    fn js_declared_twice() {
        let both = "export function slug(s) {\n  return s;\n}\nexport function slug(s) {\n  return s.trim();\n}\n";
        assert_eq!(js_twice(both).into_iter().collect::<Vec<_>>(), vec!["slug"]);
        let overloads = "export function f(a: string): string;\nexport function f(a: number): number;\nexport function f(a: any) {\n  return a;\n}\n";
        assert!(js_twice(overloads).is_empty());
        assert!(js_twice("var a = 1;\nvar a = 2;\ninterface I {}\ninterface I {}\n").is_empty());
        assert!(
            js_twice("function a() {\n  const x = 1;\n}\nfunction b() {\n  const x = 2;\n}\n")
                .is_empty()
        );
        // Both sides add `const result` in one function: a SyntaxError.
        let in_one = "function f(a) {\n  const result = a + 1;\n  const result = a * 2;\n  return result;\n}\n";
        assert_eq!(
            js_twice(in_one).into_iter().collect::<Vec<_>>(),
            vec!["result"]
        );
        // Each loop, block and callback is its own scope; braces in strings,
        // templates and comments are not scopes.
        let apart = "for (const x of a) {\n  const y = x;\n}\nfor (const x of b) {\n  const y = x;\n}\nconst s = \"{\";\nconst t = `${s}{`;\n// {\nitems.map((i) => {\n  const y = i;\n});\n";
        assert!(js_twice(apart).is_empty(), "{:?}", js_twice(apart));
        // Inner functions may repeat a name; blocks may shadow.
        assert!(js_twice("function f() {\n  function g() {}\n  function g() {}\n}\n").is_empty());
        assert!(js_twice("const a = 1;\nif (x) {\n  const a = 2;\n}\n").is_empty());
    }

    #[test]
    fn locals_and_imports() {
        assert!(local_binding("var err error", true, Family::Go));
        assert!(local_binding("const timeout = 5;", true, Family::Js));
        assert!(!local_binding("const timeout = 5;", false, Family::Js));
        assert!(!local_binding("pub fn helper() {", true, Family::Rust));
        assert!(local_binding("def get_user(self, uid):", true, Family::Py));
        assert!(!local_binding("def get_user(uid):", false, Family::Py));
        assert_eq!(py_global("MAX_RETRIES = 3"), Some("MAX_RETRIES"));
        assert_eq!(py_global("TIMEOUT: int = 10"), Some("TIMEOUT"));
        assert_eq!(py_global("logger = get()"), None);
        assert_eq!(py_global("A == 1"), None);
        assert_eq!(py_global("MAX += 1"), None);
        assert!(imports("import debounce from 'lodash/debounce';"));
        assert!(imports("from app.users import get_user"));
        assert!(imports("const { debounce } = require('lodash');"));
        assert!(imports("use crate::lib::helper;"));
        assert!(!imports("debounce(fn, 10);"));
        assert!(local_import("import { fetchUser } from \"./api\";"));
        assert!(local_import("const { a } = require('../lib/a');"));
        assert!(local_import("pub use crate::lib::helper;"));
        assert!(local_import("from .models import User"));
        assert!(!local_import("import debounce from 'lodash/debounce';"));
        assert!(!local_import("from app.users import get_user"));
        assert!(!local_import("use serde::Deserialize;"));
    }

    #[test]
    fn audit_round_20_false_holds() {
        // A byte-order mark, a cookiecutter path, nesting past serde's 128.
        assert_eq!(level(Kind::Json, "a.json", "\u{feff}{\"a\": 1}").0, 2);
        assert_eq!(
            level(
                Kind::Json,
                "{{cookiecutter.slug}}/package.json",
                "{\"n\": {{x}}}"
            )
            .0,
            2
        );
        let deep = format!("{}{}", "[".repeat(150), "]".repeat(150));
        assert_eq!(level(Kind::Json, "a.json", &deep).0, 2);
        let deeper = format!("a: {}{}\n", "[".repeat(5000), "]".repeat(5000));
        // Not parsed at all: the parser's cost grows with depth.
        assert!(unparsed(Kind::Yaml, &deeper));
        assert_eq!(level(Kind::Yaml, "a.yml", &deeper).0, 2);
        // `{` `[` `{` `[`: four deep at the empty array.
        assert_eq!(nesting("{\"a\": [[1], {\"b\": []}]}", true), 4);
        let script = format!("{{\"s\": \"{}\\\" x\"}}", "[".repeat(300));
        assert_eq!(nesting(&script, true), 1);
        assert_eq!(nesting("a: \"[[\"", false), 2);
        let blocks = (0..300).fold(String::new(), |mut s, i| {
            use std::fmt::Write as _;
            let _ = writeln!(s, "{}k{i}:", "  ".repeat(i));
            s
        });
        assert!(yaml_depth(&blocks) >= 300);
        // GitHub expressions are YAML strings; a broken workflow is still read.
        assert!(!templated("ci.yml", "env:\n  A: ${{ secrets.A }}\n"));
        assert!(templated("chart.yaml", "name: {{ .Values.name }}\n"));
        assert!(templated(
            "chart.yaml",
            "{{- if .Values.x }}\na: 1\n{{- end }}\n"
        ));
        assert!(templated("a.yml", "- {% if x %}\n"));
        // Locale files: markers inside strings are text.
        assert!(!templated("en.json", "{\"hi\": \"Hello {{name}}\"}"));
        assert!(!templated(
            "en.yml",
            "hi: \"Hello {{name}}\"\nbye: Bye {{name}}\n"
        ));
        assert!(!templated("a.toml", "hi = \"Hello {{name}}\"\n"));
        assert!(templated("a.json", "{\"n\": {{x}}}"));
        // Comments are not templates.
        assert!(!templated("a.yml", "# owner: {{ team }}\na: 1\n"));
        assert!(!templated("a.yml", "a: 1 # {% raw %}\n"));
        assert!(templated("a.yml", "a: 1\nb: {{ x }} # note\n"));
        assert!(!templated(
            "a.toml",
            "# from {{ cookiecutter.name }}\na = 1\n"
        ));
        assert!(templated("a.toml", "a = {{ x }} # from a template\n"));
        assert!(!templated(
            "a.jsonc",
            "// {{ x }}\n/* {% y %} */ {\"a\": 1}"
        ));
        assert!(templated("a.jsonc", "/* note */ {\"a\": {{ x }}}"));
        assert_eq!(
            level(
                Kind::Json,
                "en.json",
                "{\"hi\": \"Hello {{name}}\",\n\"x\": }"
            )
            .0,
            0
        );
        assert_eq!(
            level(Kind::Yaml, "en.yml", "hi: \"Hello {{name}}\"\n b: [\n").0,
            0
        );
        assert_eq!(level(Kind::Yaml, "ci.yml", "a: ${{ x }}\nb: [\n").0, 0);
    }

    #[test]
    fn toml_and_yaml_levels() {
        assert_eq!(level(Kind::Toml, "a.toml", "[a]\nb = 1\n").0, 2);
        assert_eq!(level(Kind::Toml, "a.toml", "[a]\nb = 1\nb = 2\n").0, 0);
        assert_eq!(level(Kind::Yaml, "a.yml", "a:\n  b: 1\n").0, 2);
        assert_eq!(level(Kind::Yaml, "a.yml", "a:\n  b: 1\n c: 2\n").0, 0);
        assert_eq!(level(Kind::Yaml, "a.yml", "a: {{ .Values.x }}\n").0, 2);
        assert_eq!(level(Kind::Yaml, "a.yml", "---\na: 1\n---\nb: 2\n").0, 2);
    }

    #[test]
    fn brackets() {
        assert!(balanced("a.rs", "fn a() { let c = '{'; let s = \"}\"; }\n"));
        assert!(balanced("a.rs", "fn a() {\n    // }\n}\n"));
        assert!(!balanced("a.rs", "fn a() {\n    if x {\n}\n"));
        assert!(!balanced("a.ts", "}\n{\n"));
        assert!(balanced("a.py", "x = [1,\n  2]\ns = '('\n"));
    }

    #[test]
    fn definitions() {
        assert_eq!(
            defined("pub(crate) async fn load_all(x: u8) {", Family::Rust),
            vec!["load_all"]
        );
        assert_eq!(
            defined("pub const fn size() -> usize", Family::Rust),
            vec!["size"]
        );
        assert_eq!(
            defined("static mut COUNT: u8 = 0;", Family::Rust),
            vec!["COUNT"]
        );
        assert_eq!(defined("macro_rules! bail {", Family::Rust), vec!["bail"]);
        assert_eq!(
            defined("export async function fetchUser(id) {", Family::Js),
            vec!["fetchUser"]
        );
        assert_eq!(
            defined("export default class Store {", Family::Js),
            vec!["Store"]
        );
        assert_eq!(
            defined("const { a, b } = x;", Family::Js),
            Vec::<String>::new()
        );
        assert_eq!(
            defined(
                "func (s *Server) Handle(w http.ResponseWriter) {",
                Family::Go
            ),
            vec!["Handle"]
        );
        assert_eq!(defined("def self.build(x)", Family::Rb), vec!["build"]);
        assert_eq!(defined("async def fetch(self):", Family::Py), vec!["fetch"]);
        assert_eq!(
            defined("let s = obj.fn_name();", Family::Rust),
            Vec::<String>::new()
        );
    }

    #[test]
    fn fixtures_may_be_broken() {
        assert!(fixture("tests/fixtures/x.json"));
        assert!(fixture("src/invalid-config.json"));
        assert!(!fixture("config/app.json"));
    }

    #[test]
    fn cargo_lock_duplicates() {
        let lock = "version = 3\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n[[package]]\nname = \"a\"\nversion = \"2.0.0\"\n";
        assert_eq!(
            cargo_lock_dups(lock).into_iter().collect::<Vec<_>>(),
            vec!["a 1.0.0"]
        );
    }

    #[test]
    fn unchecked_lockfile_warning_names_moved_packages_and_the_check_command() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-sides-lock-moves-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
                .args(["-c", "commit.gpgSign=false"])
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?}: {out:?}");
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        let lock = |v: &str| {
            format!(
                "{{\"lockfileVersion\":3,\"packages\":{{\"\":{{\"name\":\"app\"}},\"node_modules/lodash\":{{\"version\":\"{v}\"}}}}}}\n"
            )
        };
        git(&["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("package.json"), "{\"name\":\"app\"}\n").unwrap();
        std::fs::write(dir.join("package-lock.json"), lock("4.17.20")).unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);
        let main_tip = Oid::parse(&git(&["rev-parse", "main"])).unwrap();

        git(&["checkout", "-q", "-b", "feat/lock"]);
        std::fs::write(dir.join("package-lock.json"), lock("4.17.21")).unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "bump lodash"]);
        let feat_tip = Oid::parse(&git(&["rev-parse", "feat/lock"])).unwrap();
        git(&["checkout", "-q", "main"]);

        let repo = Repo::open(&dir).unwrap();
        let policy = Policy::default();
        let offline = check_with_deps_mode(
            &repo,
            &policy,
            &main_tip,
            &feat_tip,
            &feat_tip,
            DepsCheckMode::Offline,
        )
        .unwrap();
        let detail = offline
            .iter()
            .find(|p| p.code == "dependencies_unchecked")
            .map(|p| p.detail.clone())
            .unwrap_or_default();
        assert!(
            detail.starts_with("locked versions moved: lodash 4.17.20 -> 4.17.21;"),
            "{detail}"
        );
        assert!(
            detail.contains("offline mode did not check security advisories")
                && detail.ends_with("Run `gitgo check --base main --deps .` to check them."),
            "{detail}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn lock_files_by_shape() {
        for p in [
            "Cargo.lock",
            "foo.lock",
            "web/yarn.lock",
            "bun.lockb",
            "gradle.lockfile",
            "app/buildscript-gradle.lockfile",
            "packages.lock.json",
            ".terraform.lock.hcl",
            "pnpm-lock.yaml",
            "conda-lock.yml",
            "package-lock.json",
            "deno.lock",
            "go.sum",
            "Package.resolved",
            "npm-shrinkwrap.json",
            "go.work.sum",
            "vcpkg-lock.json",
            "renv.lock",
            "gems.locked",
            "src/App/packages.config",
        ] {
            assert!(lockfile(p), "{p}");
        }
        for p in [
            "src/lock.rs",
            "clock.json",
            "docs/locking.md",
            "padlock.svg",
            "go.mod",
            "src/spin-lock.ts",
            "src/read_lock.py",
            "lib/file-lock.js",
            "src/mutex_lock.rs",
            "src/hooks/use-scroll-lock.ts",
            "kernel/spin_lock.c",
            "include/mutex_lock.h",
            "pkg/flock/file_lock.go",
        ] {
            assert!(!lockfile(p), "{p}");
        }
    }

    #[test]
    fn lockfile_manifest_matching_handles_workspaces_and_suffixes() {
        assert_eq!(corresponding_manifests("pnpm-lock.yaml"), &["package.json"]);
        assert_eq!(
            corresponding_manifests("apps/web/package-lock.json"),
            &["package.json"]
        );
        assert_eq!(corresponding_manifests("Cargo.lock"), &["Cargo.toml"]);
        assert!(path_matches_manifest(
            "packages/ui/package.json",
            corresponding_manifests("pnpm-lock.yaml")
        ));
        assert!(!path_matches_manifest(
            "src/index.ts",
            corresponding_manifests("pnpm-lock.yaml")
        ));
        assert!(path_matches_manifest(
            "infra/main.tf",
            corresponding_manifests(".terraform.lock.hcl")
        ));
    }

    #[test]
    fn deps_check_mode_controls_dependencies_unchecked_warning() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-sides-deps-mode-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
                .args(["-c", "commit.gpgSign=false"])
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?}: {out:?}");
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        git(&["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("package.json"), "{\"name\":\"app\"}\n").unwrap();
        std::fs::write(dir.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);
        let main_tip = Oid::parse(&git(&["rev-parse", "main"])).unwrap();

        git(&["checkout", "-q", "-b", "feat/deps"]);
        std::fs::write(
            dir.join("package.json"),
            "{\"name\":\"app\",\"version\":\"1.0.0\"}\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("pnpm-lock.yaml"),
            "lockfileVersion: '9.0'\nimporters: {}\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "update deps"]);
        let feat_tip = Oid::parse(&git(&["rev-parse", "feat/deps"])).unwrap();
        git(&["checkout", "-q", "main"]);

        let repo = Repo::open(&dir).unwrap();
        let policy = Policy::default();

        let unchecked = check_with_deps_mode(
            &repo,
            &policy,
            &main_tip,
            &feat_tip,
            &feat_tip,
            DepsCheckMode::Unchecked,
        )
        .unwrap();
        assert!(
            unchecked.iter().any(|p| {
                p.code == "dependencies_unchecked"
                    && p.detail
                        .contains("not checked here against security advisories")
            }),
            "{unchecked:?}"
        );

        let offline = check_with_deps_mode(
            &repo,
            &policy,
            &main_tip,
            &feat_tip,
            &feat_tip,
            DepsCheckMode::Offline,
        )
        .unwrap();
        assert!(
            offline.iter().any(|p| {
                p.code == "dependencies_unchecked"
                    && p.detail
                        .starts_with("changes the lock file (no registry version change parsed);")
                    && p.detail
                        .contains("offline mode did not check security advisories")
                    && p.detail
                        .ends_with("Run `gitgo check --base main --deps .` to check them.")
            }),
            "{offline:?}"
        );

        let online = check_with_deps_mode(
            &repo,
            &policy,
            &main_tip,
            &feat_tip,
            &feat_tip,
            DepsCheckMode::Online,
        )
        .unwrap();
        assert!(
            !online.iter().any(|p| p.code == "dependencies_unchecked"),
            "online mode must suppress dependencies_unchecked: {online:?}"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn moved_versions_rejects_non_regular_entries_and_enforces_budgets() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-sides-lock-budget-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
                .args(["-c", "commit.gpgSign=false"])
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?}: {out:?}");
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        git(&["init", "-q", "-b", "main"]);
        std::fs::write(
            dir.join("package-lock.json"),
            "{\"lockfileVersion\":3,\"packages\":{\"\":{\"name\":\"app\"},\"node_modules/a\":{\"version\":\"1.0.0\"}}}\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);
        let c1 = Oid::parse(&git(&["rev-parse", "HEAD"])).unwrap();

        std::fs::write(
            dir.join("package-lock.json"),
            "{\"lockfileVersion\":3,\"packages\":{\"\":{\"name\":\"app\"},\"node_modules/a\":{\"version\":\"1.0.1\"}}}\n",
        )
        .unwrap();
        // Add a symlink entry (mode 120000) directly via git index so test is portable.
        let target_blob = git(&["rev-parse", "HEAD:package-lock.json"]);
        git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("120000,{target_blob},yarn.lock"),
        ]);
        git(&["add", "package-lock.json"]);
        git(&["commit", "-q", "-m", "bump and symlink"]);
        let c2 = Oid::parse(&git(&["rev-parse", "HEAD"])).unwrap();

        let repo = Repo::open(&dir).unwrap();

        // 1. Symlink lockfile (mode 120000) is refused.
        let mut sym_budget = LockBudget {
            files_read: 0,
            max_files: MAX_FILES,
            bytes_spent: 0,
            max_bytes: BUDGET,
        };
        let sym_err = moved_versions(&repo, "yarn.lock", &c1, &c2, &mut sym_budget).unwrap_err();
        assert!(sym_err.contains("not a regular file"), "{sym_err}");

        // 2. Cumulative file-count budget is enforced.
        let mut file_budget = LockBudget {
            files_read: 1,
            max_files: 1,
            bytes_spent: 0,
            max_bytes: BUDGET,
        };
        let file_err =
            moved_versions(&repo, "package-lock.json", &c1, &c2, &mut file_budget).unwrap_err();
        assert!(file_err.contains("count budget"), "{file_err}");

        // 3. Cumulative byte budget is enforced.
        let mut byte_budget = LockBudget {
            files_read: 0,
            max_files: MAX_FILES,
            bytes_spent: 0,
            max_bytes: 16,
        };
        let byte_err =
            moved_versions(&repo, "package-lock.json", &c1, &c2, &mut byte_budget).unwrap_err();
        assert!(byte_err.contains("read budget"), "{byte_err}");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn moved_versions_decodes_utf16_lockfiles() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-sides-utf16-lock-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
                .args(["-c", "commit.gpgSign=false"])
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?}: {out:?}");
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        let to_utf16le = |s: &str| -> Vec<u8> {
            let mut out = vec![0xff, 0xfe];
            out.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
            out
        };
        git(&["init", "-q", "-b", "main"]);
        std::fs::write(
            dir.join("requirements.txt"),
            to_utf16le("requests==2.31.0\n"),
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init utf16"]);
        let c1 = Oid::parse(&git(&["rev-parse", "HEAD"])).unwrap();

        std::fs::write(
            dir.join("requirements.txt"),
            to_utf16le("requests==2.32.3\n"),
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "bump utf16"]);
        let c2 = Oid::parse(&git(&["rev-parse", "HEAD"])).unwrap();

        let repo = Repo::open(&dir).unwrap();
        let mut budget = LockBudget {
            files_read: 0,
            max_files: MAX_FILES,
            bytes_spent: 0,
            max_bytes: BUDGET,
        };
        let moved = moved_versions(&repo, "requirements.txt", &c1, &c2, &mut budget).unwrap();
        assert_eq!(moved, vec!["requests 2.31.0 -> 2.32.3"]);

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
