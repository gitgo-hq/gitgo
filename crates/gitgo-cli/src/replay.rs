//! `gitgo replay`: offline, open-source contract replay verification.
//!
//! Replays recorded HTTP request/response fixtures (JSON cassettes) against an
//! `OpenAPI` 3.0/3.1 specification (and optionally diffs against an older spec)
//! to verify that real recorded traffic still conforms to the target API
//! contract: matching path template, HTTP method, required query/header/body
//! properties, status code, and required response fields.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use gitgo_spec::Document;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cli_common::{Style, exit_gate, plural, write_json, write_stdout};
use crate::{CliError, Format, read_spec};

const MAX_CASSETTE_BYTES: usize = 16 * 1024 * 1024;
const MAX_FIXTURE_FILES: usize = 1000;
const MAX_SCHEMA_DEPTH: usize = 16;
const MAX_ARRAY_ITEMS_CHECKED: usize = 64;

#[derive(Debug, Args)]
pub(crate) struct ReplayArgs {
    /// Path to a JSON fixture file or directory of `.json` fixture cassettes.
    #[arg(long, value_name = "PATH")]
    pub(crate) fixtures: PathBuf,
    /// Target `OpenAPI` specification (JSON or YAML) to validate recorded traffic against.
    #[arg(long, value_name = "SPEC")]
    pub(crate) spec: PathBuf,
    /// Optional baseline `OpenAPI` specification to classify regressions vs pre-existing drift.
    #[arg(long, value_name = "OLD_SPEC")]
    pub(crate) baseline: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub(crate) format: Format,
    /// Shorthand for `--format json`.
    #[arg(long, conflicts_with = "format")]
    pub(crate) json: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Cassette {
    #[serde(default)]
    pub(crate) name: Option<String>,
    pub(crate) interactions: Vec<Interaction>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Interaction {
    #[serde(default)]
    pub(crate) id: Option<String>,
    pub(crate) method: String,
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) request_body: Option<Value>,
    #[serde(default)]
    pub(crate) response_status: Option<u16>,
    #[serde(default)]
    pub(crate) response_body: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ReplayViolation {
    pub(crate) cassette: String,
    pub(crate) interaction: String,
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) code: String,
    pub(crate) message: String,
    pub(crate) regression: bool,
}

#[derive(Debug, Serialize)]
struct ReplayReport {
    spec: String,
    baseline: Option<String>,
    cassettes_checked: usize,
    interactions_checked: usize,
    passed: usize,
    failed: usize,
    violations: Vec<ReplayViolation>,
}

#[allow(
    clippy::too_many_lines,
    reason = "single pass loading cassettes, validating interactions, and printing report"
)]
pub(crate) fn run(args: &ReplayArgs) -> Result<ExitCode, CliError> {
    let target = read_spec(&args.spec)?;
    let baseline = match &args.baseline {
        Some(p) => Some(read_spec(p)?),
        None => None,
    };
    let files = collect_fixture_files(&args.fixtures)?;
    if files.is_empty() {
        return Err(CliError::Git(format!(
            "no JSON fixture files found under `{}`",
            args.fixtures.display()
        )));
    }

    let mut interactions_checked = 0usize;
    let mut failed_interactions = 0usize;
    let mut violations = Vec::new();

    for file in &files {
        let f = File::open(file).map_err(|source| CliError::Read {
            path: file.display().to_string(),
            source,
        })?;
        let mut bytes = Vec::new();
        f.take((MAX_CASSETTE_BYTES as u64) + 1)
            .read_to_end(&mut bytes)
            .map_err(|source| CliError::Read {
                path: file.display().to_string(),
                source,
            })?;
        if bytes.len() > MAX_CASSETTE_BYTES {
            return Err(CliError::Git(format!(
                "cassette `{}` exceeds 16 MiB limit ({MAX_CASSETTE_BYTES} bytes)",
                file.display()
            )));
        }
        let cassette: Cassette = parse_cassette(&bytes, file)?;
        let cassette_name = cassette
            .name
            .clone()
            .unwrap_or_else(|| file.display().to_string());
        for (idx, interaction) in cassette.interactions.iter().enumerate() {
            interactions_checked += 1;
            let label = interaction
                .id
                .clone()
                .unwrap_or_else(|| format!("#{}", idx + 1));
            let target_errs = validate_interaction(&target, interaction);
            if target_errs.is_empty() {
                continue;
            }
            failed_interactions += 1;
            let mut baseline_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
            if let Some(b) = baseline.as_ref() {
                for pair in validate_interaction(b, interaction) {
                    *baseline_counts.entry(pair).or_insert(0) += 1;
                }
            }
            for (code, message) in target_errs {
                let regression = if baseline.is_some() {
                    let key = (code.clone(), message.clone());
                    if let Some(count) = baseline_counts.get_mut(&key)
                        && *count > 0
                    {
                        *count -= 1;
                        false
                    } else {
                        true
                    }
                } else {
                    true
                };
                violations.push(ReplayViolation {
                    cassette: cassette_name.clone(),
                    interaction: label.clone(),
                    method: interaction.method.to_ascii_uppercase(),
                    path: interaction.path.clone(),
                    code,
                    message,
                    regression,
                });
            }
        }
    }

    let report = ReplayReport {
        spec: args.spec.display().to_string(),
        baseline: args.baseline.as_ref().map(|p| p.display().to_string()),
        cassettes_checked: files.len(),
        interactions_checked,
        passed: interactions_checked.saturating_sub(failed_interactions),
        failed: failed_interactions,
        violations,
    };

    let format = if args.json { Format::Json } else { args.format };
    match format {
        Format::Json => write_json(&report)?,
        Format::Text => {
            let style = Style::stdout();
            let mut out = String::new();
            let _ = writeln!(
                out,
                "{} {} across {} — {} passed, {} failed",
                style.bold("gitgo replay:"),
                plural(report.interactions_checked, "interaction", "interactions"),
                plural(report.cassettes_checked, "cassette", "cassettes"),
                report.passed,
                report.failed
            );
            for v in &report.violations {
                let tag = if v.regression {
                    style.red_bold("REGRESSION")
                } else {
                    style.yellow("DRIFT")
                };
                let _ = writeln!(
                    out,
                    "  [{tag}] {} {} ({} / {}) {}: {}",
                    crate::render::clean(&v.method),
                    crate::render::clean(&v.path),
                    crate::render::clean(&v.cassette),
                    crate::render::clean(&v.interaction),
                    crate::render::clean(&v.code),
                    crate::render::clean(&v.message)
                );
            }
            write_stdout(&out)?;
        }
    }

    let should_fail = if args.baseline.is_some() {
        report.violations.iter().any(|v| v.regression)
    } else {
        report.failed > 0
    };
    Ok(exit_gate(should_fail))
}

fn collect_fixture_files(path: &Path) -> Result<Vec<PathBuf>, CliError> {
    let meta = fs::symlink_metadata(path).map_err(|source| CliError::Read {
        path: path.display().to_string(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(CliError::Git(format!(
            "refusing symlink fixture path `{}`",
            path.display()
        )));
    }
    if meta.file_type().is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !meta.file_type().is_dir() {
        return Err(CliError::Git(format!(
            "fixture path `{}` does not exist",
            path.display()
        )));
    }
    let mut files = Vec::new();
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|source| CliError::Read {
            path: dir.display().to_string(),
            source,
        })? {
            let entry = entry.map_err(|source| CliError::Read {
                path: dir.display().to_string(),
                source,
            })?;
            entries.push(entry.path());
        }
        entries.sort();
        for p in entries {
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.file_type().is_dir() {
                stack.push(p);
            } else if m.file_type().is_file()
                && p.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            {
                // Past the cap the rest would go unchecked, and a run that
                // checked only part must not pass.
                if files.len() >= MAX_FIXTURE_FILES {
                    return Err(CliError::Git(format!(
                        "`{}` holds more than {MAX_FIXTURE_FILES} fixture files, the most one run replays; point --fixtures at a smaller directory",
                        path.display()
                    )));
                }
                files.push(p);
            }
        }
    }
    files.sort();
    Ok(files)
}

fn parse_cassette(bytes: &[u8], file: &Path) -> Result<Cassette, CliError> {
    let trimmed = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let first = trimmed.iter().copied().find(|b| !b.is_ascii_whitespace());
    if first == Some(b'[') {
        let interactions: Vec<Interaction> = serde_json::from_slice(trimmed).map_err(|e| {
            CliError::Git(format!("invalid replay cassette `{}`: {e}", file.display()))
        })?;
        return Ok(Cassette {
            name: Some(file.display().to_string()),
            interactions,
        });
    }
    serde_json::from_slice::<Cassette>(trimmed)
        .map_err(|e| CliError::Git(format!("invalid replay cassette `{}`: {e}", file.display())))
}

/// Validates one recorded HTTP interaction against an OpenAPI `Document`.
pub(crate) fn validate_interaction(
    doc: &Document,
    interaction: &Interaction,
) -> Vec<(String, String)> {
    let mut errs = Vec::new();
    let root = doc.root();
    let Some(paths) = root.get("paths").and_then(Value::as_object) else {
        errs.push((
            "spec-no-paths".to_owned(),
            "specification defines no paths".to_owned(),
        ));
        return errs;
    };

    let without_frag = interaction
        .path
        .split('#')
        .next()
        .unwrap_or(&interaction.path);
    let clean_path = without_frag.split('?').next().unwrap_or(without_frag);
    let matched = match_path_template(paths, clean_path).or_else(|| {
        server_base_paths(root).into_iter().find_map(|prefix| {
            let stripped = clean_path.strip_prefix(prefix.as_str())?;
            let candidate = if stripped.is_empty() {
                "/"
            } else if stripped.starts_with('/') {
                stripped
            } else {
                return None;
            };
            match_path_template(paths, candidate)
        })
    });
    let Some((template, raw_path_item)) = matched else {
        errs.push((
            "operation-missing".to_owned(),
            format!("no OpenAPI path template matches `{clean_path}`"),
        ));
        return errs;
    };
    let path_item = resolve_ref(root, raw_path_item);

    let method_lower = interaction.method.trim().to_ascii_lowercase();
    let Some(op) = path_item.get(&method_lower).and_then(Value::as_object) else {
        errs.push((
            "method-missing".to_owned(),
            format!(
                "method `{}` is not defined on `{template}`",
                interaction.method.to_ascii_uppercase()
            ),
        ));
        return errs;
    };

    check_required_query_params(root, path_item, op, template, without_frag, &mut errs);
    check_request_and_response(root, op, template, interaction, &mut errs);

    errs
}

fn server_base_paths(root: &Value) -> Vec<String> {
    let mut bases = Vec::new();
    let Some(servers) = root.get("servers").and_then(Value::as_array) else {
        return bases;
    };
    for srv in servers {
        let Some(url) = srv.get("url").and_then(Value::as_str) else {
            continue;
        };
        let path_part = if let Some((_, rest)) = url.split_once("://") {
            rest.find('/').map_or("", |idx| &rest[idx..])
        } else {
            url
        };
        let trimmed = path_part.trim_end_matches('/');
        if !trimmed.is_empty() && trimmed.starts_with('/') {
            bases.push(trimmed.to_owned());
        }
    }
    bases
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn check_required_query_params(
    root: &Value,
    path_item: &Value,
    op: &serde_json::Map<String, Value>,
    template: &str,
    raw_path: &str,
    errs: &mut Vec<(String, String)>,
) {
    let query_keys: Vec<String> = raw_path
        .split_once('?')
        .map(|(_, q)| {
            q.split('&')
                .filter_map(|pair| pair.split('=').next())
                .filter(|k| !k.is_empty())
                .map(|k| percent_decode(&k.replace('+', " ")))
                .collect()
        })
        .unwrap_or_default();
    let mut seen_op_params = std::collections::HashSet::new();
    let mut check_param = |raw_param: &Value, is_op_level: bool| {
        let param = resolve_ref(root, raw_param);
        if param.get("in").and_then(Value::as_str) != Some("query") {
            return;
        }
        let Some(name) = param.get("name").and_then(Value::as_str) else {
            return;
        };
        if is_op_level {
            seen_op_params.insert(name.to_owned());
        } else if seen_op_params.contains(name) {
            return;
        }
        if param.get("required").and_then(Value::as_bool) == Some(true)
            && !query_keys.iter().any(|k| k == name)
        {
            errs.push((
                format!("missing-query-param:{name}"),
                format!("required query parameter `{name}` missing on `{template}`"),
            ));
        }
    };
    if let Some(params) = op.get("parameters").and_then(Value::as_array) {
        for raw_param in params {
            check_param(raw_param, true);
        }
    }
    if let Some(params) = path_item.get("parameters").and_then(Value::as_array) {
        for raw_param in params {
            check_param(raw_param, false);
        }
    }
}

fn check_request_and_response(
    root: &Value,
    op: &serde_json::Map<String, Value>,
    template: &str,
    interaction: &Interaction,
    errs: &mut Vec<(String, String)>,
) {
    // Check request body against JSON schema required properties & removed properties.
    if let Some(req_body_spec) = op.get("requestBody") {
        let req_body_spec = resolve_ref(root, req_body_spec);
        let required_body = req_body_spec
            .get("required")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if required_body && interaction.request_body.is_none() {
            errs.push((
                "missing-request-body".to_owned(),
                format!(
                    "`{} {template}` requires a request body",
                    interaction.method.to_ascii_uppercase()
                ),
            ));
        }
        if let Some(body_val) = &interaction.request_body
            && let Some(schema) = extract_json_schema(req_body_spec)
        {
            let empty_inherited = BTreeSet::new();
            let _ = check_value_schema(
                root,
                schema,
                body_val,
                "request",
                "",
                0,
                &empty_inherited,
                errs,
            );
        }
    }

    // Check response status and body against spec responses.
    if let Some(status) = interaction.response_status
        && let Some(responses) = op.get("responses").and_then(Value::as_object)
    {
        let status_key = status.to_string();
        let class_key = format!("{}XX", status / 100);
        let resp_spec = responses
            .get(&status_key)
            .or_else(|| responses.get(&class_key))
            .or_else(|| responses.get("default"));
        match resp_spec {
            None => {
                errs.push((
                    format!("response-status-undocumented:{status}"),
                    format!("response status {status} is not documented on `{template}`"),
                ));
            }
            Some(spec_val) => {
                let spec_val = resolve_ref(root, spec_val);
                if let Some(resp_body) = &interaction.response_body
                    && let Some(schema) = extract_json_schema(spec_val)
                {
                    let empty_inherited = BTreeSet::new();
                    let _ = check_value_schema(
                        root,
                        schema,
                        resp_body,
                        "response",
                        "",
                        0,
                        &empty_inherited,
                        errs,
                    );
                }
            }
        }
    }
}

fn segment_matches_template(tpl: &str, concrete: &str) -> Option<usize> {
    if tpl == concrete {
        return Some(2);
    }
    if !tpl.contains('{') {
        return None;
    }
    // Split template segment into alternating literal parts and `{param}` placeholders
    // so partial templates like `users/{id}.json` match `users/42.json`.
    let mut literals: Vec<&str> = Vec::new();
    let mut rest = tpl;
    while let Some(open) = rest.find('{') {
        literals.push(&rest[..open]);
        let after_open = &rest[open + 1..];
        let close = after_open.find('}')?;
        if close == 0 {
            return None;
        }
        rest = &after_open[close + 1..];
    }
    literals.push(rest);

    let first = literals[0];
    let last = *literals.last()?;
    if !concrete.starts_with(first) || !concrete.ends_with(last) {
        return None;
    }
    if concrete.len() < first.len() + last.len() {
        return None;
    }
    let mut cursor = &concrete[first.len()..concrete.len() - last.len()];
    if literals.len() == 2 {
        return (!cursor.is_empty()).then_some(usize::from(!first.is_empty() || !last.is_empty()));
    }
    for lit in &literals[1..literals.len() - 1] {
        if lit.is_empty() {
            return None;
        }
        let pos = cursor.find(lit)?;
        if pos == 0 {
            return None;
        }
        cursor = &cursor[pos + lit.len()..];
    }
    (!cursor.is_empty()).then_some(1)
}

fn match_path_template<'a>(
    paths: &'a serde_json::Map<String, Value>,
    concrete: &str,
) -> Option<(&'a str, &'a Value)> {
    if let Some((k, v)) = paths.get_key_value(concrete) {
        return Some((k.as_str(), v));
    }
    let concrete_segs: Vec<&str> = concrete.trim_matches('/').split('/').collect();
    let mut best: Option<(usize, &'a str, &'a Value)> = None;
    for (template, item) in paths {
        let tpl_segs: Vec<&str> = template.trim_matches('/').split('/').collect();
        if tpl_segs.len() != concrete_segs.len() {
            continue;
        }
        let mut score = 0usize;
        let mut matched = true;
        for (t, c) in tpl_segs.iter().zip(&concrete_segs) {
            if let Some(s) = segment_matches_template(t, c) {
                score += s;
            } else {
                matched = false;
                break;
            }
        }
        if matched && best.is_none_or(|(best_score, _, _)| score > best_score) {
            best = Some((score, template.as_str(), item));
        }
    }
    best.map(|(_, t, v)| (t, v))
}

fn resolve_ref<'a>(root: &'a Value, node: &'a Value) -> &'a Value {
    let mut visited = HashSet::new();
    visited.insert(std::ptr::from_ref(node));
    resolve_ref_with_visited(root, node, &mut visited)
}

fn resolve_ref_with_visited<'a>(
    root: &'a Value,
    mut node: &'a Value,
    visited: &mut HashSet<*const Value>,
) -> &'a Value {
    for _ in 0..16 {
        let Some(reference) = node.get("$ref").and_then(Value::as_str) else {
            break;
        };
        let Some(pointer) = reference.strip_prefix('#') else {
            break;
        };
        let decoded = percent_decode(pointer);
        let Some(target) = root.pointer(&decoded) else {
            break;
        };
        if !visited.insert(std::ptr::from_ref(target)) {
            break;
        }
        node = target;
    }
    node
}

fn extract_json_schema(container: &Value) -> Option<&Value> {
    let content = container.get("content")?.as_object()?;
    let media = content
        .get("application/json")
        .or_else(|| {
            content
                .iter()
                .find(|(k, _)| k.contains("json"))
                .map(|(_, v)| v)
        })
        .or_else(|| content.get("application/x-www-form-urlencoded"))?;
    // Keep the raw schema node (without stripping `$ref` siblings) so OpenAPI 3.1
    // sibling keywords alongside `$ref` are preserved by `collect_all_of_members`.
    media.get("schema")
}

fn schema_allows_null(schema: &Value) -> bool {
    if schema.get("nullable").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    match schema.get("type") {
        Some(Value::String(s)) => s == "null",
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some("null")),
        _ => false,
    }
}

fn member_constrains_value(m: &Value) -> bool {
    !schema_types(m).is_empty()
        || m.get("enum").and_then(Value::as_array).is_some()
        || m.get("properties").is_some()
        || m.get("required").is_some()
        || m.get("items").is_some()
}

fn member_allows_null(m: &Value) -> bool {
    if schema_allows_null(m) {
        return true;
    }
    schema_types(m).is_empty()
        && m.get("enum")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(Value::is_null))
}

fn schema_allows_null_resolved(
    root: &Value,
    schema: &Value,
    depth: usize,
    visited: &mut HashSet<*const Value>,
) -> bool {
    if depth >= MAX_SCHEMA_DEPTH || !visited.insert(std::ptr::from_ref(schema)) {
        return false;
    }
    let direct_nullable = schema_allows_null(schema);
    if let Some(all_of) = schema.get("allOf").and_then(Value::as_array) {
        if all_of.is_empty() {
            return member_allows_null(schema);
        }
        // Classic OpenAPI 3.0 nullable `$ref` wrapper idiom:
        // `{ "nullable": true, "allOf": [{ "$ref": "..." }] }`.
        if direct_nullable
            && !member_constrains_value(schema)
            && all_of.len() == 1
            && all_of[0].get("$ref").is_some()
            && all_of[0].as_object().is_some_and(|o| o.len() == 1)
        {
            return true;
        }
        let mut saw_constraint = false;
        let mut any_allows = direct_nullable;
        if member_constrains_value(schema) {
            saw_constraint = true;
            if !member_allows_null(schema) {
                return false;
            }
        }
        for sub in all_of {
            let mut sub_visited = visited.clone();
            let sub_allows = schema_allows_null_resolved(root, sub, depth + 1, &mut sub_visited);
            if sub_allows {
                any_allows = true;
            }
            let mut sub_members = Vec::new();
            let mut m_vis = HashSet::new();
            collect_all_of_members(root, sub, depth + 1, &mut m_vis, &mut sub_members);
            if sub_members.iter().any(|m| member_constrains_value(m)) {
                saw_constraint = true;
                if !sub_allows {
                    return false;
                }
            }
        }
        return if saw_constraint { true } else { any_allows };
    }
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        if direct_nullable {
            return true;
        }
        if member_constrains_value(schema) && !member_allows_null(schema) {
            return false;
        }
        if let Some(pointer) = reference.strip_prefix('#')
            && let Some(target) = root.pointer(&percent_decode(pointer))
        {
            return schema_allows_null_resolved(root, target, depth + 1, visited);
        }
        return false;
    }
    member_allows_null(schema)
}

fn all_of_allows_null(root: &Value, schema: &Value, depth: usize) -> bool {
    let mut visited = HashSet::new();
    schema_allows_null_resolved(root, schema, depth, &mut visited)
}

fn schema_types(schema: &Value) -> Vec<&str> {
    match schema.get("type") {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(arr)) => arr.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

#[allow(
    clippy::float_cmp,
    reason = "exact zero fractional part check for JSON integer values"
)]
fn value_matches_type(actual: &Value, expected: &str) -> bool {
    match expected {
        "null" => actual.is_null(),
        "boolean" => actual.is_boolean(),
        "string" => actual.is_string(),
        "array" => actual.is_array(),
        "object" => actual.is_object(),
        "number" => actual.is_number(),
        "integer" => {
            actual.as_i64().is_some()
                || actual.as_u64().is_some()
                || actual
                    .as_f64()
                    .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
        }
        _ => true,
    }
}

fn actual_json_type(actual: &Value) -> &'static str {
    match actual {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn type_mismatch_err(
    direction: &str,
    prefix: &str,
    expected: &[&str],
    actual: &Value,
) -> (String, String) {
    let code = if prefix.is_empty() {
        format!("{direction}-type-mismatch")
    } else {
        format!("{direction}-type-mismatch:{prefix}")
    };
    let where_desc = if prefix.is_empty() {
        format!("{direction} body")
    } else {
        format!("{direction} field `{prefix}`")
    };
    let exp = expected.join("|");
    let got = actual_json_type(actual);
    (code, format!("expected {exp} for {where_desc}, got {got}"))
}

/// Recursively flattens `schema` and any nested `allOf` sub-schemas (resolving `$ref`s
/// while preserving OpenAPI 3.1 sibling keywords alongside `$ref`), guarded against cycles
/// via `visited` and bounded by `MAX_SCHEMA_DEPTH`.
fn collect_all_of_members<'a>(
    root: &'a Value,
    schema: &'a Value,
    depth: usize,
    visited: &mut HashSet<*const Value>,
    out: &mut Vec<&'a Value>,
) {
    if depth >= MAX_SCHEMA_DEPTH || !visited.insert(std::ptr::from_ref(schema)) {
        return;
    }
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        let has_siblings = schema
            .as_object()
            .is_some_and(|obj| obj.keys().any(|k| k != "$ref"));
        if has_siblings {
            out.push(schema);
            if let Some(all_of) = schema.get("allOf").and_then(Value::as_array) {
                for sub in all_of {
                    collect_all_of_members(root, sub, depth + 1, visited, out);
                }
            }
        }
        if let Some(pointer) = reference.strip_prefix('#') {
            let decoded = percent_decode(pointer);
            if let Some(target) = root.pointer(&decoded) {
                collect_all_of_members(root, target, depth + 1, visited, out);
            }
        }
        return;
    }
    out.push(schema);
    if let Some(all_of) = schema.get("allOf").and_then(Value::as_array) {
        for sub in all_of {
            collect_all_of_members(root, sub, depth + 1, visited, out);
        }
    }
}

fn join_field(prefix: &str, field: &str) -> String {
    if prefix.is_empty() {
        field.to_owned()
    } else {
        format!("{prefix}.{field}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchemaCheckOutcome {
    Checked,
    DepthExceeded,
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "recursively validates OpenAPI 3.0/3.1 primitives, enums, objects, arrays, and allOf/oneOf/anyOf combinators"
)]
fn check_value_schema(
    root: &Value,
    schema: &Value,
    actual: &Value,
    direction: &str,
    prefix: &str,
    depth: usize,
    inherited_props: &BTreeSet<&str>,
    errs: &mut Vec<(String, String)>,
) -> SchemaCheckOutcome {
    if depth >= MAX_SCHEMA_DEPTH {
        return SchemaCheckOutcome::DepthExceeded;
    }
    let mut visited = HashSet::new();
    let mut members = Vec::new();
    collect_all_of_members(root, schema, depth, &mut visited, &mut members);
    if members.is_empty() {
        return SchemaCheckOutcome::Checked;
    }
    if actual.is_null() && all_of_allows_null(root, schema, depth) {
        return SchemaCheckOutcome::Checked;
    }

    // Collect `merged_props` from `allOf` members upfront so `oneOf`/`anyOf`
    // branches recognize fields declared on parent/base schemas (polymorphic inheritance).
    let mut merged_required: BTreeSet<&str> = BTreeSet::new();
    let mut merged_props: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
    let mut has_any_props = false;
    let mut disallow_additional_request = false;
    let mut allow_additional_response = false;
    let mut additional_schemas: Vec<&Value> = Vec::new();
    for m in &members {
        if let Some(required) = m.get("required").and_then(Value::as_array) {
            for req in required {
                if let Some(field) = req.as_str() {
                    merged_required.insert(field);
                }
            }
        }
        if let Some(props) = m.get("properties").and_then(Value::as_object) {
            has_any_props = true;
            for (k, v) in props {
                merged_props.entry(k.as_str()).or_default().push(v);
            }
        }
        match m.get("additionalProperties") {
            Some(Value::Bool(false)) => disallow_additional_request = true,
            Some(Value::Bool(true)) => allow_additional_response = true,
            Some(schema @ Value::Object(_)) => {
                allow_additional_response = true;
                additional_schemas.push(schema);
            }
            _ => {}
        }
    }

    let mut branch_inherited: BTreeSet<&str> = inherited_props.clone();
    branch_inherited.extend(merged_props.keys().copied());

    let mut has_branch_combinator = false;
    for m in &members {
        for comb in ["oneOf", "anyOf"] {
            if let Some(branches) = m.get(comb).and_then(Value::as_array)
                && !branches.is_empty()
            {
                has_branch_combinator = true;
                // Do not evaluate `oneOf`/`anyOf` branches at the depth boundary:
                // truncated branches would otherwise return 0 errors and falsely
                // trigger `oneof-ambiguous` or silently bypass `anyOf`.
                if depth + 1 >= MAX_SCHEMA_DEPTH {
                    continue;
                }
                let mut best_errs: Option<Vec<(String, String)>> = None;
                let mut matches = 0usize;
                let mut depth_truncated = false;
                for sub in branches {
                    let mut branch_errs = Vec::new();
                    let outcome = check_value_schema(
                        root,
                        sub,
                        actual,
                        direction,
                        prefix,
                        depth + 1,
                        &branch_inherited,
                        &mut branch_errs,
                    );
                    if outcome == SchemaCheckOutcome::DepthExceeded {
                        depth_truncated = true;
                        break;
                    }
                    if branch_errs.is_empty() {
                        matches += 1;
                        if comb == "anyOf" {
                            break;
                        }
                    } else if best_errs
                        .as_ref()
                        .is_none_or(|b| branch_errs.len() < b.len())
                    {
                        best_errs = Some(branch_errs);
                    }
                }
                if depth_truncated {
                    continue;
                }
                if matches == 0
                    && let Some(be) = best_errs
                {
                    errs.extend(be);
                } else if comb == "oneOf" && matches > 1 {
                    let code = if prefix.is_empty() {
                        format!("{direction}-oneof-ambiguous")
                    } else {
                        format!("{direction}-oneof-ambiguous:{prefix}")
                    };
                    let where_desc = if prefix.is_empty() {
                        format!("{direction} body")
                    } else {
                        format!("{direction} field `{prefix}`")
                    };
                    errs.push((
                        code,
                        format!(
                            "{where_desc} matched {matches} branches of `oneOf` (expected exactly 1)"
                        ),
                    ));
                }
            }
        }
    }

    let mut type_mismatched = false;
    for m in &members {
        let expected = schema_types(m);
        if !expected.is_empty() && !expected.iter().any(|t| value_matches_type(actual, t)) {
            type_mismatched = true;
            errs.push(type_mismatch_err(direction, prefix, &expected, actual));
            break;
        }
    }
    if !type_mismatched {
        let expects_object_implicitly = members.iter().any(|m| {
            schema_types(m).is_empty()
                && (m.get("properties").is_some() || m.get("required").is_some())
        });
        let expects_array_implicitly = members
            .iter()
            .any(|m| schema_types(m).is_empty() && m.get("items").is_some());
        if expects_object_implicitly && !actual.is_object() {
            type_mismatched = true;
            errs.push(type_mismatch_err(direction, prefix, &["object"], actual));
        } else if expects_array_implicitly && !actual.is_array() {
            type_mismatched = true;
            errs.push(type_mismatch_err(direction, prefix, &["array"], actual));
        }
    }
    for m in &members {
        if let Some(allowed) = m.get("enum").and_then(Value::as_array)
            && !allowed.iter().any(|v| v == actual)
        {
            let code = if prefix.is_empty() {
                format!("{direction}-enum-mismatch")
            } else {
                format!("{direction}-enum-mismatch:{prefix}")
            };
            let where_desc = if prefix.is_empty() {
                format!("{direction} body")
            } else {
                format!("{direction} field `{prefix}`")
            };
            errs.push((
                code,
                format!("value for {where_desc} is not in allowed enum values"),
            ));
            break;
        }
    }
    if type_mismatched {
        return SchemaCheckOutcome::Checked;
    }

    let empty_inherited = BTreeSet::new();
    if let Some(items) = actual.as_array() {
        for m in &members {
            if let Some(item_schema) = m.get("items") {
                for (idx, item) in items.iter().take(MAX_ARRAY_ITEMS_CHECKED).enumerate() {
                    let item_prefix = if prefix.is_empty() {
                        format!("[{idx}]")
                    } else {
                        format!("{prefix}[{idx}]")
                    };
                    let _ = check_value_schema(
                        root,
                        item_schema,
                        item,
                        direction,
                        &item_prefix,
                        depth + 1,
                        &empty_inherited,
                        errs,
                    );
                }
            }
        }
        return SchemaCheckOutcome::Checked;
    }

    let Some(obj) = actual.as_object() else {
        return SchemaCheckOutcome::Checked;
    };

    for field in &merged_required {
        if !obj.contains_key(*field) {
            let path = join_field(prefix, field);
            errs.push((
                format!("{direction}-missing-required:{path}"),
                format!("required {direction} field `{path}` is absent"),
            ));
        }
    }

    if direction == "request" && disallow_additional_request && !has_branch_combinator {
        for key in obj.keys() {
            if !merged_props.contains_key(key.as_str()) && !inherited_props.contains(key.as_str()) {
                let path = join_field(prefix, key);
                errs.push((
                    format!("request-unknown-property:{path}"),
                    format!("request property `{path}` is not allowed by schema"),
                ));
            }
        }
    }
    if direction == "response"
        && !allow_additional_response
        && !has_branch_combinator
        && (has_any_props || disallow_additional_request)
    {
        // Flag fields the fixture expects that were dropped from the target schema.
        for key in obj.keys() {
            if !merged_props.contains_key(key.as_str()) && !inherited_props.contains(key.as_str()) {
                let path = join_field(prefix, key);
                errs.push((
                    format!("response-removed-property:{path}"),
                    format!("recorded response field `{path}` is no longer defined in schema"),
                ));
            }
        }
    }

    for (key, val) in obj {
        let child_prefix = join_field(prefix, key);
        if let Some(prop_schemas) = merged_props.get(key.as_str()) {
            for prop_schema in prop_schemas {
                let _ = check_value_schema(
                    root,
                    prop_schema,
                    val,
                    direction,
                    &child_prefix,
                    depth + 1,
                    &empty_inherited,
                    errs,
                );
            }
        } else if !inherited_props.contains(key.as_str()) && !additional_schemas.is_empty() {
            for add_schema in &additional_schemas {
                let _ = check_value_schema(
                    root,
                    add_schema,
                    val,
                    direction,
                    &child_prefix,
                    depth + 1,
                    &empty_inherited,
                    errs,
                );
            }
        }
    }
    SchemaCheckOutcome::Checked
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_doc(with_charges: bool, require_currency: bool) -> Document {
        let mut props = json!({ "id": { "type": "string" } });
        if with_charges {
            props["charges"] = json!({ "type": "object" });
        }
        let req_required = if require_currency {
            json!(["amount", "currency"])
        } else {
            json!(["amount"])
        };
        let raw = json!({
            "openapi": "3.0.0",
            "info": { "title": "Test", "version": "1.0" },
            "paths": {
                "/v1/payment_intents/{id}": {
                    "post": {
                        "requestBody": {
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": req_required,
                                        "additionalProperties": false,
                                        "properties": {
                                            "amount": { "type": "integer" },
                                            "currency": { "type": "string" }
                                        }
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "required": ["id"],
                                            "properties": props
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        Document::from_value(raw).unwrap()
    }

    #[test]
    fn replay_catches_removed_response_field_and_new_required_request_field() {
        let old = sample_doc(true, false);
        let new = sample_doc(false, true);

        let interaction = Interaction {
            id: Some("pi-create".into()),
            method: "POST".into(),
            path: "/v1/payment_intents/pi_123".into(),
            request_body: Some(json!({ "amount": 1000 })),
            response_status: Some(200),
            response_body: Some(json!({ "id": "pi_123", "charges": {} })),
        };

        let old_errs = validate_interaction(&old, &interaction);
        assert!(old_errs.is_empty(), "{old_errs:?}");
        let errs = validate_interaction(&new, &interaction);
        assert!(
            errs.iter()
                .any(|(c, _)| c == "request-missing-required:currency"),
            "{errs:?}"
        );
        assert!(
            errs.iter()
                .any(|(c, _)| c == "response-removed-property:charges"),
            "{errs:?}"
        );
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "end-to-end replay fixture covering allOf inheritance, primitive types, enums, and nullability"
    )]
    fn replay_merges_all_of_inheritance_and_validates_primitives_enums_and_null() {
        let raw = json!({
            "openapi": "3.0.0",
            "info": { "title": "Inherit", "version": "1.0" },
            "components": {
                "schemas": {
                    "Base": {
                        "type": "object",
                        "required": ["id"],
                        "properties": {
                            "id": { "type": "string" }
                        }
                    },
                    "Order": {
                        "allOf": [
                            { "$ref": "#/components/schemas/Base" },
                            {
                                "type": "object",
                                "required": ["status", "amount"],
                                "properties": {
                                    "status": { "type": "string", "enum": ["open", "paid"] },
                                    "amount": { "type": "integer" },
                                    "tag": {
                                        "oneOf": [
                                            { "type": "string" },
                                            { "type": "integer" }
                                        ]
                                    },
                                    "note": {
                                        "anyOf": [
                                            { "type": "string" },
                                            { "type": "null" }
                                        ]
                                    }
                                }
                            }
                        ],
                        "additionalProperties": false
                    }
                }
            },
            "paths": {
                "/orders": {
                    "post": {
                        "requestBody": {
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/Order" }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": { "$ref": "#/components/schemas/Order" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        let doc = Document::from_value(raw).unwrap();

        // Valid inherited object must produce zero errors (no false positives from `allOf`).
        let ok = Interaction {
            id: Some("ok".into()),
            method: "POST".into(),
            path: "/orders".into(),
            request_body: Some(json!({
                "id": "ord_1",
                "status": "paid",
                "amount": 500,
                "tag": "vip",
                "note": null
            })),
            response_status: Some(200),
            response_body: Some(json!({
                "id": "ord_1",
                "status": "paid",
                "amount": 500,
                "tag": 42,
                "note": "hello"
            })),
        };
        let ok_errs = validate_interaction(&doc, &ok);
        assert!(ok_errs.is_empty(), "unexpected errors: {ok_errs:?}");

        // Invalid primitive types, enum mismatch, non-nullable null, oneOf bypass, and unknown/removed fields must fail.
        let bad = Interaction {
            id: Some("bad".into()),
            method: "POST".into(),
            path: "/orders".into(),
            request_body: Some(json!({
                "id": null,
                "status": "cancelled",
                "amount": 12.5,
                "tag": true,
                "extra": "nope"
            })),
            response_status: Some(200),
            response_body: Some(json!({
                "id": "ord_1",
                "status": "open",
                "amount": "500",
                "removed_field": true
            })),
        };
        let bad_errs = validate_interaction(&doc, &bad);
        assert!(
            bad_errs
                .iter()
                .any(|(c, _)| c == "request-type-mismatch:id"),
            "{bad_errs:?}"
        );
        assert!(
            bad_errs
                .iter()
                .any(|(c, _)| c == "request-enum-mismatch:status"),
            "{bad_errs:?}"
        );
        assert!(
            bad_errs
                .iter()
                .any(|(c, _)| c == "request-type-mismatch:amount"),
            "{bad_errs:?}"
        );
        assert!(
            bad_errs
                .iter()
                .any(|(c, _)| c == "request-type-mismatch:tag"),
            "{bad_errs:?}"
        );
        assert!(
            bad_errs
                .iter()
                .any(|(c, _)| c == "request-unknown-property:extra"),
            "{bad_errs:?}"
        );
        assert!(
            bad_errs
                .iter()
                .any(|(c, _)| c == "response-type-mismatch:amount"),
            "{bad_errs:?}"
        );
        assert!(
            bad_errs
                .iter()
                .any(|(c, _)| c == "response-removed-property:removed_field"),
            "{bad_errs:?}"
        );
    }

    #[test]
    fn oneof_rejects_ambiguous_multi_match_and_additional_properties_schema_validates_extras() {
        let raw = json!({
            "openapi": "3.0.0",
            "info": { "title": "OneOfAndMap", "version": "1.0" },
            "paths": {
                "/items": {
                    "post": {
                        "requestBody": {
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "choice": {
                                                "oneOf": [
                                                    { "type": "object", "properties": { "a": { "type": "string" } } },
                                                    { "type": "object", "properties": { "b": { "type": "string" } } }
                                                ]
                                            },
                                            "metadata": {
                                                "type": "object",
                                                "properties": {
                                                    "known": { "type": "string" }
                                                },
                                                "additionalProperties": { "type": "integer" }
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        "responses": { "200": { "description": "ok" } }
                    }
                }
            }
        });
        let doc = Document::parse(&serde_json::to_vec(&raw).unwrap()).unwrap();
        let bad = Interaction {
            id: Some("oneof-and-addprops".into()),
            method: "POST".into(),
            path: "/items".into(),
            request_body: Some(json!({
                "choice": { "a": "ok", "b": "also-matches" },
                "metadata": { "known": "yes", "extra_num": "not-an-integer" }
            })),
            response_status: Some(200),
            response_body: None,
        };
        let errs = validate_interaction(&doc, &bad);
        assert!(
            errs.iter()
                .any(|(c, _)| c == "request-oneof-ambiguous:choice"),
            "oneOf matching 2 branches must fail: {errs:?}"
        );
        assert!(
            errs.iter()
                .any(|(c, _)| c == "request-type-mismatch:metadata.extra_num"),
            "additionalProperties schema must validate extra keys: {errs:?}"
        );

        // Object cassette with a broken field must report the real object error,
        // not `expected a sequence`.
        let err = parse_cassette(
            br#"{"name": "demo", "interactions": [{"method": 123, "path": "/x"}]}"#,
            Path::new("broken.json"),
        )
        .unwrap_err()
        .to_string();
        assert!(
            !err.contains("expected a sequence"),
            "object cassette error should not be masked: {err}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cyclic_all_of_ref_siblings_polymorphic_oneof_nullable_and_empty_object_additional_props() {
        // 1. Cyclic `allOf` with duplicate self-refs must terminate without OOM.
        let cyclic = json!({
            "openapi": "3.1.0",
            "info": { "title": "Cycle", "version": "1.0" },
            "components": {
                "schemas": {
                    "Loop": {
                        "allOf": [
                            { "$ref": "#/components/schemas/Loop" },
                            { "$ref": "#/components/schemas/Loop" },
                            { "type": "object", "properties": { "ok": { "type": "boolean" } } }
                        ]
                    },
                    "Base": {
                        "type": "object",
                        "required": ["id"],
                        "properties": { "id": { "type": "string" } }
                    }
                }
            },
            "paths": {
                "/cycle": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "$ref": "#/components/schemas/Loop",
                                        "required": ["ok"]
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "allOf": [
                                                { "$ref": "#/components/schemas/Base" }
                                            ],
                                            "oneOf": [
                                                {
                                                    "type": "object",
                                                    "required": ["kind", "charge_id"],
                                                    "properties": {
                                                        "kind": { "type": "string", "enum": ["charge"] },
                                                        "charge_id": { "type": "string" }
                                                    },
                                                    "additionalProperties": false
                                                },
                                                {
                                                    "type": "object",
                                                    "required": ["kind", "refund_id"],
                                                    "properties": {
                                                        "kind": { "type": "string", "enum": ["refund"] },
                                                        "refund_id": { "type": "string" }
                                                    },
                                                    "additionalProperties": false
                                                }
                                            ]
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                "/strict": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "wrapper_null": {
                                                "nullable": true,
                                                "allOf": [{ "$ref": "#/components/schemas/Base" }]
                                            },
                                            "mixed_allof": {
                                                "allOf": [
                                                    { "type": "string", "nullable": true },
                                                    { "type": "string" }
                                                ]
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "additionalProperties": false
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        let doc = Document::from_value(cyclic).unwrap();

        // Missing sibling `required: ["ok"]` on `$ref` must be caught; polymorphic
        // `allOf` + `oneOf` response with base field `id` must pass with 0 response errors!
        let inter = Interaction {
            id: Some("cycle-and-poly".into()),
            method: "POST".into(),
            path: "/cycle".into(),
            request_body: Some(json!({})),
            response_status: Some(200),
            response_body: Some(json!({
                "id": "evt_1",
                "kind": "charge",
                "charge_id": "ch_1"
            })),
        };
        let errs = validate_interaction(&doc, &inter);
        assert!(
            errs.iter().any(|(c, _)| c == "request-missing-required:ok"),
            "OpenAPI 3.1 `$ref` sibling `required` must be enforced: {errs:?}"
        );
        assert!(
            !errs.iter().any(|(c, _)| c.starts_with("response-")),
            "polymorphic allOf+oneOf response must recognize parent Base properties: {errs:?}"
        );

        // `wrapper_null: null` is allowed (OpenAPI 3.0 wrapper idiom), `mixed_allof: null`
        // must be rejected (not `.any()`), and empty-object `additionalProperties: false`
        // must reject extra response keys.
        let strict = Interaction {
            id: Some("strict".into()),
            method: "POST".into(),
            path: "/strict".into(),
            request_body: Some(json!({
                "wrapper_null": null,
                "mixed_allof": null
            })),
            response_status: Some(200),
            response_body: Some(json!({ "unexpected": 1 })),
        };
        let strict_errs = validate_interaction(&doc, &strict);
        assert!(
            !strict_errs.iter().any(|(c, _)| c.contains("wrapper_null")),
            "OpenAPI 3.0 nullable wrapper over allOf/$ref must accept null: {strict_errs:?}"
        );
        assert!(
            strict_errs
                .iter()
                .any(|(c, _)| c == "request-type-mismatch:mixed_allof"),
            "allOf with a non-nullable member must reject null: {strict_errs:?}"
        );
        assert!(
            strict_errs
                .iter()
                .any(|(c, _)| c == "response-removed-property:unexpected"),
            "empty object with additionalProperties: false must reject extra keys: {strict_errs:?}"
        );

        // Depth boundary must not produce false `oneof-ambiguous` errors.
        let deep_oneof = json!({
            "oneOf": [
                { "type": "string" },
                { "type": "integer" }
            ]
        });
        let mut boundary_errs = Vec::new();
        let empty = BTreeSet::new();
        let _ = check_value_schema(
            &deep_oneof,
            &deep_oneof,
            &json!("hello"),
            "request",
            "deep",
            MAX_SCHEMA_DEPTH - 1,
            &empty,
            &mut boundary_errs,
        );
        assert!(
            !boundary_errs
                .iter()
                .any(|(c, _)| c.contains("oneof-ambiguous")),
            "depth boundary must not emit false oneof-ambiguous: {boundary_errs:?}"
        );
    }

    #[test]
    fn all_of_requires_all_constraining_members_to_allow_null_l4() {
        let spec = json!({
            "openapi": "3.0.3",
            "components": {
                "schemas": {
                    "Base": {
                        "type": "object",
                        "properties": { "id": { "type": "string" } }
                    }
                }
            },
            "paths": {
                "/null-check": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "nullable_ref_plus_non_null": {
                                                "allOf": [
                                                    { "nullable": true, "$ref": "#/components/schemas/Base" },
                                                    { "type": "object", "required": ["id"] }
                                                ]
                                            },
                                            "nullable_wrapper_plus_non_null": {
                                                "allOf": [
                                                    { "nullable": true, "allOf": [{ "$ref": "#/components/schemas/Base" }] },
                                                    { "type": "string" }
                                                ]
                                            },
                                            "both_nullable": {
                                                "allOf": [
                                                    { "nullable": true, "$ref": "#/components/schemas/Base" },
                                                    { "type": "object", "nullable": true }
                                                ]
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        "responses": { "200": { "description": "ok" } }
                    }
                }
            }
        });
        let doc = Document::from_value(spec).unwrap();
        let inter = Interaction {
            id: Some("l4-null".into()),
            method: "POST".into(),
            path: "/null-check".into(),
            request_body: Some(json!({
                "nullable_ref_plus_non_null": null,
                "nullable_wrapper_plus_non_null": null,
                "both_nullable": null
            })),
            response_status: Some(200),
            response_body: None,
        };
        let errs = validate_interaction(&doc, &inter);
        assert!(
            errs.iter()
                .any(|(c, _)| c == "request-type-mismatch:nullable_ref_plus_non_null"),
            "allOf with nullable $ref + non-nullable object must reject null: {errs:?}"
        );
        assert!(
            errs.iter()
                .any(|(c, _)| c == "request-type-mismatch:nullable_wrapper_plus_non_null"),
            "allOf with nullable wrapper + non-nullable string must reject null: {errs:?}"
        );
        assert!(
            !errs.iter().any(|(c, _)| c.contains("both_nullable")),
            "allOf where every constraining member allows null must accept null: {errs:?}"
        );
    }
}
