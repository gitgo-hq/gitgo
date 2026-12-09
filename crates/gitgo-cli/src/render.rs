//! Text, JSON and SARIF output.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::{Display, Write as _};
use std::path::Path;

use gitgo_ast::ScanReport;
use gitgo_core::{Impact, MatchConfidence, SemanticChange, Severity, SpecDiff, Summary};
use serde::Serialize;
use serde_json::{Value, json};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const INFORMATION_URI: &str = "https://github.com/gitgo-hq/gitgo";

/// `1 file`, `2 files`.
pub(crate) fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// `text` with each terminal control character (C0 including newline and
/// tab, DEL, C1) and each bidirectional format character written as an
/// escape: `\x1b`, `\u{9b}`, `\u{202e}`. Names in a spec and paths in a
/// repository come from whoever wrote them. Printed raw, an ESC or CSI
/// sequence can erase a line, retitle the terminal, spoof a link or write
/// the clipboard, and a bidi override shows text in another order than it
/// has.
pub(crate) fn clean(text: &str) -> Cow<'_, str> {
    if !text.chars().any(escaped) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for ch in text.chars() {
        if !escaped(ch) {
            out.push(ch);
        } else if u32::from(ch) < 0x80 {
            let _ = write!(out, "\\x{:02x}", u32::from(ch));
        } else {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(ch));
        }
    }
    Cow::Owned(out)
}

/// A control character, or a bidi mark, embedding, override or isolate.
fn escaped(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

/// [`clean`] of a value's text.
fn shown(value: &impl Display) -> String {
    clean(&value.to_string()).into_owned()
}

/// `Skipped:` and one `  path  reason` line per skipped or lossy entry, then a
/// blank line; nothing when neither occurred.
fn skipped_text(report: &ScanReport, out: &mut String) {
    if report.skipped.is_empty() && report.lossy.is_empty() {
        return;
    }
    out.push_str("Skipped:\n");
    for skipped in &report.skipped {
        let _ = writeln!(
            out,
            "  {}  {}",
            clean(&skipped.path),
            shown(&skipped.reason)
        );
    }
    for file in &report.lossy {
        let _ = writeln!(
            out,
            "  {}  read with invalid UTF-8 replaced (scanned)",
            clean(file)
        );
    }
    out.push('\n');
}

fn severity_label(severity: Severity) -> String {
    severity.as_str().to_ascii_uppercase()
}

/// The change's message, naming the operation when the message does not.
fn impact_message(impact: &Impact) -> String {
    let surface = impact.change.location.surface.to_string();
    let mut message = impact.change.message.clone();
    if !message.contains(&surface) {
        let _ = write!(message, " ({surface})");
    }
    if impact.confidence == MatchConfidence::Heuristic {
        message.push_str("; matched by field name only");
    }
    message
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
struct ImpactCounts {
    impacts: usize,
    breaking: usize,
    risky: usize,
    info: usize,
    files: usize,
}

fn counts(impacts: &[Impact]) -> ImpactCounts {
    let mut counts = ImpactCounts {
        impacts: impacts.len(),
        ..ImpactCounts::default()
    };
    for impact in impacts {
        match impact.change.severity {
            Severity::Breaking => counts.breaking += 1,
            Severity::Risky => counts.risky += 1,
            Severity::Info => counts.info += 1,
        }
    }
    counts.files = impacts
        .iter()
        .map(|i| i.focus().file.as_str())
        .collect::<BTreeSet<_>>()
        .len();
    counts
}

/// `path:line:col  SEVERITY  rule-id  message`, grouped by file, then a summary.
pub(crate) fn scan_text(diff: &SpecDiff, report: &ScanReport) -> String {
    let mut out = String::new();
    let mut current: Option<&str> = None;
    for impact in &report.impacts {
        let focus = impact.focus();
        if current != Some(focus.file.as_str()) {
            if current.is_some() {
                out.push('\n');
            }
            current = Some(focus.file.as_str());
        }
        let _ = writeln!(
            out,
            "{}  {}  {}  {}",
            shown(focus),
            severity_label(impact.change.severity),
            impact.change.rule_id(),
            clean(&impact_message(impact))
        );
    }
    if !report.impacts.is_empty() {
        out.push('\n');
    }
    skipped_text(report, &mut out);
    let c = counts(&report.impacts);
    let _ = writeln!(
        out,
        "{} ({} breaking, {} risky, {} info) in {}; {} scanned, {} skipped, {}; spec {} -> {}",
        plural(c.impacts, "impact", "impacts"),
        c.breaking,
        c.risky,
        c.info,
        plural(c.files, "file", "files"),
        plural(
            usize::try_from(report.files_scanned).unwrap_or(usize::MAX),
            "file",
            "files"
        ),
        report.files_skipped,
        plural(report.usages.len(), "API usage", "API usages"),
        clean(&diff.from_version),
        clean(&diff.to_version)
    );
    out
}

/// One impact, located one-based exactly as the text output and SARIF print
/// it. The spans under `impacts` keep the scanner's zero-based positions.
#[derive(Serialize)]
struct Finding {
    location: String,
    file: String,
    line: u64,
    column: u64,
    severity: Severity,
    rule_id: String,
    message: String,
}

fn findings(report: &ScanReport) -> Vec<Finding> {
    report
        .impacts
        .iter()
        .map(|impact| {
            let focus = impact.focus();
            Finding {
                location: focus.to_string(),
                file: focus.file.clone(),
                line: u64::from(focus.start.line) + 1,
                column: u64::from(focus.start.column) + 1,
                severity: impact.change.severity,
                rule_id: impact.change.rule_id(),
                message: impact_message(impact),
            }
        })
        .collect()
}

#[derive(Serialize)]
struct ScanJson<'a> {
    from_version: &'a str,
    to_version: &'a str,
    summary: ImpactCounts,
    diff_summary: Summary,
    findings: Vec<Finding>,
    #[serde(flatten)]
    report: &'a ScanReport,
}

pub(crate) fn scan_json(diff: &SpecDiff, report: &ScanReport) -> Result<String, serde_json::Error> {
    let body = ScanJson {
        from_version: &diff.from_version,
        to_version: &diff.to_version,
        summary: counts(&report.impacts),
        diff_summary: diff.summary(),
        findings: findings(report),
        report,
    };
    let mut text = serde_json::to_string_pretty(&body)?;
    text.push('\n');
    Ok(text)
}

pub(crate) fn diff_text(diff: &SpecDiff) -> String {
    let mut out = String::new();
    for change in &diff.changes {
        let _ = writeln!(
            out,
            "{:<8}  {}  {}\n          {}",
            severity_label(change.severity),
            change.rule_id(),
            shown(&change.location),
            clean(&change.message)
        );
    }
    if !diff.changes.is_empty() {
        out.push('\n');
    }
    let s = diff.summary();
    let _ = writeln!(
        out,
        "{} -> {}: {} breaking, {} risky, {} info; {} broken",
        clean(&diff.from_version),
        clean(&diff.to_version),
        s.breaking,
        s.risky,
        s.info,
        plural(s.operations_broken, "operation", "operations")
    );
    out
}

#[derive(Serialize)]
struct RuledChange<'a> {
    rule_id: String,
    #[serde(flatten)]
    change: &'a SemanticChange,
}

#[derive(Serialize)]
struct DiffJson<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<&'a str>,
    from_version: &'a str,
    to_version: &'a str,
    summary: Summary,
    changes: Vec<RuledChange<'a>>,
}

pub(crate) fn diff_json(diff: &SpecDiff) -> Result<String, serde_json::Error> {
    let body = DiffJson {
        title: diff.title.as_deref(),
        from_version: &diff.from_version,
        to_version: &diff.to_version,
        summary: diff.summary(),
        changes: diff
            .changes
            .iter()
            .map(|change| RuledChange {
                rule_id: change.rule_id(),
                change,
            })
            .collect(),
    };
    let mut text = serde_json::to_string_pretty(&body)?;
    text.push('\n');
    Ok(text)
}

/// `path:line:col  vendor  kind  sdk.path  [METHOD /path]`, then a summary.
pub(crate) fn usages_text(report: &ScanReport) -> String {
    let mut out = String::new();
    for usage in &report.usages {
        let _ = write!(
            out,
            "{}  {}  {}  {}",
            shown(&usage.span),
            clean(&usage.vendor),
            usage.kind.as_str(),
            clean(&usage.sdk_path)
        );
        if let Some(op) = &usage.operation {
            let _ = write!(out, "  {}", shown(op));
        }
        out.push('\n');
    }
    if !report.usages.is_empty() {
        out.push('\n');
    }
    skipped_text(report, &mut out);
    let files = report
        .usages
        .iter()
        .map(|u| u.span.file.as_str())
        .collect::<BTreeSet<_>>()
        .len();
    let _ = writeln!(
        out,
        "{} in {}; {} scanned, {} skipped",
        plural(report.usages.len(), "API usage", "API usages"),
        plural(files, "file", "files"),
        plural(
            usize::try_from(report.files_scanned).unwrap_or(usize::MAX),
            "file",
            "files"
        ),
        report.files_skipped,
    );
    if report.files_scanned == 0 {
        out.push_str(
            "No TypeScript, JavaScript or Python source here: `gitgo usages` reads those. \
             For other languages, `gitgo scan --model` reads the code with a model.\n",
        );
    }
    out
}

pub(crate) fn usages_json(report: &ScanReport) -> Result<String, serde_json::Error> {
    // One-based, as the text output prints them; `usages[].span` is zero-based.
    let calls: Vec<Value> = report
        .usages
        .iter()
        .map(|usage| {
            json!({
                "location": usage.span.to_string(),
                "file": usage.span.file,
                "line": u64::from(usage.span.start.line) + 1,
                "column": u64::from(usage.span.start.column) + 1,
                "vendor": usage.vendor,
                "sdk_path": usage.sdk_path,
                "operation": usage.operation.as_ref().map(ToString::to_string),
            })
        })
        .collect();
    let body = json!({
        "calls": calls,
        "files_scanned": report.files_scanned,
        "files_parsed": report.files_parsed,
        "files_skipped": report.files_skipped,
        "usages": report.usages,
        "name_only": report.name_only,
        "skipped": report.skipped,
        "lossy": report.lossy,
        "errors": report.errors,
    });
    let mut text = serde_json::to_string_pretty(&body)?;
    text.push('\n');
    Ok(text)
}

const fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Breaking => "error",
        Severity::Risky => "warning",
        Severity::Info => "note",
    }
}

/// Percent-encode a relative path for a SARIF `uri`, keeping `/`.
fn uri_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// One-based UTF-16 column of a zero-based byte column, as SARIF counts
/// columns by default. Falls back to the byte column when the file cannot be
/// read.
fn utf16_column(source: Option<&str>, line: u32, byte_column: u32) -> u64 {
    let fallback = u64::from(byte_column) + 1;
    let Some(source) = source else {
        return fallback;
    };
    let Some(text) = source
        .split('\n')
        .nth(usize::try_from(line).unwrap_or(usize::MAX))
    else {
        return fallback;
    };
    let end = usize::try_from(byte_column)
        .unwrap_or(usize::MAX)
        .min(text.len());
    text.get(..end).map_or(fallback, |prefix| {
        u64::try_from(prefix.encode_utf16().count()).unwrap_or(u64::MAX) + 1
    })
}

/// SARIF 2.1.0 for GitHub code scanning: one rule per rule id, one result
/// per impact, regions one-based with an exclusive end column.
pub(crate) fn sarif(root: &Path, report: &ScanReport) -> Result<String, serde_json::Error> {
    let base = if root.is_file() {
        root.parent().unwrap_or_else(|| Path::new("."))
    } else {
        root
    };
    let mut worst: BTreeMap<String, Severity> = BTreeMap::new();
    for impact in &report.impacts {
        let entry = worst
            .entry(impact.change.rule_id())
            .or_insert(impact.change.severity);
        *entry = (*entry).max(impact.change.severity);
    }
    let rule_index: HashMap<&str, usize> = worst
        .keys()
        .enumerate()
        .map(|(i, id)| (id.as_str(), i))
        .collect();
    let rules: Vec<Value> = worst
        .iter()
        .map(|(id, severity)| {
            json!({
                "id": id,
                "name": id,
                "shortDescription": {"text": id.replace('-', " ")},
                "helpUri": INFORMATION_URI,
                "defaultConfiguration": {"level": sarif_level(*severity)},
            })
        })
        .collect();
    let mut sources: HashMap<&str, Option<String>> = HashMap::new();
    let mut results = Vec::with_capacity(report.impacts.len());
    for impact in &report.impacts {
        let focus = impact.focus();
        let source = sources
            .entry(focus.file.as_str())
            .or_insert_with(|| std::fs::read_to_string(base.join(&focus.file)).ok())
            .as_deref();
        let rule_id = impact.change.rule_id();
        let mut properties = json!({
            "confidence": impact.confidence,
            "vendor": impact.usage.vendor,
            "sdkPath": impact.usage.sdk_path,
            "change": impact.change.location.to_string(),
        });
        if let Some(field) = &impact.field {
            properties["field"] = json!(field.path.to_string());
        }
        results.push(json!({
            "ruleId": rule_id,
            "ruleIndex": rule_index.get(rule_id.as_str()).copied().unwrap_or(0),
            "level": sarif_level(impact.change.severity),
            "message": {"text": impact_message(impact)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": uri_path(&focus.file),
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": {
                        "startLine": u64::from(focus.start.line) + 1,
                        "startColumn": utf16_column(source, focus.start.line, focus.start.column),
                        "endLine": u64::from(focus.end.line) + 1,
                        "endColumn": utf16_column(source, focus.end.line, focus.end.column),
                    },
                },
            }],
            "properties": properties,
        }));
    }
    let document = json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "gitgo",
                    "informationUri": INFORMATION_URI,
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules,
                },
            },
            "invocations": [{
                "executionSuccessful": true,
                "toolExecutionNotifications": notifications(report),
            }],
            "columnKind": "utf16CodeUnits",
            "results": results,
        }],
    });
    let mut text = serde_json::to_string_pretty(&document)?;
    text.push('\n');
    Ok(text)
}

/// Skipped files and read errors as SARIF tool notifications, so code
/// scanning shows what was not looked at.
fn notifications(report: &ScanReport) -> Vec<Value> {
    let mut notifications: Vec<Value> = report
        .skipped
        .iter()
        .map(|skipped| {
            json!({
                "level": if skipped.reason.is_policy() { "note" } else { "warning" },
                "message": {"text": format!("not scanned: {}", skipped.reason)},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": uri_path(&skipped.path),
                            "uriBaseId": "%SRCROOT%",
                        },
                    },
                }],
                "properties": skipped,
            })
        })
        .collect();
    notifications.extend(report.errors.iter().map(|error| {
        json!({
            "level": "error",
            "message": {"text": format!("{}: {}", error.path, error.message)},
        })
    }));
    notifications
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columns_count_utf16_units() {
        let src = "let s = \"é\"; x.charges\n";
        let byte = u32::try_from(src.find("x.charges").unwrap()).unwrap();
        assert_eq!(utf16_column(Some(src), 0, byte), u64::from(byte));
        assert_eq!(utf16_column(None, 0, byte), u64::from(byte) + 1);
        assert_eq!(utf16_column(Some(src), 5, 3), 4);
    }

    #[test]
    fn bidi_format_characters_are_escaped() {
        assert_eq!(
            clean("invoice\u{202e}fdp.ts \u{2066}x\u{2069} \u{200f}\u{61c}"),
            "invoice\\u{202e}fdp.ts \\u{2066}x\\u{2069} \\u{200f}\\u{61c}"
        );
        assert!(matches!(clean("plain ünïcode"), Cow::Borrowed(_)));
    }

    #[test]
    fn uris_are_percent_encoded() {
        assert_eq!(uri_path("src/my file.ts"), "src/my%20file.ts");
        assert_eq!(uri_path("app/billing.py"), "app/billing.py");
    }

    #[test]
    fn skipped_text_renders_lossy_files_even_when_skipped_is_empty() {
        let report = ScanReport {
            scan_id: String::new(),
            root: ".".to_owned(),
            files_scanned: 1,
            files_parsed: 1,
            files_skipped: 0,
            usages: Vec::new(),
            name_only: Vec::new(),
            impacts: Vec::new(),
            skipped: Vec::new(),
            lossy: vec!["src/latin1.ts".to_owned()],
            errors: Vec::new(),
            elapsed_ms: 0,
        };
        let mut out = String::new();
        skipped_text(&report, &mut out);
        assert!(out.starts_with("Skipped:\n"), "{out:?}");
        assert!(
            out.contains("src/latin1.ts  read with invalid UTF-8 replaced (scanned)"),
            "{out:?}"
        );
    }
}
