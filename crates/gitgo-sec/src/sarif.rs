//! SARIF 2.1.0 serializer for deterministic security and dependency findings.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::{Value, json};

use crate::{Finding, Severity};

/// Render a SARIF 2.1.0 log from `findings`.
pub fn to_sarif(tool_version: &str, findings: &[Finding]) -> Value {
    to_sarif_with_notes(tool_version, findings, &[])
}

/// [`to_sarif`], with `notes` (what the run skipped or did differently) as
/// the run's tool execution notifications.
pub fn to_sarif_with_notes(tool_version: &str, findings: &[Finding], notes: &[String]) -> Value {
    let mut rules: BTreeMap<&str, (&str, Option<&str>, Severity)> = BTreeMap::new();
    for f in findings {
        let builtin = crate::builtin_rules()
            .iter()
            .find(|r| r.code == f.rule_code);
        let default_title = builtin.map_or(f.title.as_str(), |r| r.title);
        let default_desc = builtin.map(|r| r.description);
        let entry =
            rules
                .entry(f.rule_code.as_str())
                .or_insert((default_title, default_desc, f.severity));
        if f.severity > entry.2 {
            entry.2 = f.severity;
        }
    }

    let rule_list: Vec<Value> = rules
        .into_iter()
        .map(|(id, (title, desc, sev))| {
            let mut obj = json!({
                "id": id,
                "shortDescription": { "text": title },
                "defaultConfiguration": { "level": sev.sarif_level() },
            });
            if let Some(full) = desc {
                obj["fullDescription"] = json!({ "text": full });
            }
            obj
        })
        .collect();

    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            let mut result = json!({
                "ruleId": f.rule_code,
                "level": f.severity.sarif_level(),
                "message": { "text": format!("{}: {}", f.title, f.detail) },
            });
            // A finding about the whole repository (path `.` or none) has
            // no location rather than an empty URI.
            let uri = encode_sarif_uri(&f.path);
            if !uri.is_empty() {
                result["locations"] = json!([{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": uri,
                            "uriBaseId": "%SRCROOT%"
                        },
                        "region": { "startLine": f.line.max(1) }
                    }
                }]);
            }
            result
        })
        .collect();

    let mut run = json!({
        "tool": {
            "driver": {
                "name": "GitGo",
                "version": tool_version,
                "informationUri": "https://gitgo.dev",
                "rules": rule_list,
            }
        },
        "results": results,
    });
    if !notes.is_empty() {
        let notifications: Vec<Value> = notes
            .iter()
            .map(|n| json!({ "level": "note", "message": { "text": n } }))
            .collect();
        run["invocations"] = json!([{
            "executionSuccessful": true,
            "toolExecutionNotifications": notifications,
        }]);
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run]
    })
}

/// Percent-encode a relative repository path as an RFC 3986 SARIF artifact URI.
fn encode_sarif_uri(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let mut segs = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        segs.push(seg);
    }
    let normalized = segs.join("/");
    let mut out = String::with_capacity(normalized.len());
    for b in normalized.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sarif_contains_schema_version_uri_encoding_and_results() {
        let log = to_sarif(
            "0.1.0",
            &[Finding {
                rule_code: "sec:secret_content".into(),
                pattern_key: "secret_content".into(),
                severity: Severity::Block,
                path: "src/my app#1.rs".into(),
                line: 12,
                title: "Hardcoded secret".into(),
                detail: "Detected key".into(),
            }],
        );
        assert_eq!(log["version"], "2.1.0");
        assert_eq!(log["runs"][0]["results"][0]["ruleId"], "sec:secret_content");
        assert_eq!(log["runs"][0]["results"][0]["level"], "error");
        let loc =
            &log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"];
        assert_eq!(loc["uri"], "src/my%20app%231.rs");
        assert_eq!(loc["uriBaseId"], "%SRCROOT%");
        assert!(log["runs"][0].get("invocations").is_none());
    }

    #[test]
    fn repository_findings_have_no_location_and_notes_become_notifications() {
        let finding = |path: &str| Finding {
            rule_code: "check_capped".into(),
            pattern_key: "check_capped".into(),
            severity: Severity::Warn,
            path: path.into(),
            line: 1,
            title: "Not every file was checked".into(),
            detail: "stopped".into(),
        };
        let log = to_sarif_with_notes(
            "0.1.0",
            &[finding("."), finding("")],
            &["used the base commit's config".to_owned()],
        );
        for result in log["runs"][0]["results"].as_array().unwrap() {
            assert!(result.get("locations").is_none(), "{result}");
        }
        let invocation = &log["runs"][0]["invocations"][0];
        assert_eq!(invocation["executionSuccessful"], true);
        assert_eq!(
            invocation["toolExecutionNotifications"][0]["message"]["text"],
            "used the base commit's config"
        );
    }
}
