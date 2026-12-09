//! Precision and recall over a labelled corpus.
//!
//! `tests/fixtures/corpus` is a small repository with realistic Stripe and
//! Shopify usage in TypeScript, JavaScript and Python, plus decoys: look-alike
//! methods on unrelated objects, SDK calls inside strings and comments,
//! unreachable code, a shadowing parameter, a Redux reducer, vendored,
//! generated and test files. `labels.json` lists every usage the scanner
//! should report and the response fields the code reads from each. A
//! detection counts as correct when file, line, vendor, kind and operation
//! all match a label; a field read counts when the usage matched and the
//! field path is labelled for it.
//!
//! The scan uses the default (convention) index: the Stripe fixture specs
//! define only a handful of paths, and an index built from them leaves every
//! other call unresolved by design.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use gitgo_ast::{ScanOptions, ScanReport, SkipReason, same_operation, scan_repo};
use gitgo_core::{ApiUsage, HttpMethod, NullSink, OperationRef};
use serde_json::Value;

/// Per vendor and language: (minimum precision, minimum recall) for usages,
/// then for response-field reads. Set from the measured numbers; a drop
/// below them fails the test.
const THRESHOLDS: [(&str, &str, f64, f64, f64, f64); 4] = [
    ("stripe", "ts", 1.0, 1.0, 1.0, 1.0),
    ("stripe", "py", 1.0, 1.0, 1.0, 1.0),
    ("shopify", "ts", 1.0, 1.0, 1.0, 1.0),
    ("shopify", "py", 1.0, 1.0, 1.0, 1.0),
];

#[derive(Debug, Clone, PartialEq)]
struct Label {
    file: String,
    line: u32,
    vendor: String,
    kind: String,
    operation: Option<OperationRef>,
    fields: BTreeSet<String>,
}

fn corpus() -> &'static Path {
    Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/corpus"
    ))
}

fn operation(text: &str) -> OperationRef {
    let (method, path) = text.split_once(' ').expect("METHOD /path");
    OperationRef {
        method: method.parse::<HttpMethod>().expect("known method"),
        path: path.to_owned(),
    }
}

fn label_list(doc: &Value, key: &str) -> Vec<Label> {
    doc[key]
        .as_array()
        .expect("label array")
        .iter()
        .map(|u| Label {
            file: u["file"].as_str().expect("file").to_owned(),
            line: u32::try_from(u["line"].as_u64().expect("line")).expect("line fits"),
            vendor: u["vendor"].as_str().expect("vendor").to_owned(),
            kind: u["kind"].as_str().expect("kind").to_owned(),
            operation: u["operation"].as_str().map(operation),
            fields: u["fields"]
                .as_array()
                .map(|f| {
                    f.iter()
                        .map(|p| p.as_str().expect("field path").to_owned())
                        .collect()
                })
                .unwrap_or_default(),
        })
        .collect()
}

fn label_doc() -> Value {
    let text = std::fs::read_to_string(corpus().join("labels.json")).expect("labels.json");
    serde_json::from_str(&text).expect("labels parse")
}

fn labels() -> Vec<Label> {
    label_list(&label_doc(), "usages")
}

fn name_only_labels() -> Vec<Label> {
    label_list(&label_doc(), "name_only")
}

fn as_label(usage: &ApiUsage) -> Label {
    Label {
        file: usage.span.file.clone(),
        line: usage.span.start.line + 1,
        vendor: usage.vendor.clone(),
        kind: usage.kind.as_str().to_owned(),
        operation: usage.operation.clone(),
        fields: usage
            .response_fields
            .iter()
            .map(|f| f.path.to_string())
            .collect(),
    }
}

fn same(found: &Label, want: &Label) -> bool {
    found.file == want.file
        && found.line == want.line
        && found.vendor == want.vendor
        && found.kind == want.kind
        && match (&found.operation, &want.operation) {
            (Some(a), Some(b)) => same_operation(a, b),
            (None, None) => true,
            _ => false,
        }
}

fn language(file: &str) -> &'static str {
    match file.rsplit_once('.') {
        Some((_, "py")) => "py",
        _ => "ts",
    }
}

fn describe(label: &Label) -> String {
    format!(
        "{}:{} {} {} {}",
        label.file,
        label.line,
        label.vendor,
        label.kind,
        label
            .operation
            .as_ref()
            .map_or_else(|| "-".to_owned(), ToString::to_string)
    )
}

#[derive(Debug, Default)]
struct Counts {
    labels: usize,
    detected: usize,
    correct: usize,
}

impl Counts {
    #[allow(clippy::cast_precision_loss, reason = "counts are tiny")]
    fn precision(&self) -> f64 {
        if self.detected == 0 {
            1.0
        } else {
            self.correct as f64 / self.detected as f64
        }
    }

    #[allow(clippy::cast_precision_loss, reason = "counts are tiny")]
    fn recall(&self) -> f64 {
        if self.labels == 0 {
            1.0
        } else {
            self.correct as f64 / self.labels as f64
        }
    }
}

#[derive(Debug, Default)]
struct Score {
    usages: Counts,
    fields: Counts,
    false_positives: Vec<String>,
    missed: Vec<String>,
    field_errors: Vec<String>,
}

fn score(
    found: &[ApiUsage],
    labels: &[Label],
    keys: &[(&str, &'static str)],
) -> BTreeMap<(String, &'static str), Score> {
    let mut scores: BTreeMap<(String, &'static str), Score> = BTreeMap::new();
    for (vendor, lang) in keys {
        scores.insert(((*vendor).to_owned(), lang), Score::default());
    }
    let mut unmatched: Vec<&Label> = labels.iter().collect();
    for label in labels {
        let entry = scores
            .entry((label.vendor.clone(), language(&label.file)))
            .or_default();
        entry.usages.labels += 1;
        entry.fields.labels += label.fields.len();
    }
    for usage in found {
        let found = as_label(usage);
        let entry = scores
            .entry((found.vendor.clone(), language(&found.file)))
            .or_default();
        entry.usages.detected += 1;
        entry.fields.detected += found.fields.len();
        if let Some(i) = unmatched.iter().position(|want| same(&found, want)) {
            let want = unmatched.remove(i);
            entry.usages.correct += 1;
            entry.fields.correct += found.fields.intersection(&want.fields).count();
            for extra in found.fields.difference(&want.fields) {
                entry
                    .field_errors
                    .push(format!("unexpected {extra} at {}", describe(&found)));
            }
            for missing in want.fields.difference(&found.fields) {
                entry
                    .field_errors
                    .push(format!("missed {missing} at {}", describe(want)));
            }
        } else {
            entry.false_positives.push(describe(&found));
        }
    }
    for want in unmatched {
        scores
            .entry((want.vendor.clone(), language(&want.file)))
            .or_default()
            .missed
            .push(describe(want));
    }
    scores
}

fn print_table(title: &str, scores: &BTreeMap<(String, &'static str), Score>) {
    println!("{title}");
    println!(
        "vendor   lang  labels  found  correct  precision  recall | fields  found  correct  precision  recall"
    );
    for ((vendor, lang), s) in scores {
        println!(
            "{vendor:<8} {lang:<5} {:>6} {:>6} {:>8} {:>10.3} {:>7.3} | {:>6} {:>6} {:>8} {:>10.3} {:>7.3}",
            s.usages.labels,
            s.usages.detected,
            s.usages.correct,
            s.usages.precision(),
            s.usages.recall(),
            s.fields.labels,
            s.fields.detected,
            s.fields.correct,
            s.fields.precision(),
            s.fields.recall(),
        );
        for fp in &s.false_positives {
            println!("  false positive: {fp}");
        }
        for miss in &s.missed {
            println!("  missed: {miss}");
        }
        for error in &s.field_errors {
            println!("  field: {error}");
        }
    }
}

fn scan() -> ScanReport {
    let options = ScanOptions {
        scan_id: "corpus".into(),
        ..ScanOptions::default()
    };
    scan_repo(corpus(), &options, &NullSink)
}

#[test]
fn corpus_precision_and_recall() {
    let labels = labels();
    let report = scan();
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let keys: Vec<(&str, &'static str)> = THRESHOLDS.iter().map(|t| (t.0, t.1)).collect();
    let scores = score(&report.usages, &labels, &keys);
    print_table(
        "corpus: resolved usages and the response fields read from them",
        &scores,
    );

    // The unsure bucket, scored on its own: these never auto-patch.
    let unsure = score(&report.name_only, &name_only_labels(), &[]);
    print_table("corpus: name-only (heuristic) matches", &unsure);
    for s in unsure.values() {
        assert!(
            s.false_positives.is_empty() && s.missed.is_empty(),
            "name-only bucket differs from its labels: {:?} {:?}",
            s.false_positives,
            s.missed
        );
    }
    println!("skipped:");
    for skipped in &report.skipped {
        println!("  {}  {}", skipped.path, skipped.reason);
    }

    for (vendor, lang, min_p, min_r, min_fp, min_fr) in THRESHOLDS {
        let s = &scores[&(vendor.to_owned(), lang)];
        assert!(s.usages.labels > 0, "no {vendor} {lang} labels");
        assert!(
            s.usages.precision() >= min_p,
            "{vendor} {lang} precision {:.3} < {min_p}: {:?}",
            s.usages.precision(),
            s.false_positives
        );
        assert!(
            s.usages.recall() >= min_r,
            "{vendor} {lang} recall {:.3} < {min_r}: {:?}",
            s.usages.recall(),
            s.missed
        );
        assert!(
            s.fields.precision() >= min_fp && s.fields.recall() >= min_fr,
            "{vendor} {lang} fields P {:.3} R {:.3}: {:?}",
            s.fields.precision(),
            s.fields.recall(),
            s.field_errors
        );
    }
}

#[test]
fn decoys_and_skipped_files_report_nothing() {
    let report = scan();
    let labelled: Vec<String> = labels().into_iter().map(|l| l.file).collect();
    let unsure: Vec<String> = name_only_labels().into_iter().map(|l| l.file).collect();
    for usage in &report.usages {
        assert!(
            labelled.contains(&usage.span.file),
            "usage in decoy file: {}",
            describe(&as_label(usage))
        );
    }
    for usage in &report.name_only {
        assert!(
            unsure.contains(&usage.span.file),
            "name-only match in decoy file: {}",
            describe(&as_label(usage))
        );
    }
    let reasons: Vec<(&str, SkipReason)> = report
        .skipped
        .iter()
        .map(|s| (s.path.as_str(), s.reason))
        .collect();
    let mut expected = vec![
        ("api/tests/test_orders.py", SkipReason::Test),
        ("api/vendor", SkipReason::ExcludedDirectory),
        ("web/lib/api.generated.ts", SkipReason::Generated),
        ("web/node_modules", SkipReason::ExcludedDirectory),
        ("web/services/billing.test.ts", SkipReason::Test),
        ("web/third_party", SkipReason::ExcludedDirectory),
    ];
    // Some copy and sync tools leave `node_modules` out; it is skipped
    // whenever it is there.
    if !corpus().join("web/node_modules").is_dir() {
        expected.retain(|(path, _)| *path != "web/node_modules");
    }
    assert_eq!(reasons, expected);
    // Protobuf output names a Stripe field but is read, not skipped, and
    // reports nothing.
    assert!(!report.skipped.iter().any(|s| s.path.ends_with("_pb2.py")));
}

#[test]
fn test_files_are_scanned_on_request() {
    let options = ScanOptions {
        include_tests: true,
        ..ScanOptions::default()
    };
    let report = scan_repo(corpus(), &options, &NullSink);
    let files: Vec<&str> = report.usages.iter().map(|u| u.span.file.as_str()).collect();
    assert!(files.contains(&"web/services/billing.test.ts"));
    assert!(files.contains(&"api/tests/test_orders.py"));
}
