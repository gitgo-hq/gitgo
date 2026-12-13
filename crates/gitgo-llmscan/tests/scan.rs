//! End to end with a scripted model: files in Go, Ruby, C#, Elixir, Kotlin,
//! PHP and an unlisted language are picked, sent with secrets masked, and the
//! answers become checked impacts.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use gitgo_core::{
    ApiLocation, ChangeKind, ContractPart, FieldPath, FieldSegment, HttpMethod, MatchConfidence,
    SemanticChange, Severity, SpecDiff, Surface,
};
use gitgo_llmscan::{
    BoxFuture, ModelAnswer, ModelConfig, ModelError, ModelRequest, ModelScan, ScanModel,
    SkipReason, TokenUsage, Turn, scan_repo,
};
use serde_json::json;

fn diff() -> SpecDiff {
    let removed_operation = SemanticChange {
        severity: Severity::Breaking,
        direction: None,
        kind: ChangeKind::OperationRemoved,
        location: ApiLocation {
            surface: Surface::Operation {
                method: HttpMethod::Get,
                path: "/v1/invoices/upcoming".to_owned(),
                operation_id: Some("GetInvoicesUpcoming".to_owned()),
            },
            part: ContractPart::Operation,
            field_path: FieldPath::root(),
            schema: None,
        },
        message: "GET /v1/invoices/upcoming was removed.".to_owned(),
    };
    let removed_field = SemanticChange {
        severity: Severity::Breaking,
        direction: None,
        kind: ChangeKind::PropertyRemoved,
        location: ApiLocation {
            surface: Surface::Operation {
                method: HttpMethod::Get,
                path: "/v1/subscriptions/{subscription_exposed_id}".to_owned(),
                operation_id: Some("GetSubscriptionsSubscriptionExposedId".to_owned()),
            },
            part: ContractPart::Response {
                status: "200".to_owned(),
                media_type: None,
            },
            field_path: FieldPath::root()
                .child(FieldSegment::Property("current_period_end".to_owned())),
            schema: Some("subscription".to_owned()),
        },
        message: "current_period_end was removed from Subscription.".to_owned(),
    };
    SpecDiff {
        title: Some("Stripe API".to_owned()),
        from_version: "2024-06-20".to_owned(),
        to_version: "2025-03-31.basil".to_owned(),
        changes: vec![removed_operation, removed_field],
    }
}

/// Answers like a careful model: a site for every numbered line that holds
/// `upcoming` (change C1) or a spelling of `current_period_end` (C2), plus
/// one invented site on line 1 that the checks must drop.
#[derive(Default)]
struct Scripted {
    seen: Mutex<Vec<String>>,
    /// Answer the first call for this file with text that is not JSON.
    garble: Option<&'static str>,
    unavailable_after: Option<usize>,
}

impl ScanModel for Scripted {
    fn complete<'a>(
        &'a self,
        request: &'a ModelRequest,
    ) -> BoxFuture<'a, Result<ModelAnswer, ModelError>> {
        Box::pin(async move {
            let Some(Turn::User(first)) = request.messages.first() else {
                panic!("no user turn");
            };
            let calls = {
                let mut seen = self.seen.lock().unwrap();
                seen.push(first.clone());
                seen.len()
            };
            if self.unavailable_after.is_some_and(|n| calls > n) {
                return Err(ModelError::new("HTTP 529", true));
            }
            if let Some(path) = self.garble
                && first.contains(path)
                && request.messages.len() == 1
            {
                return Ok(answer("I think line 3 is affected."));
            }
            let mut sites = vec![json!({
                "change": "C1", "start_line": 1, "end_line": 1, "code": "", "field": "",
                "certainty": "exact", "reason": "invented"
            })];
            for line in first.lines() {
                let Some((number, text)) = line.split_once("| ") else {
                    continue;
                };
                let Ok(number) = number.trim().parse::<i64>() else {
                    continue;
                };
                let lower = text.to_ascii_lowercase().replace('_', "");
                if lower.contains("upcoming") {
                    sites.push(json!({
                        "change": "C1", "start_line": number, "end_line": number,
                        "code": text.trim(), "field": "", "certainty": "operation",
                        "reason": "This endpoint is gone in the new version."
                    }));
                }
                if lower.contains("currentperiodend") {
                    sites.push(json!({
                        "change": "C2", "start_line": number, "end_line": number,
                        "code": text.trim(), "field": "current_period_end", "certainty": "exact",
                        "reason": "Subscriptions no longer carry this field."
                    }));
                }
            }
            let language = if first.contains("tools/charge.zb") {
                "Zimbu"
            } else {
                ""
            };
            Ok(answer(
                &json!({"language": language, "sites": sites}).to_string(),
            ))
        })
    }
}

fn answer(text: &str) -> ModelAnswer {
    ModelAnswer {
        text: text.to_owned(),
        usage: TokenUsage {
            input_tokens: 100,
            output_tokens: 10,
            cached_input_tokens: 0,
        },
        model: Some("scripted".to_owned()),
    }
}

fn repo(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("gitgo-llmscan-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let files: &[(&str, &str)] = &[
        (
            "billing/preview.go",
            "package billing\n\nimport \"github.com/stripe/stripe-go/v76/invoice\"\n\nfunc Preview() {\n\tinv, _ := invoice.Upcoming(&stripe.InvoiceUpcomingParams{})\n\t_ = inv\n}\n",
        ),
        (
            "app/services/renewal.rb",
            "class Renewal\n  # sub is a Stripe::Subscription\n  def due(sub)\n    Time.at(sub.current_period_end)\n  end\n\n  KEY = 'sk_live_51HxYzAbCdEfGh123456'\nend\n",
        ),
        (
            "src/Billing/Renewals.cs",
            "using Stripe;\nclass Renewals {\n  DateTime Due(Subscription s) => s.CurrentPeriodEnd;\n}\n",
        ),
        (
            "lib/billing.ex",
            "defmodule Billing do\n  def preview(id), do: Stripe.Invoice.upcoming(%{customer: id})\nend\n",
        ),
        ("android/Billing.kt", "// stripe\nfun ok() = 1\n"),
        (
            "web/preview.php",
            "<?php\n$stripe->invoices->upcoming(['customer' => $id]);\n",
        ),
        (
            "tools/charge.zb",
            "http get \"https://api.stripe.com/v1/invoices/upcoming\"\n",
        ),
        // Covered by the syntax-tree scanner, not by the model.
        ("src/preview.ts", "stripe.invoices.retrieveUpcoming()\n"),
        // Never sent.
        (".env", "STRIPE_SECRET_KEY=sk_live_abc123456789\n"),
        // No vendor or endpoint words: never sent.
        ("lib/math.rs", "fn add(a: i32, b: i32) -> i32 { a + b }\n"),
    ];
    for (path, text) in files {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    root
}

fn scan<'a>(diff: &'a SpecDiff, config: &'a ModelConfig) -> ModelScan<'a> {
    ModelScan {
        vendor: "stripe",
        diff,
        config,
        include_heuristic: false,
        cancel: None,
    }
}

/// Runs the scan boxed as `Send`, the way an async service holds it: its
/// future must stay `Send` wherever it is awaited.
fn run(root: &Path, scan: &ModelScan<'_>, model: &Scripted) -> gitgo_llmscan::ModelScanReport {
    let scan: BoxFuture<'_, _> = Box::pin(scan_repo(root, scan, model));
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(scan)
        .unwrap()
}

#[test]
fn finds_sites_in_every_language_and_checks_them() {
    let root = repo("all");
    let diff = diff();
    let config = ModelConfig::default();
    let model = Scripted {
        garble: Some("web/preview.php"),
        ..Scripted::default()
    };
    let report = run(&root, &scan(&diff, &config), &model);

    let got: Vec<(String, u32, &str, MatchConfidence)> = report
        .findings
        .iter()
        .map(|f| {
            let span = &f.impact.usage.span;
            (
                span.file.clone(),
                span.start.line + 1,
                f.impact.usage.language.as_str(),
                f.impact.confidence,
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                "app/services/renewal.rb".to_owned(),
                4,
                "ruby",
                MatchConfidence::Exact
            ),
            (
                "billing/preview.go".to_owned(),
                6,
                "go",
                MatchConfidence::Operation
            ),
            (
                "lib/billing.ex".to_owned(),
                2,
                "elixir",
                MatchConfidence::Operation
            ),
            (
                "src/Billing/Renewals.cs".to_owned(),
                3,
                "csharp",
                MatchConfidence::Exact
            ),
            (
                "tools/charge.zb".to_owned(),
                1,
                "zimbu",
                MatchConfidence::Operation
            ),
            (
                "web/preview.php".to_owned(),
                2,
                "php",
                MatchConfidence::Operation
            ),
        ]
    );
    // Every file got one invented line-1 site. Where line 1 shows nothing
    // of the change (Go, Ruby, Elixir, PHP) it is dropped; where it only
    // names the vendor (C#, Kotlin) it is heuristic and left out.
    assert_eq!(report.sites_dropped, 4);
    assert_eq!(report.heuristic_hidden, 2);
    assert_eq!(report.files_sent, 7);
    assert_eq!(report.languages.get("go"), Some(&1));
    assert_eq!(report.languages.get("zimbu"), Some(&1));
    assert_eq!(report.model.as_deref(), Some("scripted"));
    assert!(report.stopped.is_none());
    // Seven files, plus one retry for the garbled PHP answer.
    assert_eq!(report.model_calls, 8);
    assert_eq!(report.usage.input_tokens, 800);

    let seen = model.seen.lock().unwrap().join("\n");
    assert!(!seen.contains("sk_live_51H"), "a key reached the model");
    assert!(!seen.contains("STRIPE_SECRET_KEY"));
    assert!(!seen.contains("src/preview.ts"));
    assert!(!seen.contains("lib/math.rs"));
    assert!(seen.contains("Language: Go"));
    assert!(seen.contains("Language: not known from the file name"));

    let ruby = &report.findings[0].impact;
    assert_eq!(
        ruby.field.as_ref().unwrap().path.leaf_property(),
        Some("current_period_end")
    );
    assert!(ruby.auto_patchable());
    assert_eq!(
        report.findings[0].reason,
        "Subscriptions no longer carry this field."
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn config_limits_and_outages_stop_the_scan() {
    let root = repo("limits");
    let diff = diff();
    let config = ModelConfig {
        max_calls: 2,
        concurrency: 1,
        ..ModelConfig::default()
    };
    let report = run(&root, &scan(&diff, &config), &Scripted::default());
    assert_eq!(report.model_calls, 2);
    assert_eq!(report.files_sent, 2);
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.reason == SkipReason::Budget)
    );
    assert!(report.stopped.as_deref().unwrap().contains("limit"));

    let config = ModelConfig {
        concurrency: 1,
        ..ModelConfig::default()
    };
    let model = Scripted {
        unavailable_after: Some(1),
        ..Scripted::default()
    };
    let report = run(&root, &scan(&diff, &config), &model);
    assert!(report.stopped.as_deref().unwrap().contains("out of reach"));
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.reason == SkipReason::Stopped)
    );

    let cancel = AtomicBool::new(true);
    let config = ModelConfig::default();
    let mut cancelled = scan(&diff, &config);
    cancelled.cancel = Some(&cancel);
    let report = run(&root, &cancelled, &Scripted::default());
    assert_eq!(report.model_calls, 0);
    assert_eq!(report.findings, []);
    assert!(cancel.load(Ordering::Relaxed));

    let off = ModelConfig {
        enabled: false,
        ..ModelConfig::default()
    };
    let report = run(&root, &scan(&diff, &off), &Scripted::default());
    assert_eq!(report.files_considered, 0);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_config_narrows_languages() {
    let root = repo("narrow");
    let diff = diff();
    let config = gitgo_llmscan::ScannerConfig::parse(
        "[model]\nlanguages = [\"golang\", \"Ruby\"]\nunknown_files = false\n",
        "scanner.toml",
    )
    .unwrap()
    .model;
    let report = run(&root, &scan(&diff, &config), &Scripted::default());
    let files: Vec<&str> = report
        .findings
        .iter()
        .map(|f| f.impact.usage.span.file.as_str())
        .collect();
    assert_eq!(files, ["app/services/renewal.rb", "billing/preview.go"]);
    std::fs::remove_dir_all(root).unwrap();
}
