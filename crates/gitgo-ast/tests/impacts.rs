//! End to end: diff the Stripe 2022-08-01 and 2022-11-15 fixtures, scan a
//! repository with TypeScript and Python code, and check the impacts.

mod common;

use common::TempDir;
use gitgo_ast::{
    MatchOptions, OperationIndex, ScanOptions, ScanReport, auto_patchable, match_impacts,
    match_impacts_with, scan_repo,
};
use gitgo_core::{Event, Impact, MatchConfidence, Severity, SpecDiff, Surface, VecSink};
use gitgo_spec::Document;
use pretty_assertions::assert_eq;

const OLD: &str = include_str!("../../gitgo-spec/tests/fixtures/stripe-2022-08-01.json");
const NEW: &str = include_str!("../../gitgo-spec/tests/fixtures/stripe-2022-11-15.json");

const CHECKOUT_TS: &str = "import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_KEY!, { apiVersion: '2022-08-01' });

export async function chargeId(id: string) {
  const pi = await stripe.paymentIntents.retrieve(id);
  return pi.charges.data[0].id;
}

export async function refund(chargeId: string) {
  return stripe.charges.refund(chargeId, { amount: 100 });
}

export async function create() {
  return stripe.paymentIntents.create({ amount: 100, currency: 'usd', capture_method: 'manual' });
}

export async function raw(url: string) {
  const res = await stripe.rawRequest('GET', url);
  return res.charges;
}
";

const BILLING_PY: &str = "import stripe


def charge_id(intent_id):
    pi = stripe.PaymentIntent.retrieve(intent_id)
    return pi.charges.data[0].id


def refund(charge_id):
    return stripe.Charge.refund(charge_id, amount=100)
";

fn diff() -> SpecDiff {
    gitgo_spec::diff(OLD.as_bytes(), NEW.as_bytes()).expect("fixtures diff")
}

fn index() -> OperationIndex {
    let mut index =
        OperationIndex::from_document(&Document::parse(OLD.as_bytes()).expect("old parses"));
    index.merge(OperationIndex::from_document(
        &Document::parse(NEW.as_bytes()).expect("new parses"),
    ));
    index
}

fn repo() -> TempDir {
    let dir = TempDir::new("impacts");
    dir.write("src/checkout.ts", CHECKOUT_TS);
    dir.write("app/billing.py", BILLING_PY);
    dir
}

fn scan(dir: &TempDir, include_heuristic: bool, sink: &VecSink) -> ScanReport {
    let options = ScanOptions {
        scan_id: "e2e".into(),
        diff: Some(diff()),
        index: index(),
        include_heuristic,
        ..ScanOptions::default()
    };
    scan_repo(dir.path(), &options, sink)
}

fn focus_text(impact: &Impact) -> &'static str {
    let span = impact.focus();
    let src = if span
        .file
        .rsplit_once('.')
        .is_some_and(|(_, ext)| ext == "ts")
    {
        CHECKOUT_TS
    } else {
        BILLING_PY
    };
    &src[span.bytes.start..span.bytes.end]
}

/// `file:line:col rule confidence field text` for every impact.
fn lines(impacts: &[Impact]) -> Vec<String> {
    impacts
        .iter()
        .map(|i| {
            format!(
                "{} {} {:?} {} `{}`",
                i.focus(),
                i.change.rule_id(),
                i.confidence,
                i.field
                    .as_ref()
                    .map_or_else(|| "-".to_owned(), |f| f.path.to_string()),
                focus_text(i)
            )
        })
        .collect()
}

#[test]
fn removed_fields_and_operations_hit_exact_lines() {
    let dir = repo();
    let sink = VecSink::new();
    let report = scan(&dir, false, &sink);
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(report.files_scanned, 2);
    assert_eq!(
        lines(&report.impacts),
        [
            "app/billing.py:6:12 response-property-removed Exact $.charges.data[].id `pi.charges.data[0].id`",
            "app/billing.py:10:12 operation-removed Operation - `stripe.Charge.refund(charge_id, amount=100)`",
            "src/checkout.ts:7:10 response-property-removed Exact $.charges.data[].id `pi.charges.data[0].id`",
            "src/checkout.ts:11:10 operation-removed Operation - `stripe.charges.refund(chargeId, { amount: 100 })`",
            "src/checkout.ts:15:71 request-enum-value-added Exact $.capture_method `capture_method`",
        ]
    );
    let removed: Vec<&Impact> = report
        .impacts
        .iter()
        .filter(|i| i.change.rule_id() == "response-property-removed")
        .collect();
    for impact in &removed {
        assert_eq!(impact.change.severity, Severity::Breaking);
        assert_eq!(impact.confidence, MatchConfidence::Exact);
        assert_eq!(
            impact.change.location.surface.to_string(),
            "GET /v1/payment_intents/{intent}"
        );
        assert_eq!(
            impact
                .usage
                .operation
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some("GET /v1/payment_intents/{intent}")
        );
    }
    let refunds: Vec<&Impact> = report
        .impacts
        .iter()
        .filter(|i| i.change.rule_id() == "operation-removed")
        .collect();
    assert_eq!(refunds.len(), 2);
    for impact in refunds {
        assert_eq!(
            impact.change.location.surface.to_string(),
            "POST /v1/charges/{charge}/refund"
        );
        assert!(impact.field.is_none());
    }
}

#[test]
fn heuristics_are_opt_in() {
    let dir = repo();
    let default = scan(&dir, false, &VecSink::new());
    assert!(
        default
            .impacts
            .iter()
            .all(|i| i.confidence != MatchConfidence::Heuristic)
    );
    let with = scan(&dir, true, &VecSink::new());
    let heuristic: Vec<String> = lines(
        &with
            .impacts
            .iter()
            .filter(|i| i.confidence == MatchConfidence::Heuristic)
            .cloned()
            .collect::<Vec<_>>(),
    );
    assert_eq!(
        heuristic,
        ["src/checkout.ts:20:10 response-property-removed Heuristic $.charges `res.charges`"]
    );
    assert_eq!(with.impacts.len(), default.impacts.len() + 1);
}

/// A raw request to a computed URL in `src/raw.ts`.
fn raw_call(name: &str, call: &str, read: &str) -> TempDir {
    let dir = TempDir::new(name);
    dir.write(
        "src/raw.ts",
        &format!(
            "import Stripe from 'stripe';\n\nconst stripe = new Stripe(process.env.STRIPE_KEY!);\n\n\
             export async function raw(method: string, url: string) {{\n  \
             const res = await stripe.rawRequest({call});\n  return {read};\n}}\n"
        ),
    );
    dir
}

/// The operations the heuristic impacts sit on, sorted, as `METHOD path`.
fn heuristic_operations(impacts: &[Impact]) -> Vec<String> {
    let mut operations: Vec<String> = impacts
        .iter()
        .filter(|i| i.confidence == MatchConfidence::Heuristic)
        .map(|i| match &i.change.location.surface {
            Surface::Operation { method, path, .. } => format!("{} {path}", method.as_str()),
            Surface::Webhook { name, .. } => format!("webhook {name}"),
        })
        .collect();
    operations.sort();
    operations.dedup();
    operations
}

/// `res.charges` reads a single object: of the GET operations that drop
/// `charges`, it is the one that returns a payment intent, not the list
/// (whose intents sit under `data`).
#[test]
fn a_raw_get_reading_a_top_level_field_is_the_single_object_endpoint() {
    let dir = raw_call("raw-top", "'GET', url", "res.charges");
    let report = scan(&dir, true, &VecSink::new());
    assert_eq!(
        heuristic_operations(&report.impacts),
        ["GET /v1/payment_intents/{intent}"]
    );
}

#[test]
fn a_raw_get_reading_through_data_is_the_list_endpoint() {
    let dir = raw_call("raw-list", "'GET', url", "res.data[0].charges");
    let report = scan(&dir, true, &VecSink::new());
    assert_eq!(
        heuristic_operations(&report.impacts),
        ["GET /v1/payment_intents"]
    );
}

/// Without a method several operations fit equally well, and every one of
/// them drops the same `charges` field. That is one finding on the read,
/// not one per operation; it stays marked as a field-name match. The list
/// endpoint fits worse and is never chosen.
#[test]
fn an_unknown_method_is_one_finding_per_field() {
    let dir = raw_call("raw-any", "method, url", "res.charges");
    let report = scan(&dir, true, &VecSink::new());
    assert_eq!(
        heuristic_operations(&report.impacts),
        ["GET /v1/payment_intents/{intent}"]
    );
    let charges: Vec<_> = report
        .impacts
        .iter()
        .filter(|i| i.change.message.contains("charges"))
        .collect();
    assert_eq!(charges.len(), 1, "{:#?}", report.impacts);
}

/// The method is read without regard to case.
#[test]
fn a_raw_method_in_any_case_is_the_same_method() {
    for (name, method) in [("case-lower", "'get'"), ("case-mixed", "'Get'")] {
        let dir = raw_call(name, &format!("{method}, url"), "res.charges");
        let report = scan(&dir, true, &VecSink::new());
        assert_eq!(
            heuristic_operations(&report.impacts),
            ["GET /v1/payment_intents/{intent}"],
            "{method}"
        );
    }
}

/// A method string that is no HTTP method keeps the call: it is matched as
/// if the method were not known.
#[test]
fn an_unrecognised_method_keeps_the_call_with_no_method() {
    let dir = raw_call("raw-brew", "'BREW', url", "res.charges");
    let report = scan(&dir, true, &VecSink::new());
    let raw: Vec<_> = report
        .usages
        .iter()
        .filter(|u| u.sdk_path == "rawRequest")
        .collect();
    assert_eq!(raw.len(), 1);
    assert_eq!(raw[0].method, None);
    assert_eq!(
        heuristic_operations(&report.impacts),
        ["GET /v1/payment_intents/{intent}"]
    );
}

/// The order the spec lists its changes in never decides the endpoint.
#[test]
fn the_spec_order_never_decides_the_endpoint() {
    let heuristic = MatchOptions {
        include_heuristic: true,
    };
    let forward = diff();
    let mut reversed = forward.clone();
    reversed.changes.reverse();
    let mut rotated = forward.clone();
    let half = rotated.changes.len() / 2;
    rotated.changes.rotate_left(half);
    for (name, call, read) in [
        ("order-top", "'GET', url", "res.charges"),
        ("order-list", "'GET', url", "res.data[0].charges"),
        ("order-any", "method, url", "res.charges"),
    ] {
        let dir = raw_call(name, call, read);
        let usages = scan(&dir, false, &VecSink::new()).usages;
        let expected = heuristic_operations(&match_impacts_with(&forward, &usages, heuristic));
        assert!(!expected.is_empty(), "{name}");
        for other in [&reversed, &rotated] {
            assert_eq!(
                heuristic_operations(&match_impacts_with(other, &usages, heuristic)),
                expected,
                "{name}"
            );
        }
    }
}

#[test]
fn match_impacts_agrees_with_the_scan_and_deduplicates() {
    let dir = repo();
    let report = scan(&dir, false, &VecSink::new());
    let diff = diff();
    assert_eq!(match_impacts(&diff, &report.usages), report.impacts);
    let mut doubled = report.usages.clone();
    doubled.extend(report.usages.iter().cloned());
    assert_eq!(match_impacts(&diff, &doubled), report.impacts);
    let heuristic = match_impacts_with(
        &diff,
        &report.usages,
        MatchOptions {
            include_heuristic: true,
        },
    );
    assert_eq!(heuristic.len(), report.impacts.len() + 1);
}

#[test]
fn scan_streams_events_in_order() {
    let dir = repo();
    let sink = VecSink::new();
    let report = scan(&dir, false, &sink);
    let events = sink.take();
    assert!(matches!(
        events.first(),
        Some(Event::ScanStarted { scan_id, .. }) if scan_id == "e2e"
    ));
    let count = |kind: &str| events.iter().filter(|e| e.kind() == kind).count();
    assert_eq!(count("file_scanned"), 2);
    assert_eq!(count("usage_found"), report.usages.len());
    assert_eq!(count("impact_found"), report.impacts.len());
    match events.last() {
        Some(Event::ScanFinished {
            files,
            usages,
            impacts,
            ..
        }) => {
            assert_eq!(*files, 2);
            assert_eq!(*usages, report.usages.len() as u64);
            assert_eq!(*impacts, report.impacts.len() as u64);
        }
        other => panic!("last event was {other:?}"),
    }
}

/// A receiver known only by its name (an untyped `stripe` parameter no
/// caller in the file fills) is the unsure bucket: no operation, no impact
/// unless heuristics are asked for, and never auto-patchable.
#[test]
fn name_only_calls_are_heuristic_and_opt_in() {
    let source = "export async function refund(stripe, id: string) {\n  return stripe.charges.refund(id);\n}\n";
    let dir = TempDir::new("name-only");
    dir.write("src/refund.ts", source);
    let report = scan(&dir, false, &VecSink::new());
    assert!(report.usages.is_empty(), "{:?}", report.usages);
    assert_eq!(report.name_only.len(), 1);
    let usage = &report.name_only[0];
    assert_eq!(usage.sdk_path, "charges.refund");
    assert_eq!(usage.operation, None);
    assert_eq!(report.impacts, []);

    let diff = diff();
    assert_eq!(match_impacts(&diff, &report.name_only), []);
    let heuristic = match_impacts_with(
        &diff,
        &report.name_only,
        MatchOptions {
            include_heuristic: true,
        },
    );
    let found: Vec<String> = heuristic
        .iter()
        .map(|i| {
            format!(
                "{} {} {:?} `{}`",
                i.focus(),
                i.change.rule_id(),
                i.confidence,
                &source[i.focus().bytes.start..i.focus().bytes.end]
            )
        })
        .collect();
    assert_eq!(
        found,
        ["src/refund.ts:2:10 operation-removed Heuristic `stripe.charges.refund(id)`"]
    );
    assert!(heuristic.iter().all(|i| !auto_patchable(i)));

    let with = scan(&dir, true, &VecSink::new());
    assert_eq!(with.impacts, heuristic);
}

#[test]
fn only_resolved_impacts_are_auto_patchable() {
    let dir = repo();
    let report = scan(&dir, true, &VecSink::new());
    for impact in &report.impacts {
        assert_eq!(
            auto_patchable(impact),
            impact.confidence != MatchConfidence::Heuristic,
            "{impact:?}"
        );
    }
    assert!(report.impacts.iter().any(auto_patchable));
    assert!(report.impacts.iter().any(|i| !auto_patchable(i)));
}

/// A list operation whose query parameters only change the values they
/// accept: `starting_after` gains a `maxLength`, `type` loses `card_present`.
fn payment_methods_spec(max_length: bool, types: &[&str]) -> String {
    let cursor = if max_length {
        r#"{"type": "string", "maxLength": 5000}"#
    } else {
        r#"{"type": "string"}"#
    };
    let types = types
        .iter()
        .map(|t| format!("\"{t}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        r#"{{
  "openapi": "3.0.0",
  "info": {{"title": "Stripe", "version": "test"}},
  "paths": {{
    "/v1/payment_methods": {{
      "get": {{
        "operationId": "GetPaymentMethods",
        "parameters": [
          {{"name": "customer", "in": "query", "required": false, "schema": {{"type": "string"}}}},
          {{"name": "starting_after", "in": "query", "required": false, "schema": {cursor}}},
          {{"name": "type", "in": "query", "required": false, "schema": {{"type": "string", "enum": [{types}]}}}}
        ],
        "responses": {{"200": {{"description": "ok", "content": {{"application/json": {{"schema": {{"type": "object"}}}}}}}}}}
      }}
    }}
  }}
}}"#
    )
}

#[test]
fn value_changes_to_a_parameter_hit_only_calls_that_send_it() {
    let old = payment_methods_spec(false, &["card", "card_present"]);
    let new = payment_methods_spec(true, &["card"]);
    let diff = gitgo_spec::diff(old.as_bytes(), new.as_bytes()).expect("specs diff");
    assert!(
        diff.changes
            .iter()
            .any(|c| c.rule_id().contains("constraint-tightened")),
        "{:?}",
        diff.changes
    );
    let mut index =
        OperationIndex::from_document(&Document::parse(old.as_bytes()).expect("old parses"));
    index.merge(OperationIndex::from_document(
        &Document::parse(new.as_bytes()).expect("new parses"),
    ));

    let dir = TempDir::new("impacts-unsent");
    dir.write(
        "app/cards.py",
        "import stripe


def cards(customer_id):
    return stripe.PaymentMethod.list(customer=customer_id)


def next_page(customer_id, last):
    return stripe.PaymentMethod.list(customer=customer_id, starting_after=last)


def readers(customer_id):
    return stripe.PaymentMethod.list(customer=customer_id, type=\"card_present\")
",
    );
    let options = ScanOptions {
        scan_id: "unsent".into(),
        diff: Some(diff),
        index,
        ..ScanOptions::default()
    };
    let report = scan_repo(dir.path(), &options, &VecSink::new());
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let found: Vec<String> = report
        .impacts
        .iter()
        .map(|i| {
            format!(
                "{} {} {}",
                i.focus(),
                i.change.rule_id(),
                i.field
                    .as_ref()
                    .map_or_else(|| "-".to_owned(), |f| f.path.to_string())
            )
        })
        .collect();
    // The first call sends neither parameter: nothing to report.
    assert!(
        !found.iter().any(|f| f.starts_with("app/cards.py:5:")),
        "{found:#?}"
    );
    assert!(
        found
            .iter()
            .any(|f| f.starts_with("app/cards.py:9:") && f.contains("starting_after")),
        "{found:#?}"
    );
    assert!(
        found
            .iter()
            .any(|f| f.starts_with("app/cards.py:13:") && f.contains("type")),
        "{found:#?}"
    );
}
