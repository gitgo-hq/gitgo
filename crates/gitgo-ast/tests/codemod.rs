//! Codemod application, edit validation and syntax checks.
//!
//! A codemod only edits inside the spans of auto-patchable impacts, so every
//! test here first scans a small repository against the Stripe fixture diff
//! to get real impacts.

mod common;

use common::TempDir;
use gitgo_ast::{
    Codemod, CodemodError, Edit, EditError, OperationIndex, ScanOptions, apply_edits, scan_repo,
    syntax_errors,
};
use gitgo_core::{
    ByteRange, HttpMethod, Impact, Language, MatchConfidence, NullSink, OperationRef,
};
use gitgo_spec::Document;
use pretty_assertions::assert_eq;

const OLD: &str = include_str!("../../gitgo-spec/tests/fixtures/stripe-2022-08-01.json");
const NEW: &str = include_str!("../../gitgo-spec/tests/fixtures/stripe-2022-11-15.json");

const CHECKOUT_TS: &str = "import Stripe from 'stripe';

const stripe = new Stripe('sk_test');
const other = { charges: [] as string[] };

export async function chargeId(id: string) {
  const pi = await stripe.paymentIntents.retrieve(id);
  const local = other.charges;
  return [pi.charges.data[0].id, local];
}
";

const BILLING_PY: &str = "import stripe

pi = stripe.PaymentIntent.retrieve(\"pi_1\")
x = pi.charges
y = pi.amount
";

/// `stripe` is rebound to something that is not the SDK, so the call below
/// is known by name only.
const REBOUND_PY: &str = "import stripe

stripe = theme.pattern
intent = stripe.PaymentIntent.retrieve(\"pi_1\")
x = intent.charges
";

/// Impacts of the 2022-08-01 → 2022-11-15 fixture diff on `source`,
/// heuristic ones included.
fn impacts(file: &str, source: &str) -> Vec<Impact> {
    let dir = TempDir::new("codemod");
    dir.write(file, source);
    let mut index =
        OperationIndex::from_document(&Document::parse(OLD.as_bytes()).expect("old parses"));
    index.merge(OperationIndex::from_document(
        &Document::parse(NEW.as_bytes()).expect("new parses"),
    ));
    let options = ScanOptions {
        diff: Some(gitgo_spec::diff(OLD.as_bytes(), NEW.as_bytes()).expect("fixtures diff")),
        index,
        include_heuristic: true,
        ..ScanOptions::default()
    };
    let report = scan_repo(dir.path(), &options, &NullSink);
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    report.impacts
}

fn charges_to_latest_charge_ts() -> Codemod {
    Codemod {
        id: "stripe-2022-11-15-latest-charge-ts".into(),
        language: Language::TypeScript,
        vendor: "stripe".into(),
        operation: Some(OperationRef {
            method: HttpMethod::Get,
            path: "/v1/payment_intents/{intent}".into(),
        }),
        query: r#"((member_expression
            object: (identifier) @obj
            property: (property_identifier) @prop) @target
          (#eq? @prop "charges"))"#
            .into(),
        replacement: "@obj.latest_charge".into(),
    }
}

fn charges_to_latest_charge_py() -> Codemod {
    Codemod {
        id: "py-latest-charge".into(),
        language: Language::Python,
        vendor: "stripe".into(),
        operation: None,
        query: r#"((attribute object: (identifier) @obj attribute: (identifier) @attr) @target
          (#eq? @attr "charges"))"#
            .into(),
        replacement: "@obj.latest_charge  # was @@charges".into(),
    }
}

fn range(start: usize, end: usize) -> ByteRange {
    ByteRange::new(start, end).expect("ordered range")
}

fn range_of(source: &str, needle: &str) -> ByteRange {
    let start = source.find(needle).expect("needle in source");
    range(start, start + needle.len())
}

#[test]
fn edits_only_inside_impact_spans() {
    let impacts = impacts("src/checkout.ts", CHECKOUT_TS);
    assert!(
        impacts
            .iter()
            .any(|i| i.confidence == MatchConfidence::Exact),
        "{impacts:?}"
    );
    let codemod = charges_to_latest_charge_ts();
    let edits = codemod
        .apply("src/checkout.ts", CHECKOUT_TS, &impacts)
        .expect("codemod applies");
    // `other.charges` matches the query but no impact covers it.
    assert_eq!(
        edits,
        [Edit {
            range: range_of(CHECKOUT_TS, "pi.charges"),
            replacement: "pi.latest_charge".into()
        }]
    );
    let rewritten = codemod
        .rewrite("src/checkout.ts", CHECKOUT_TS, &impacts)
        .expect("rewrite");
    assert!(rewritten.contains("return [pi.latest_charge.data[0].id, local];"));
    assert!(rewritten.contains("const local = other.charges;"));
}

#[test]
fn edits_nothing_without_matching_impacts() {
    let impacts = impacts("src/checkout.ts", CHECKOUT_TS);
    let codemod = charges_to_latest_charge_ts();
    assert_eq!(
        codemod.apply("src/checkout.ts", CHECKOUT_TS, &[]),
        Ok(Vec::new())
    );
    // Impacts of another file do not open this one.
    assert_eq!(
        codemod.apply("src/other.ts", CHECKOUT_TS, &impacts),
        Ok(Vec::new())
    );
    // A rule for another operation does not cover these impacts.
    let mut elsewhere = codemod.clone();
    elsewhere.operation = Some(OperationRef {
        method: HttpMethod::Post,
        path: "/v1/refunds".into(),
    });
    assert_eq!(
        elsewhere.apply("src/checkout.ts", CHECKOUT_TS, &impacts),
        Ok(Vec::new())
    );
    // Nor does a rule for another vendor or grammar.
    let mut shopify = codemod.clone();
    shopify.vendor = "shopify".into();
    assert_eq!(
        shopify.apply("src/checkout.ts", CHECKOUT_TS, &impacts),
        Ok(Vec::new())
    );
    let mut tsx = codemod;
    tsx.language = Language::Tsx;
    assert_eq!(
        tsx.apply("src/checkout.ts", CHECKOUT_TS, &impacts),
        Ok(Vec::new())
    );
}

#[test]
fn rewrites_python_attributes_and_keeps_literal_at_signs() {
    let impacts = impacts("app/billing.py", BILLING_PY);
    let codemod = charges_to_latest_charge_py();
    assert_eq!(
        codemod
            .rewrite("app/billing.py", BILLING_PY, &impacts)
            .expect("rewrite"),
        "import stripe\n\npi = stripe.PaymentIntent.retrieve(\"pi_1\")\nx = pi.latest_charge  # was @charges\ny = pi.amount\n"
    );
}

/// The reviewer's case: `stripe = theme.pattern` rebinds the name, so
/// `stripe.PaymentIntent.retrieve()` is a name-only match. It yields a
/// heuristic impact, which no codemod may act on.
#[test]
fn heuristic_impacts_are_never_rewritten() {
    let impacts = impacts("app/theme.py", REBOUND_PY);
    assert!(!impacts.is_empty(), "expected a heuristic impact");
    assert!(
        impacts
            .iter()
            .all(|i| i.confidence == MatchConfidence::Heuristic && !i.auto_patchable()),
        "{impacts:?}"
    );
    let codemod = charges_to_latest_charge_py();
    assert!(impacts.iter().all(|i| !codemod.covers(i)));
    assert_eq!(
        codemod.apply("app/theme.py", REBOUND_PY, &impacts),
        Ok(Vec::new())
    );
}

#[test]
fn rejects_overlapping_matches() {
    let impacts = impacts("src/checkout.ts", CHECKOUT_TS);
    let codemod = Codemod {
        id: "overlap".into(),
        language: Language::TypeScript,
        vendor: "stripe".into(),
        operation: None,
        query: "(member_expression) @target".into(),
        replacement: "x".into(),
    };
    let err = codemod
        .apply("src/checkout.ts", CHECKOUT_TS, &impacts)
        .expect_err("nested matches overlap");
    assert_eq!(
        err,
        CodemodError::Edit(EditError::Overlap {
            first: range_of(CHECKOUT_TS, "pi.charges"),
            second: range_of(CHECKOUT_TS, "pi.charges.data"),
        })
    );
}

#[test]
fn rejects_rewrites_that_break_the_syntax() {
    let impacts = impacts("src/checkout.ts", CHECKOUT_TS);
    let mut codemod = charges_to_latest_charge_ts();
    codemod.replacement = "@obj.(".into();
    let err = codemod
        .apply("src/checkout.ts", CHECKOUT_TS, &impacts)
        .expect_err("broken output");
    assert!(
        matches!(err, CodemodError::SyntaxErrors { ref ranges } if !ranges.is_empty()),
        "{err:?}"
    );
}

#[test]
fn rejects_invalid_queries_and_templates() {
    let mut codemod = charges_to_latest_charge_ts();
    codemod.replacement = "@nope.latest_charge".into();
    assert_eq!(
        codemod.apply("a.ts", "pi.charges;\n", &[]),
        Err(CodemodError::UnknownCapture("nope".into()))
    );
    codemod.query = "(member_expression".into();
    assert!(matches!(
        codemod.apply("a.ts", "pi.charges;\n", &[]),
        Err(CodemodError::Query { .. })
    ));
    codemod.query = "(member_expression)".into();
    assert_eq!(
        codemod.apply("a.ts", "pi.charges;\n", &[]),
        Err(CodemodError::NoCaptures)
    );
}

#[test]
fn codemods_round_trip_through_json() {
    let codemod = charges_to_latest_charge_ts();
    let json = serde_json::to_value(&codemod).expect("serializes");
    assert_eq!(json["language"], "typescript");
    assert_eq!(json["operation"]["method"], "GET");
    let back: Codemod = serde_json::from_value(json).expect("deserializes");
    assert_eq!(back, codemod);
}

#[test]
fn apply_edits_sorts_and_validates() {
    let source = "hello world";
    let edits = [
        Edit {
            range: range(6, 11),
            replacement: "there".into(),
        },
        Edit {
            range: range(0, 5),
            replacement: "goodbye".into(),
        },
        Edit {
            range: range(5, 5),
            replacement: ",".into(),
        },
    ];
    assert_eq!(apply_edits(source, &edits).unwrap(), "goodbye, there");

    let overlapping = [
        Edit {
            range: range(0, 5),
            replacement: "a".into(),
        },
        Edit {
            range: range(4, 8),
            replacement: "b".into(),
        },
    ];
    assert_eq!(
        apply_edits(source, &overlapping),
        Err(EditError::Overlap {
            first: range(0, 5),
            second: range(4, 8)
        })
    );

    let same_point = [
        Edit {
            range: range(3, 3),
            replacement: "a".into(),
        },
        Edit {
            range: range(3, 3),
            replacement: "b".into(),
        },
    ];
    assert!(matches!(
        apply_edits(source, &same_point),
        Err(EditError::Overlap { .. })
    ));

    let outside = [Edit {
        range: range(5, 40),
        replacement: String::new(),
    }];
    assert_eq!(
        apply_edits(source, &outside),
        Err(EditError::OutOfBounds {
            range: range(5, 40),
            len: 11
        })
    );

    let split_char = [Edit {
        range: range(1, 2),
        replacement: String::new(),
    }];
    assert_eq!(
        apply_edits("é", &split_char),
        Err(EditError::NotCharBoundary { range: range(1, 2) })
    );
}

#[test]
fn syntax_helpers_report_error_ranges() {
    assert_eq!(syntax_errors(Language::Python, "x = [1, 2]\n"), []);
    let errors = syntax_errors(Language::TypeScript, "const x = {;\n");
    assert_ne!(errors, []);
    assert!(errors.iter().all(|r| r.end <= "const x = {;\n".len()));
    let tree = gitgo_ast::parse(Language::Tsx, "const a = <b>{c}</b>;\n").expect("parses");
    assert!(!tree.root_node().has_error());
}
