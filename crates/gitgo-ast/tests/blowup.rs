//! Inputs whose cost grew much faster than their size, generated here:
//!
//! * one response field read thousands of times after one call. Every
//!   impact carried a copy of its usage with every read in it, so memory
//!   grew with the square of the reads.
//! * a webhook condition testing hundreds of event types joined by `||` or
//!   `or`. Each test re-checked the whole chain at every level above it,
//!   so time grew with the cube of the chain's length.
//!
//! Each scan must finish within a time bound and keep its findings.

mod common;

use std::time::{Duration, Instant};

use common::TempDir;
use gitgo_ast::{OperationIndex, ScanOptions, ScanReport, scan_repo};
use gitgo_core::{NullSink, UsageKind};
use gitgo_spec::Document;

const OLD: &str = include_str!("../../gitgo-spec/tests/fixtures/stripe-2022-08-01.json");
const NEW: &str = include_str!("../../gitgo-spec/tests/fixtures/stripe-2022-11-15.json");

/// Loose enough for an unoptimised build on a busy machine. Before the
/// fixes most of these inputs took far longer, or did not finish.
const TIME_BOUND: Duration = if cfg!(debug_assertions) {
    Duration::from_secs(30)
} else {
    Duration::from_secs(5)
};

/// The most field uses an impact's copy of its usage may carry
/// (`MAX_FIELDS_PER_IMPACT_USAGE` in the matcher).
const COPIED_FIELDS_PER_IMPACT: usize = 64;

fn scan(dir: &TempDir) -> (ScanReport, Duration) {
    let mut index =
        OperationIndex::from_document(&Document::parse(OLD.as_bytes()).expect("old parses"));
    index.merge(OperationIndex::from_document(
        &Document::parse(NEW.as_bytes()).expect("new parses"),
    ));
    let options = ScanOptions {
        scan_id: "blowup".into(),
        diff: Some(gitgo_spec::diff(OLD.as_bytes(), NEW.as_bytes()).expect("fixtures diff")),
        index,
        ..ScanOptions::default()
    };
    let started = Instant::now();
    let report = scan_repo(dir.path(), &options, &NullSink);
    let elapsed = started.elapsed();
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    (report, elapsed)
}

/// `pi.charges` read `reads` times after one retrieve, in blocks of a
/// thousand statements to stay under the scanner's width limit.
/// `PaymentIntent.charges` is removed in 2022-11-15, so each read is a
/// finding.
fn repeated_reads(reads: usize) -> String {
    let mut s = "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n\n\
                 export async function f(id: string) {\n  \
                 const pi = await stripe.paymentIntents.retrieve(id);\n"
        .to_owned();
    for block in (0..reads).step_by(1000) {
        s.push_str("  {\n");
        for _ in block..reads.min(block + 1000) {
            s.push_str("    pi.charges;\n");
        }
        s.push_str("  }\n");
    }
    s.push_str("}\n");
    s
}

#[test]
fn one_field_read_thousands_of_times_stays_linear() {
    for reads in [2_000, 20_000] {
        let dir = TempDir::new("reads");
        dir.write("a.ts", &repeated_reads(reads));
        let (report, elapsed) = scan(&dir);
        let copied: usize = report
            .impacts
            .iter()
            .map(|i| i.usage.arguments.len() + i.usage.response_fields.len())
            .sum();
        println!(
            "{reads} reads: {} ms, {} impacts, {copied} field uses copied into them",
            elapsed.as_millis(),
            report.impacts.len()
        );
        // Still one finding per read, and the usage list keeps every read.
        assert_eq!(report.impacts.len(), reads);
        let call = report
            .usages
            .iter()
            .find(|u| u.kind == UsageKind::Call)
            .expect("the retrieve call");
        assert_eq!(call.response_fields.len(), reads);
        assert!(
            copied <= COPIED_FIELDS_PER_IMPACT * report.impacts.len(),
            "{copied} field uses copied into {} impacts",
            report.impacts.len()
        );
        assert!(elapsed < TIME_BOUND, "{reads} reads took {elapsed:?}");
    }
}

/// A handler whose condition tests `terms` event types joined by `||`,
/// on `event.type` or on `type` destructured from the event.
fn js_chain(terms: usize, destructured: bool) -> String {
    let (setup, subject) = if destructured {
        ("const { type } = event;\n  ", "type")
    } else {
        ("", "event.type")
    };
    let condition = (0..terms)
        .map(|i| format!("{subject} === 'charge.e{i}'"))
        .collect::<Vec<_>>()
        .join(" || ");
    format!(
        "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n\n\
         export function handle(event: Stripe.Event) {{\n  {setup}if ({condition}) {{\n    \
         const o = event.data.object;\n    return o.amount;\n  }}\n}}\n"
    )
}

/// The Python form: `terms` event types joined by `or`, on `event.type` or
/// on a name assigned from it.
fn py_chain(terms: usize, aliased: bool) -> String {
    let (setup, subject) = if aliased {
        ("t = event.type\n    ", "t")
    } else {
        ("", "event.type")
    };
    let condition = (0..terms)
        .map(|i| format!("{subject} == 'charge.e{i}'"))
        .collect::<Vec<_>>()
        .join(" or ");
    format!(
        "import stripe\n\n\ndef handle(payload, sig):\n    \
         event = stripe.Webhook.construct_event(payload, sig, 'whsec')\n    \
         {setup}if {condition}:\n        o = event.data.object\n        return o.amount\n"
    )
}

/// Webhook usages in the report, and how many of them carry the reads of
/// the event's object made in the guarded branch.
fn handlers(report: &ScanReport) -> (usize, usize) {
    let handlers: Vec<_> = report
        .usages
        .iter()
        // Not the signature check, also a webhook usage.
        .filter(|u| u.kind == UsageKind::WebhookHandler && u.sdk_path.starts_with("charge."))
        .collect();
    let with_reads = handlers
        .iter()
        .filter(|u| !u.response_fields.is_empty())
        .count();
    (handlers.len(), with_reads)
}

#[test]
fn long_event_type_chains_finish_in_time() {
    // 64 tests is the most a guard is inferred through, 65 one more. Much
    // longer chains are slow for other reasons: every comparison in a tree
    // that deep walks up it more than once.
    for terms in [3, 64, 65, 200] {
        let samples = [
            ("js", "a.ts", js_chain(terms, false)),
            ("js destructured", "a.ts", js_chain(terms, true)),
            ("python", "a.py", py_chain(terms, false)),
            ("python aliased", "a.py", py_chain(terms, true)),
        ];
        for (name, file, source) in samples {
            let dir = TempDir::new("chain");
            dir.write(file, &source);
            let (report, elapsed) = scan(&dir);
            let (found, with_reads) = handlers(&report);
            println!(
                "{name} {terms} terms ({} bytes): {} ms, {found} handlers, {with_reads} with reads",
                source.len(),
                elapsed.as_millis()
            );
            assert!(
                elapsed < TIME_BOUND,
                "{name} {terms} terms took {elapsed:?}"
            );
            assert_eq!(found, terms, "{name} {terms}");
            // The branch a test guards is still found for chains of
            // ordinary length; past the cap it is not inferred.
            let guarded = if terms <= 64 { terms } else { 0 };
            assert_eq!(with_reads, guarded, "{name} {terms}");
        }
    }
}
