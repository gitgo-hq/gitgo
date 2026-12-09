//! Inputs built to make the scanner slow or crash it: a huge file, files
//! with thousands of statements, deep nesting, an alias bomb, a long line
//! and minified code. They are generated here instead of committed. The
//! scan must finish within a time bound without panicking or overflowing
//! the stack, and report each file it does not analyse with a reason.

mod common;

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use common::TempDir;
use gitgo_ast::{ScanOptions, scan_repo};
use gitgo_core::NullSink;

/// Generous enough for an unoptimised build on a loaded machine; a release
/// build takes a small fraction of it.
const TIME_BOUND: Duration = Duration::from_secs(90);

const HEADER: &str = "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n";

fn huge() -> String {
    let mut s = HEADER.to_owned();
    for i in 0..44_540 {
        let _ = writeln!(
            s,
            "export async function f{i}(id: string) {{ const pi = await stripe.paymentIntents.retrieve(id); return pi.charges; }}"
        );
    }
    s
}

fn many_ts() -> String {
    let mut s = HEADER.to_owned();
    for i in 0..9_566 {
        let _ = writeln!(
            s,
            "const p{i} = await stripe.paymentIntents.retrieve('pi_{i}'); console.log(p{i}.charges, p{i}.status);"
        );
    }
    s
}

fn many_py() -> String {
    let mut s = "import stripe\n".to_owned();
    for i in 0..14_155 {
        let _ = writeln!(
            s,
            "p{i} = stripe.PaymentIntent.retrieve('pi_{i}')\nprint(p{i}.charges)"
        );
    }
    s
}

fn alias_bomb() -> String {
    let mut s = HEADER.to_owned();
    s.push_str("async function main() {\n const pi = await stripe.paymentIntents.retrieve('x');\n");
    for i in 0..20_859 {
        let _ = writeln!(s, " const a{i} = pi; console.log(a{i}.charges);");
    }
    s.push_str("}\n");
    s
}

fn deep_brackets() -> String {
    format!(
        "{HEADER}export const x = {}{};\n",
        "[".repeat(20_000),
        "]".repeat(20_000)
    )
}

fn deep_parens() -> String {
    format!(
        "{HEADER}export const y = {}stripe{}.charges;\n",
        "(".repeat(20_000),
        ")".repeat(20_000)
    )
}

/// Nesting just under the scanner's depth limit, one bracket per line so
/// the file does not look minified: analysed, not skipped.
fn near_limit() -> String {
    format!(
        "{HEADER}export const x = {}stripe.paymentIntents.retrieve('a'){};\n\
         export const y = {}stripe.paymentIntents.retrieve('b'){};\n\
         export const z = stripe{};\n",
        "[\n".repeat(450),
        "\n]".repeat(450),
        "(\n".repeat(450),
        "\n)".repeat(450),
        "\n  .a".repeat(900),
    )
}

fn long_line() -> String {
    let mut s = HEADER.to_owned();
    let _ = writeln!(s, "const LOGO = '{}';", "A".repeat(120_000));
    for i in 0..50 {
        let _ = writeln!(
            s,
            "export async function f{i}(id: string) {{ const pi = await stripe.paymentIntents.retrieve(id); return pi.charges; }}"
        );
    }
    s
}

fn minified() -> String {
    let mut s = "var Stripe=require('stripe');var s=Stripe('k');".to_owned();
    for _ in 0..60 {
        s.push_str("s.paymentIntents.retrieve('a').then(function(p){return p.charges});");
    }
    s
}

#[test]
fn hostile_inputs_finish_in_time_and_are_reported() {
    let dir = TempDir::new("stress");
    let samples: [(&str, String, Option<&str>); 9] = [
        ("huge/huge.ts", huge(), Some("too_large")),
        ("many/many.ts", many_ts(), Some("too_wide")),
        ("manypy/many.py", many_py(), Some("too_wide")),
        ("aliasbomb/a.ts", alias_bomb(), Some("too_wide")),
        ("deep/deep.ts", deep_brackets(), Some("too_deep")),
        ("deepparen/deep.ts", deep_parens(), Some("too_deep")),
        ("nearlimit/deep.ts", near_limit(), None),
        ("longline/pay.ts", long_line(), None),
        ("mini/app.js", minified(), Some("minified")),
    ];
    for (path, content, _) in &samples {
        dir.write(path, content);
    }

    let started = Instant::now();
    let report = scan_repo(dir.path(), &ScanOptions::default(), &NullSink);
    let elapsed = started.elapsed();

    println!("stress scan: {} ms", elapsed.as_millis());
    for (path, content, _) in &samples {
        let reason = report
            .skipped
            .iter()
            .find(|s| s.path == *path)
            .map_or_else(|| "analysed".to_owned(), |s| s.reason.to_string());
        let found = report
            .usages
            .iter()
            .filter(|u| u.span.file == *path)
            .count();
        println!(
            "  {path:<20} {:>9} bytes  {reason}; {found} usages",
            content.len()
        );
    }

    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert!(elapsed < TIME_BOUND, "scan took {elapsed:?}");
    for (path, _, expected) in &samples {
        let skipped = report.skipped.iter().find(|s| s.path == *path);
        let reason = skipped.map(|s| {
            serde_json::to_value(s).expect("serialize skip")["reason"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        });
        assert_eq!(reason.as_deref(), *expected, "{path}");
    }
    let count = |path: &str| report.usages.iter().filter(|u| u.span.file == path).count();
    // One client and fifty calls past the long line.
    assert_eq!(count("longline/pay.ts"), 51);
    // The client and both calls inside the deep nesting.
    assert_eq!(count("nearlimit/deep.ts"), 3);
}
