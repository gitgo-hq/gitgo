//! Scan 3,000 generated files, 10% of them calling Stripe, and print the rate.
//!
//! Only correctness is asserted; run with `--release -- --nocapture` for a
//! meaningful files-per-second figure.

mod common;

use std::fmt::Write as _;
use std::time::Instant;

use common::TempDir;
use gitgo_ast::{ScanOptions, scan_repo};
use gitgo_core::{NullSink, UsageKind};

const FILES: u32 = 3_000;

fn plain_ts(i: u32) -> String {
    let mut src = format!("import {{ format }} from './format';\n\nexport interface Row{i} {{\n");
    for f in 0..8 {
        let _ = writeln!(src, "  field{f}: number;");
    }
    src.push_str("}\n\n");
    for f in 0..6 {
        let _ = writeln!(
            src,
            "export function compute{i}_{f}(rows: Row{i}[]): number {{\n  return rows.reduce((sum, row) => sum + row.field{f} * {f}, 0);\n}}\n"
        );
    }
    src
}

fn plain_py(i: u32) -> String {
    let mut src = format!("import math\n\n\nclass Model{i}:\n");
    for f in 0..6 {
        let _ = writeln!(
            src,
            "    def compute_{f}(self, values):\n        return sum(math.sqrt(v) * {f} for v in values)\n"
        );
    }
    src
}

fn stripe_ts(i: u32) -> String {
    format!(
        "import Stripe from 'stripe';\n\nconst stripe = new Stripe('sk_test_{i}');\n\n\
         export async function status{i}(id: string) {{\n  \
         const pi = await stripe.paymentIntents.retrieve(id);\n  return pi.status;\n}}\n"
    )
}

fn stripe_py(i: u32) -> String {
    format!(
        "import stripe\n\n\ndef status_{i}(intent_id):\n    \
         pi = stripe.PaymentIntent.retrieve(intent_id)\n    return pi.status\n"
    )
}

#[test]
fn scans_thousands_of_files() {
    let dir = TempDir::new("throughput");
    let mut stripe_files = 0u32;
    for i in 0..FILES {
        let calls_stripe = i % 10 == 0;
        let python = if calls_stripe {
            (i / 10) % 2 == 1
        } else {
            i % 2 == 1
        };
        let (path, src) = match (calls_stripe, python) {
            (true, false) => (format!("src/m{}/f{i}.ts", i % 50), stripe_ts(i)),
            (true, true) => (format!("src/m{}/f{i}.py", i % 50), stripe_py(i)),
            (false, false) => (format!("src/m{}/f{i}.ts", i % 50), plain_ts(i)),
            (false, true) => (format!("src/m{}/f{i}.py", i % 50), plain_py(i)),
        };
        if calls_stripe {
            stripe_files += 1;
        }
        dir.write(&path, &src);
    }
    let started = Instant::now();
    let report = scan_repo(dir.path(), &ScanOptions::default(), &NullSink);
    let elapsed = started.elapsed().as_secs_f64();
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(report.files_scanned, u64::from(FILES));
    assert_eq!(report.files_parsed, u64::from(stripe_files));
    let calls = report
        .usages
        .iter()
        .filter(|u| u.kind == UsageKind::Call)
        .count();
    assert_eq!(calls, stripe_files as usize);
    assert!(
        report
            .usages
            .iter()
            .filter(|u| u.kind == UsageKind::Call)
            .all(|u| {
                u.response_fields.len() == 1 && u.response_fields[0].path.to_string() == "$.status"
            })
    );
    println!(
        "gitgo-ast throughput: {FILES} files ({stripe_files} with Stripe calls) in {:.1} ms = {:.0} files/s",
        elapsed * 1000.0,
        f64::from(FILES) / elapsed
    );
}
