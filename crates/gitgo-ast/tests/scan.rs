//! Repository walk: ignore rules, pruned directories, size and minified
//! limits, and the vendor prefilter.

mod common;

use common::TempDir;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};

use gitgo_ast::{
    FileError, SCAN_CANCELLED, ScanCancel, ScanOptions, ScanReport, SkipReason, SkippedFile,
    prefilter, scan_repo,
};
use gitgo_core::{Event, EventSink, NullSink, UsageKind, VecSink};
use pretty_assertions::assert_eq;

const STRIPE_CALL: &str = "import Stripe from 'stripe';\n\
                           const stripe = new Stripe('sk');\n\
                           export const f = () => stripe.customers.list();\n";

#[test]
fn prefilter_skips_files_without_vendor_markers() {
    let dir = TempDir::new("prefilter");
    dir.write("src/pay.ts", STRIPE_CALL);
    // Looks like an SDK call, but nothing names a vendor: never parsed.
    dir.write(
        "src/plain.ts",
        "export const g = (client: any) => client.customers.list();\n",
    );
    dir.write("src/util.py", "def add(a, b):\n    return a + b\n");
    let sink = VecSink::new();
    let report = scan_repo(dir.path(), &ScanOptions::default(), &sink);
    assert_eq!(report.files_scanned, 3);
    assert_eq!(report.files_parsed, 1);
    assert_eq!(report.files_skipped, 0);
    let files: Vec<&str> = report.usages.iter().map(|u| u.span.file.as_str()).collect();
    assert_eq!(files, ["src/pay.ts", "src/pay.ts"]);
    let mut scanned: Vec<(String, u32)> = sink
        .take()
        .into_iter()
        .filter_map(|e| match e {
            Event::FileScanned { file, usages, .. } => Some((file, usages)),
            _ => None,
        })
        .collect();
    scanned.sort();
    assert_eq!(
        scanned,
        [
            ("src/pay.ts".to_owned(), 2),
            ("src/plain.ts".to_owned(), 0),
            ("src/util.py".to_owned(), 0)
        ]
    );
    assert!(!prefilter(b"export const g = (client: any) => client.customers.list();").any());
}

#[test]
fn walk_respects_ignores_pruned_dirs_and_limits() {
    let dir = TempDir::new("walk");
    dir.write("src/pay.ts", STRIPE_CALL);
    dir.write(".gitignore", "generated/\n");
    dir.write("generated/client.ts", STRIPE_CALL);
    for pruned in [
        "node_modules/stripe/lib/a.js",
        "dist/a.js",
        "build/a.js",
        "vendor/a.js",
        ".venv/lib/a.py",
        "venv/lib/a.py",
        "__pycache__/a.py",
        ".next/server/a.js",
        "coverage/a.js",
    ] {
        dir.write(pruned, STRIPE_CALL);
    }
    dir.write("public/stripe.min.js", STRIPE_CALL);
    dir.write(
        "src/bundle.js",
        &format!("{};\n", "var stripe=require('stripe');".repeat(100)),
    );
    dir.write(
        "src/huge.ts",
        &format!("{STRIPE_CALL}{}", "// padding\n".repeat(400)),
    );
    dir.write("README.md", "stripe.customers.list()\n");
    let options = ScanOptions {
        max_file_bytes: 4096,
        ..ScanOptions::default()
    };
    let report = scan_repo(dir.path(), &options, &VecSink::new());
    assert_eq!(report.files_scanned, 1, "{report:?}");
    assert_eq!(report.files_skipped, 3);
    assert_eq!(report.errors, []);
    assert!(report.usages.iter().all(|u| u.span.file == "src/pay.ts"));
    let huge = STRIPE_CALL.len() as u64 + 11 * 400;
    assert_eq!(
        reasons(&report),
        [
            (".next", SkipReason::ExcludedDirectory),
            (".venv", SkipReason::ExcludedDirectory),
            ("__pycache__", SkipReason::ExcludedDirectory),
            ("build", SkipReason::ExcludedDirectory),
            ("coverage", SkipReason::ExcludedDirectory),
            ("dist", SkipReason::ExcludedDirectory),
            ("node_modules", SkipReason::ExcludedDirectory),
            ("public/stripe.min.js", SkipReason::Minified),
            ("src/bundle.js", SkipReason::Minified),
            (
                "src/huge.ts",
                SkipReason::TooLarge {
                    bytes: huge,
                    limit: 4096
                }
            ),
            ("vendor", SkipReason::ExcludedDirectory),
            ("venv", SkipReason::ExcludedDirectory),
        ]
    );
}

/// Ignore files above the scan root (a parent checkout's `.gitignore` or
/// `.ignore`) do not apply: a repository scans the same wherever it sits.
#[test]
fn ignore_files_above_the_root_do_not_apply() {
    let outer = TempDir::new("parent-ignore");
    outer.write(".gitignore", "*.ts\nnode_modules/\n");
    outer.write(".ignore", "src/\n");
    outer.write("repo/src/pay.ts", STRIPE_CALL);
    outer.write("repo/node_modules/stripe/a.js", STRIPE_CALL);
    let report = scan_repo(
        &outer.path().join("repo"),
        &ScanOptions::default(),
        &NullSink,
    );
    assert_eq!(files_with_usages(&report), ["src/pay.ts"]);
    assert_eq!(
        reasons(&report),
        [("node_modules", SkipReason::ExcludedDirectory)]
    );
}

fn reasons(report: &ScanReport) -> Vec<(&str, SkipReason)> {
    report
        .skipped
        .iter()
        .map(|s| (s.path.as_str(), s.reason))
        .collect()
}

fn files_with_usages(report: &ScanReport) -> Vec<&str> {
    let mut files: Vec<&str> = report.usages.iter().map(|u| u.span.file.as_str()).collect();
    files.dedup();
    files
}

/// Every skip is listed with its reason; "generated" needs an explicit
/// marker in the first five lines; hidden directories are skipped except
/// Remix `.server` / `.client`.
#[test]
fn skipped_files_carry_reasons() {
    let dir = TempDir::new("reasons");
    for path in [
        "third_party/stripe-node/x.ts",
        "env/lib/python3.11/site-packages/stripe/_x.py",
        "lib/site-packages/x.py",
        "ios/Pods/x.js",
        "bower_components/x.js",
        ".github/scripts/release.ts",
        "src/.eslintrc.js",
        "src/generated/api.ts",
        "src/__tests__/pay.ts",
    ] {
        let marker = if path.ends_with("api.ts") {
            "// @generated by openapi-generator. DO NOT EDIT.\n"
        } else {
            ""
        };
        dir.write(path, &format!("{marker}{STRIPE_CALL}"));
    }
    // Hand-written files that mention "DO NOT EDIT" are scanned.
    dir.write(
        "src/billing_core.ts",
        &format!("// DO NOT EDIT without a review from the payments team.\n{STRIPE_CALL}"),
    );
    dir.write(
        "src/late_marker.ts",
        &format!("{STRIPE_CALL}\n\n\n// @generated sections below are hand-merged\n"),
    );
    dir.write("app/.server/billing.ts", STRIPE_CALL);
    dir.write("app/.client/pay.ts", STRIPE_CALL);
    dir.write(
        "web/Checkout.vue",
        &format!("<script setup lang=\"ts\">\n{STRIPE_CALL}</script>\n"),
    );
    dir.write("web/Plain.vue", "<template><p>hi</p></template>\n");
    let report = scan_repo(dir.path(), &ScanOptions::default(), &NullSink);
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(
        reasons(&report),
        [
            (".github", SkipReason::HiddenDirectory),
            ("bower_components", SkipReason::ExcludedDirectory),
            ("env", SkipReason::ExcludedDirectory),
            ("ios/Pods", SkipReason::ExcludedDirectory),
            ("lib/site-packages", SkipReason::ExcludedDirectory),
            ("src/.eslintrc.js", SkipReason::HiddenFile),
            ("src/__tests__/pay.ts", SkipReason::Test),
            ("src/generated/api.ts", SkipReason::Generated),
            ("third_party", SkipReason::ExcludedDirectory),
            ("web/Checkout.vue", SkipReason::Unsupported),
        ]
    );
    assert_eq!(report.files_skipped, 4);
    assert_eq!(
        files_with_usages(&report),
        [
            "app/.client/pay.ts",
            "app/.server/billing.ts",
            "src/billing_core.ts",
            "src/late_marker.ts"
        ]
    );
    assert!(
        report
            .skipped
            .iter()
            .filter(|s| !s.reason.is_policy())
            .map(|s| s.path.as_str())
            .eq(["src/generated/api.ts", "web/Checkout.vue"])
    );
}

#[test]
fn non_utf8_files_are_decoded_lossily() {
    let dir = TempDir::new("latin1");
    let mut bytes = b"# -*- coding: latin-1 -*-\n# Copyright \xa9 2019 Acme\n".to_vec();
    bytes.extend_from_slice(
        b"import stripe\n\n\ndef legacy(i):\n    pi = stripe.PaymentIntent.retrieve(i)\n    return pi.charges\n",
    );
    std::fs::write(dir.path().join("latin1.py"), bytes).expect("write");
    let report = scan_repo(dir.path(), &ScanOptions::default(), &NullSink);
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert_eq!(report.lossy, ["latin1.py"]);
    let call = report
        .usages
        .iter()
        .find(|u| u.kind == UsageKind::Call)
        .expect("the call is found");
    assert_eq!(call.sdk_path, "PaymentIntent.retrieve");
    assert_eq!(call.span.start.line, 6);
    assert_eq!(call.response_fields[0].path.to_string(), "$.charges");
}

/// A module that constructs the client, a barrel that re-exports it and a
/// route that calls it: neither the barrel nor the route names the vendor.
#[test]
fn imports_resolve_through_files_that_never_name_the_vendor() {
    let dir = TempDir::new("silent");
    dir.write(
        "web/lib/gateway.ts",
        "import Stripe from 'stripe';\nexport const gateway = new Stripe(process.env.KEY!);\n",
    );
    dir.write(
        "web/lib/clients/index.ts",
        "export { gateway as billingClient } from '../gateway';\n",
    );
    dir.write(
        "web/app/api/refunds/route.ts",
        "import { billingClient } from '@/lib/clients';\n\nexport async function POST(id: string) {\n  const refund = await billingClient.refunds.create({ charge: id });\n  return refund.status;\n}\n",
    );
    let report = scan_repo(dir.path(), &ScanOptions::default(), &NullSink);
    let call = report
        .usages
        .iter()
        .find(|u| u.span.file == "web/app/api/refunds/route.ts")
        .expect("the route's call resolves");
    assert_eq!(call.sdk_path, "refunds.create");
    assert_eq!(
        call.operation.as_ref().map(ToString::to_string).as_deref(),
        Some("POST /v1/refunds")
    );
    assert!(report.name_only.is_empty(), "{:?}", report.name_only);
    assert_eq!(report.files_parsed, 3);
}

/// A route that lists more local imports than one file may: its real
/// import, the first, still resolves, and the file is listed as analysed
/// in part.
#[test]
fn files_with_too_many_imports_keep_their_first_ones() {
    let dir = TempDir::new("many-imports");
    dir.write(
        "web/lib/gateway.ts",
        "import Stripe from 'stripe';\nexport const gateway = new Stripe(process.env.KEY!);\n",
    );
    let mut route = "import { gateway } from '../lib/gateway';\n\n\
                     export const refund = (id: string) => gateway.refunds.create({ charge: id });\n"
        .to_owned();
    // Quoted paths count wherever they are, a comment included.
    route.push_str("/*\n");
    for i in 0..5000 {
        let _ = writeln!(route, "'./m{i}'");
    }
    route.push_str("*/\n");
    dir.write("web/app/route.ts", &route);
    let report = scan_repo(dir.path(), &ScanOptions::default(), &NullSink);
    assert!(
        report
            .usages
            .iter()
            .any(|u| u.span.file == "web/app/route.ts" && u.sdk_path == "refunds.create"),
        "{:?}",
        report.usages
    );
    assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
    assert_eq!(report.skipped[0].path, "web/app/route.ts");
    assert!(matches!(
        report.skipped[0].reason,
        SkipReason::Partial { .. }
    ));
}

/// A file whose reads meet so many changes that their impacts pass the
/// per-file limit (400 enum values added to a field read at 300 places,
/// 120,000 pairs) is listed as analysed in part, and keeps findings.
#[test]
fn files_past_the_impact_limit_are_listed() {
    use gitgo_core::{
        ApiLocation, ChangeKind, ContractPart, FieldPath, FieldSegment, SemanticChange, Severity,
        SpecDiff, Surface,
    };
    let mut src = "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n\n\
                   export async function f(id: string) {\n  \
                   const c = await stripe.customers.retrieve(id);\n"
        .to_owned();
    src.push_str(&"  c.status;\n".repeat(300));
    src.push_str("}\n");
    let dir = TempDir::new("impacts");
    dir.write("src/reads.ts", &src);
    let plain = scan_repo(dir.path(), &ScanOptions::default(), &NullSink);
    let operation = plain
        .usages
        .iter()
        .find_map(|u| u.operation.clone())
        .expect("the retrieve resolves");
    let status = FieldPath::root().child(FieldSegment::Property("status".to_owned()));
    let diff = SpecDiff {
        title: None,
        from_version: "1".to_owned(),
        to_version: "2".to_owned(),
        changes: (0..400)
            .map(|i| SemanticChange {
                severity: Severity::Risky,
                direction: None,
                kind: ChangeKind::EnumValueAdded {
                    value: serde_json::Value::String(format!("v{i}")),
                },
                location: ApiLocation {
                    surface: Surface::Operation {
                        method: operation.method,
                        path: operation.path.clone(),
                        operation_id: None,
                    },
                    part: ContractPart::Response {
                        status: "200".to_owned(),
                        media_type: None,
                    },
                    field_path: status.clone(),
                    schema: Some("customer".to_owned()),
                },
                message: format!("enum value \"v{i}\" was added to $.status in response 200"),
            })
            .collect(),
    };
    let options = ScanOptions {
        diff: Some(diff),
        ..ScanOptions::default()
    };
    let report = scan_repo(dir.path(), &options, &NullSink);
    assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
    assert_eq!(report.skipped[0].path, "src/reads.ts");
    assert!(matches!(
        report.skipped[0].reason,
        SkipReason::Partial { .. }
    ));
    assert_ne!(report.impacts.len(), 0);
}

/// A `.vue` file over the size limit is not read in full, whatever it
/// holds: it is listed as too large, as any source file would be.
#[test]
fn embedded_code_honours_the_size_limit() {
    let dir = TempDir::new("embedded-size");
    let big = format!(
        "<script>\nimport Stripe from 'stripe';\n{}</script>\n",
        "// padding\n".repeat(400)
    );
    dir.write("web/Big.vue", &big);
    dir.write(
        "web/Small.vue",
        "<script>import Stripe from 'stripe';</script>\n",
    );
    let options = ScanOptions {
        max_file_bytes: 1024,
        ..ScanOptions::default()
    };
    let report = scan_repo(dir.path(), &options, &NullSink);
    assert_eq!(
        report.skipped,
        [
            SkippedFile {
                path: "web/Big.vue".to_owned(),
                reason: SkipReason::TooLarge {
                    bytes: big.len() as u64,
                    limit: 1024
                },
            },
            SkippedFile {
                path: "web/Small.vue".to_owned(),
                reason: SkipReason::Unsupported,
            },
        ]
    );
}

/// A client re-exported through more modules than any fixed depth, with an
/// import cycle on the way, resolves the same for every importer.
#[test]
fn long_chains_and_cycles_resolve_for_every_importer() {
    let dir = TempDir::new("chain");
    dir.write(
        "src/lib/client.ts",
        "import Stripe from 'stripe';\nexport const pay = new Stripe(process.env.K!);\n",
    );
    dir.write("src/lib/index.ts", "export * from './client';\n");
    dir.write(
        "src/c9.ts",
        "import { pay } from './lib';\nimport { x as back } from './c0';\nexport const x = pay;\nexport const loop = back;\n",
    );
    for i in 0..9 {
        dir.write(
            &format!("src/c{i}.ts"),
            &format!(
                "import {{ x as p }} from './c{}';\nexport const x = p;\n",
                i + 1
            ),
        );
    }
    dir.write(
        "src/a_entry.ts",
        "import { x } from './c0';\nexport const f = (id: string) => x.paymentIntents.retrieve(id);\n",
    );
    dir.write(
        "src/z_use.ts",
        "import { pay } from './lib';\nexport const g = (id: string) => pay.paymentIntents.retrieve(id);\n",
    );
    let report = scan_repo(dir.path(), &ScanOptions::default(), &NullSink);
    let calls: Vec<&str> = report
        .usages
        .iter()
        .filter(|u| u.kind == UsageKind::Call)
        .map(|u| u.span.file.as_str())
        .collect();
    assert_eq!(calls, ["src/a_entry.ts", "src/z_use.ts"]);
}

fn without_time(mut report: ScanReport) -> ScanReport {
    report.elapsed_ms = 0;
    report
}

/// The report is identical across runs and thread counts.
#[test]
fn results_do_not_depend_on_threads() {
    let corpus = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/corpus"
    ));
    let scan = || without_time(scan_repo(corpus, &ScanOptions::default(), &NullSink));
    let first = scan();
    assert_ne!(first.usages, []);
    for _ in 0..5 {
        assert_eq!(scan(), first);
    }
    for threads in [1, 2, 8] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .expect("thread pool");
        assert_eq!(pool.install(scan), first, "{threads} threads");
    }
}

/// Links are never followed: a linked file or directory that points outside
/// the root is reported and nothing behind it is read, also not through an
/// import.
#[cfg(unix)]
#[test]
fn links_out_of_the_root_are_never_read() {
    let outside = TempDir::new("outside");
    outside.write(
        "secret.ts",
        "import Stripe from 'stripe';\nexport const pay = new Stripe('k');\nexport const o = (id: string) => pay.paymentIntents.retrieve(id);\n",
    );
    let dir = TempDir::new("links");
    dir.write("src/inside.ts", STRIPE_CALL);
    std::os::unix::fs::symlink(
        outside.path().join("secret.ts"),
        dir.path().join("src/linked.ts"),
    )
    .expect("file link");
    std::os::unix::fs::symlink(outside.path(), dir.path().join("src/ext")).expect("dir link");
    std::os::unix::fs::symlink(
        dir.path().join("src/inside.ts"),
        dir.path().join("src/alias.ts"),
    )
    .expect("inner link");
    dir.write(
        "src/vialink.ts",
        "// stripe\nimport { pay } from './ext/secret';\nexport const g = (id: string) => pay.paymentIntents.retrieve(id);\n",
    );
    let report = scan_repo(dir.path(), &ScanOptions::default(), &NullSink);
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(
        report.skipped,
        [
            SkippedFile {
                path: "src/alias.ts".into(),
                reason: SkipReason::Symlink
            },
            SkippedFile {
                path: "src/ext".into(),
                reason: SkipReason::OutsideRoot
            },
            SkippedFile {
                path: "src/linked.ts".into(),
                reason: SkipReason::OutsideRoot
            },
        ]
    );
    assert_eq!(files_with_usages(&report), ["src/inside.ts"]);
    assert!(report.name_only.is_empty(), "{:?}", report.name_only);
}

#[test]
fn a_single_file_root_is_scanned_by_name() {
    let dir = TempDir::new("single");
    dir.write("pay.ts", STRIPE_CALL);
    let report = scan_repo(
        &dir.path().join("pay.ts"),
        &ScanOptions::default(),
        &VecSink::new(),
    );
    assert_eq!(report.files_scanned, 1);
    assert!(report.usages.iter().all(|u| u.span.file == "pay.ts"));
    assert_eq!(report.usages.len(), 2);
}

/// Cancels the scan at its first analysed file, counting them.
struct CancelAtFirstFile {
    cancel: ScanCancel,
    scanned: AtomicUsize,
}

impl EventSink for CancelAtFirstFile {
    fn emit(&self, event: Event) {
        if matches!(event, Event::FileScanned { .. }) {
            self.scanned.fetch_add(1, Ordering::SeqCst);
            self.cancel.cancel();
        }
    }
}

#[test]
fn a_cancelled_scan_stops_at_the_next_file() {
    const FILES: usize = 2000;
    let dir = TempDir::new("cancel");
    for i in 0..FILES {
        dir.write(&format!("src/pay{i}.ts"), STRIPE_CALL);
    }
    let cancelled = || {
        vec![FileError {
            path: String::new(),
            message: SCAN_CANCELLED.to_owned(),
        }]
    };

    // Never cancelled: every file, no error.
    let full = scan_repo(dir.path(), &ScanOptions::default(), &NullSink);
    assert!(full.errors.is_empty(), "{:?}", full.errors);
    assert_eq!(full.files_parsed, FILES as u64);
    assert_eq!(full.usages.len(), 2 * FILES);

    // Cancelled mid-detection: the files in flight finish, the rest are
    // never parsed, and the report says why it is short.
    let cancel = ScanCancel::new();
    let sink = CancelAtFirstFile {
        cancel: cancel.clone(),
        scanned: AtomicUsize::new(0),
    };
    let options = ScanOptions {
        cancel,
        ..ScanOptions::default()
    };
    let report = scan_repo(dir.path(), &options, &sink);
    let scanned = sink.scanned.load(Ordering::SeqCst);
    assert!(
        scanned < FILES / 4,
        "{scanned} of {FILES} files analysed after cancel"
    );
    assert_eq!(report.errors, cancelled());
    assert!(report.usages.is_empty(), "{:?}", report.usages);

    // Cancelled before it starts: nothing is read.
    let cancel = ScanCancel::new();
    cancel.cancel();
    let options = ScanOptions {
        cancel,
        ..ScanOptions::default()
    };
    let sink = VecSink::new();
    let report = scan_repo(dir.path(), &options, &sink);
    assert_eq!(report.files_scanned, 0);
    assert_eq!(report.errors, cancelled());
    assert!(
        !sink
            .take()
            .iter()
            .any(|e| matches!(e, Event::FileScanned { .. }))
    );
}

/// A handler that gets its client from a local wrapper finds the same
/// webhook usages whether it imports the wrapper or `require`s it.
#[test]
fn commonjs_wrapper_binds_stripe_like_an_import() {
    let fixture = include_str!("fixtures/ts/webhooks.ts");
    let (_, handler) = fixture
        .split_once("\n\nexport")
        .expect("handler after the client");
    let lib = "const Stripe = require('stripe');\nmodule.exports = new Stripe(process.env.KEY);\n";
    let dir = TempDir::new("cjs-wrapper");
    // Headers of the same length, so spans line up.
    for (sub, header) in [
        ("es", "import stripe from './lib/stripe';     "),
        ("cjs", "const stripe = require('./lib/stripe');"),
    ] {
        dir.write(&format!("{sub}/lib/stripe.ts"), lib);
        dir.write(
            &format!("{sub}/handler.ts"),
            &format!("{header}\n\nexport{handler}"),
        );
    }
    let report = scan_repo(dir.path(), &ScanOptions::default(), &NullSink);
    let handlers = |sub: &str| {
        let usages: Vec<_> = report
            .usages
            .iter()
            .filter(|u| u.span.file == format!("{sub}/handler.ts"))
            .collect();
        serde_json::to_string_pretty(&usages)
            .expect("usages serialize")
            .replace("cjs/", "es/")
    };
    let webhooks = report
        .usages
        .iter()
        .filter(|u| u.span.file == "es/handler.ts" && u.kind == UsageKind::WebhookHandler)
        .count();
    assert!(webhooks >= 3, "{:#?}", report.usages);
    assert_eq!(handlers("cjs"), handlers("es"));
}

/// A file whose spreads ask for more steps than the budget is analysed in
/// part: its usages are kept and it is listed with the reason.
#[test]
fn partly_analysed_files_are_listed() {
    let mut src = "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n\
                   const o0 = { a: 1 };\n"
        .to_owned();
    for i in 1..13 {
        let spreads = vec![format!("...o{}", i - 1); 10].join(", ");
        let _ = writeln!(src, "const o{i} = {{ {spreads} }};");
    }
    src.push_str("stripe.customers.create(o12);\n");
    let dir = TempDir::new("partial");
    dir.write("src/spreads.ts", &src);
    dir.write("src/pay.ts", STRIPE_CALL);
    let report = scan_repo(dir.path(), &ScanOptions::default(), &NullSink);
    assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
    assert_eq!(report.skipped[0].path, "src/spreads.ts");
    assert!(matches!(
        report.skipped[0].reason,
        SkipReason::Partial { .. }
    ));
    assert!(
        report
            .usages
            .iter()
            .any(|u| u.span.file == "src/spreads.ts" && u.sdk_path == "customers.create")
    );
    assert!(
        report
            .usages
            .iter()
            .any(|u| u.span.file == "src/pay.ts" && u.sdk_path == "customers.list")
    );
}

/// Python modules of the repository bound whole: `import billing` reaches
/// the client it holds, and `from app import billing` binds Stripe for the
/// file's webhook checks, as importing the client by name does.
#[test]
fn python_module_imports_reach_the_client() {
    let client = "import stripe\n\nclient = stripe.StripeClient('sk')\n";
    let dir = TempDir::new("py-modules");
    dir.write("billing.py", client);
    dir.write("app/__init__.py", "");
    dir.write("app/billing.py", client);
    dir.write(
        "jobs/calls.py",
        "import billing\n\n\ndef make():\n    return billing.client.customers.create(name='x')\n",
    );
    dir.write(
        "web/hooks.py",
        "from app import billing\n\n\ndef handle(payload, sig):\n    \
         event = billing.client.construct_event(payload, sig, 'whsec')\n    \
         if event.type == 'invoice.paid':\n        return 1\n",
    );
    let report = scan_repo(dir.path(), &ScanOptions::default(), &NullSink);
    let found = |file: &str, kind: UsageKind| -> Vec<String> {
        report
            .usages
            .iter()
            .filter(|u| u.span.file == file && u.kind == kind)
            .map(|u| u.sdk_path.clone())
            .collect()
    };
    let calls = found("jobs/calls.py", UsageKind::Call);
    assert!(calls.iter().any(|p| p == "customers.create"), "{calls:?}");
    let hooks = found("web/hooks.py", UsageKind::WebhookHandler);
    assert!(hooks.iter().any(|p| p == "invoice.paid"), "{hooks:?}");
}
