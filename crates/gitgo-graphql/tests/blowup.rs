//! Inputs whose cost grew much faster than their size:
//!
//! * one field selected thousands of times in a document. Every impact
//!   carried a copy of its usage with every use in it, so memory grew with
//!   the square of the uses.
//! * a list variable given thousands of items. Each item scanned every use
//!   of the usage for the ones inside it, so time grew with the square of
//!   the items.
//!
//! Each match must keep its findings, copy a bounded number of field uses
//! into them, and finish within a time bound.

use std::time::{Duration, Instant};

use gitgo_core::{
    ApiUsage, ByteRange, FieldSegment, FieldUse, Impact, Language, Point, Span, UsageKind,
};
use gitgo_graphql::{
    DiffOptions, MAX_FILE_IMPACTS, MAX_SCAN_IMPACTS, Schema, diff_schemas, document_uses,
    match_impacts, match_impacts_bounded, variable_root,
};

/// Loose enough for an unoptimised build on a busy machine.
const TIME_BOUND: Duration = if cfg!(debug_assertions) {
    Duration::from_secs(30)
} else {
    Duration::from_secs(5)
};

/// The most field uses an impact's copy of its usage may carry
/// (`MAX_FIELDS_PER_IMPACT_USAGE` in the matcher).
const COPIED_FIELDS_PER_IMPACT: usize = 64;

fn span(bytes: ByteRange) -> Span {
    Span {
        file: "app/orders.ts".into(),
        bytes,
        start: Point::default(),
        end: Point::default(),
    }
}

fn usage(len: usize, arguments: Vec<FieldUse>, response_fields: Vec<FieldUse>) -> ApiUsage {
    ApiUsage {
        vendor: "shopify".into(),
        kind: UsageKind::Call,
        language: Language::TypeScript,
        span: span(ByteRange { start: 0, end: len }),
        sdk_path: "admin.graphql".into(),
        operation: None,
        method: None,
        arguments,
        response_fields,
    }
}

/// The usage of a call sending `text`, its document's uses split by role.
fn document_usage(text: &str) -> ApiUsage {
    let (mut arguments, mut response_fields) = (Vec::new(), Vec::new());
    for u in document_uses(text).expect("document parses").uses {
        let field = FieldUse {
            path: u.path,
            span: span(u.range),
        };
        if u.role.is_response() {
            response_fields.push(field);
        } else {
            arguments.push(field);
        }
    }
    usage(text.len(), arguments, response_fields)
}

fn matched(old: &str, new: &str, usage: &ApiUsage) -> (Vec<Impact>, Duration) {
    let old = Schema::parse(old).expect("old schema parses");
    let diff = diff_schemas(
        &old,
        &Schema::parse(new).expect("new schema parses"),
        &DiffOptions::default(),
    );
    let started = Instant::now();
    let impacts = match_impacts(&old, &diff, std::slice::from_ref(usage));
    (impacts, started.elapsed())
}

/// Field uses copied into the impacts' usages.
fn copied(impacts: &[Impact]) -> usize {
    impacts
        .iter()
        .map(|i| i.usage.arguments.len() + i.usage.response_fields.len())
        .sum()
}

/// Every impact names its own use, keeps the rest of its usage, and carries
/// the usage's field lists only when they are short.
fn assert_copies(impacts: &[Impact], usage: &ApiUsage) {
    let whole = usage.arguments.len() + usage.response_fields.len() <= COPIED_FIELDS_PER_IMPACT;
    for impact in impacts {
        assert!(impact.field.is_some());
        let copy = &impact.usage;
        assert_eq!(
            (&copy.vendor, copy.kind, copy.language, &copy.span),
            (&usage.vendor, usage.kind, usage.language, &usage.span)
        );
        assert_eq!(
            (&copy.sdk_path, &copy.operation, copy.method),
            (&usage.sdk_path, &usage.operation, usage.method)
        );
        if whole {
            assert_eq!(copy, usage);
        } else {
            assert!(copy.arguments.is_empty() && copy.response_fields.is_empty());
        }
    }
    assert!(
        copied(impacts) <= COPIED_FIELDS_PER_IMPACT * impacts.len(),
        "{} field uses copied into {} impacts",
        copied(impacts),
        impacts.len()
    );
}

/// `orders { legacyNote }` selected `reads` times; `Order.legacyNote` is
/// removed, so each selection is a finding.
#[test]
fn one_field_selected_thousands_of_times_stays_linear() {
    const OLD: &str = "type Query { orders: [Order!]! } type Order { id: ID! legacyNote: String }";
    const NEW: &str = "type Query { orders: [Order!]! } type Order { id: ID! }";
    for reads in [10, 2_000] {
        let text = format!("query {{ orders {{ {} }} }}", "legacyNote ".repeat(reads));
        let usage = document_usage(&text);
        assert!(usage.response_fields.len() > reads);
        let (impacts, elapsed) = matched(OLD, NEW, &usage);
        println!(
            "{reads} reads: {} ms, {} impacts, {} field uses copied into them",
            elapsed.as_millis(),
            impacts.len(),
            copied(&impacts)
        );
        assert_eq!(impacts.len(), reads);
        assert!(copied(&impacts) < 1_000_000, "{}", copied(&impacts));
        assert_copies(&impacts, &usage);
        assert!(elapsed < TIME_BOUND, "{reads} reads took {elapsed:?}");
    }
}

/// `$parts: [Part!]!` given `items` objects `{ title }`; `Part.sku` is new
/// and required, so each item is a finding.
#[test]
fn a_list_variable_with_thousands_of_items_stays_linear() {
    const OLD: &str = "type Query { a: Int } type Mutation { m(parts: [Part!]!): Int } \
                       input Part { title: String }";
    const NEW: &str = "type Query { a: Int } type Mutation { m(parts: [Part!]!): Int } \
                       input Part { title: String sku: String! }";
    let item = variable_root("Part").child(FieldSegment::Items);
    let title = item.child(FieldSegment::Property("title".into()));
    for items in [10, 2_000, 20_000] {
        let mut arguments = Vec::with_capacity(2 * items);
        for i in 0..items {
            let at = 10 * i;
            arguments.push(FieldUse {
                path: item.clone(),
                span: span(ByteRange {
                    start: at,
                    end: at + 9,
                }),
            });
            arguments.push(FieldUse {
                path: title.clone(),
                span: span(ByteRange {
                    start: at + 2,
                    end: at + 7,
                }),
            });
        }
        let usage = usage(10 * items, arguments, Vec::new());
        let (impacts, elapsed) = matched(OLD, NEW, &usage);
        println!(
            "{items} items: {} ms, {} impacts, {} field uses copied into them",
            elapsed.as_millis(),
            impacts.len(),
            copied(&impacts)
        );
        assert_eq!(impacts.len(), items);
        assert!(
            impacts
                .iter()
                .all(|i| i.change.message == "new required input field `Part.sku: String!`")
        );
        assert_copies(&impacts, &usage);
        assert!(elapsed < TIME_BOUND, "{items} items took {elapsed:?}");
    }
}

/// `orders { status }` selected `reads` times while `Status` gains `added`
/// values: each selection may meet each new value, `reads * added` impacts.
fn status_fan_out(reads: usize, added: usize) -> (String, String, ApiUsage) {
    let old = "type Query { orders: [Order] } type Order { status: Status } enum Status { A }";
    let values: Vec<String> = (0..added).map(|i| format!("V{i}")).collect();
    let new = format!(
        "type Query {{ orders: [Order] }} type Order {{ status: Status }} enum Status {{ A {} }}",
        values.join(" ")
    );
    let text = format!(
        "query {{ orders {{ {} }} }}",
        vec!["status"; reads].join(" ")
    );
    (old.to_owned(), new, document_usage(&text))
}

#[test]
fn impacts_of_one_file_are_capped() {
    // 200 selections times 200 new values: 40,000 impacts from a 1.5 KB
    // document, and a few more of either make millions.
    let (old, new, usage) = status_fan_out(200, 200);
    let old = Schema::parse(&old).unwrap();
    let diff = diff_schemas(&old, &Schema::parse(&new).unwrap(), &DiffOptions::default());
    let started = Instant::now();
    let matched = match_impacts_bounded(&old, &diff, std::slice::from_ref(&usage));
    let elapsed = started.elapsed();
    assert_eq!(matched.impacts.len(), MAX_FILE_IMPACTS);
    assert_eq!(matched.capped_files, ["app/orders.ts"]);
    assert!(!matched.scan_capped && !matched.is_complete());
    assert!(elapsed < TIME_BOUND, "took {elapsed:?}");

    // Twenty such files pass the cap on the whole call too.
    let usages: Vec<ApiUsage> = (0..20)
        .map(|i| {
            let mut usage = usage.clone();
            usage.span.file = format!("app/orders{i:02}.ts");
            for field in usage.response_fields.iter_mut().chain(&mut usage.arguments) {
                field.span.file.clone_from(&usage.span.file);
            }
            usage
        })
        .collect();
    let matched = match_impacts_bounded(&old, &diff, &usages);
    assert_eq!(matched.impacts.len(), MAX_SCAN_IMPACTS);
    assert!(matched.scan_capped && !matched.is_complete());
    // Each file stopped at its own cap, which the call's cap is ten of.
    assert_eq!(
        matched.capped_files.len(),
        MAX_SCAN_IMPACTS / MAX_FILE_IMPACTS
    );

    // Under both caps nothing is cut, and the result is what the unbounded
    // match returns.
    let (old, new, usage) = status_fan_out(40, 40);
    let old = Schema::parse(&old).unwrap();
    let diff = diff_schemas(&old, &Schema::parse(&new).unwrap(), &DiffOptions::default());
    let matched = match_impacts_bounded(&old, &diff, std::slice::from_ref(&usage));
    assert!(matched.is_complete());
    assert_eq!(matched.impacts.len(), 1_600);
    assert_eq!(
        matched.impacts,
        match_impacts(&old, &diff, std::slice::from_ref(&usage))
    );
}
