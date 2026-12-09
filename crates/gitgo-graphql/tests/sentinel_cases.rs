//! Cases ported from the GraphQL engine the `GitGo` sentinel carried before
//! `gitgo-graphql` replaced it (`src/graphql.rs`, `src/graphql/*.rs` and
//! `tests/graphql.rs` there). Each test names the case it comes from. Cases
//! that only exercised sentinel plumbing (HTTP polling, conditional GET, the
//! store, worker dispatch) are not here; the parts of mixed cases that pin
//! engine behaviour are.
//!
//! Where the two engines model a change differently, these tests assert what
//! a user upgrading an API version needs:
//!
//! * Addressing: every change sits on `POST /graphql` with its owning type as
//!   `schema` and `operation_id`, and the field path `$.field` or
//!   `$.field.argument`. [`coordinate`] rebuilds the sentinel's schema
//!   coordinate (`Order.lineItems(first:)`) from that, so the old tables still
//!   read the same.
//! * Rule ids follow `gitgo-graphql`'s naming (property kinds for arguments,
//!   `response-`/`request-` scopes on enum values and union members) where it
//!   means the same thing as the sentinel's.
//! * A deprecation is `Risky`, not `Info`: `gitgo_core::Severity::Risky` lists
//!   deprecations, the `OpenAPI` engine scores them `Risky`, and the fixtures
//!   show why (`Order.totalPrice`, deprecated in 2025-07, is gone in 2025-10).
//! * A nullable input that becomes non-null keeps working when left out if it
//!   has a default, but explicit `null` that was valid is now rejected: it is
//!   `request-became-non-nullable` and breaking, not "became required".
//! * A new object implementing an existing interface is a risky change to the
//!   interface (`gitgo-graphql` reports it; the sentinel did not).
//! * Built-in scalars are part of the model but not of the printed SDL.

use std::collections::BTreeMap;

use gitgo_graphql::gitgo_core::{
    ChangeKind, ContractPart, FieldSegment, SemanticChange, Severity, SpecDiff,
};
use gitgo_graphql::{
    DiffOptions, GraphqlError, INTROSPECTION_QUERY, LEGACY_INTROSPECTION_QUERY, Schema, TypeKind,
    diff_schemas,
};
use pretty_assertions::{assert_eq, assert_ne};
use serde_json::{Value, json};

const OLD: &str = include_str!("fixtures/sentinel/admin-2025-07.graphql");
const NEW: &str = include_str!("fixtures/sentinel/admin-2025-10.graphql");

fn parse(text: &str) -> Schema {
    Schema::parse(text).unwrap_or_else(|e| panic!("{e}"))
}

fn diff(old: &Schema, new: &Schema) -> SpecDiff {
    diff_schemas(old, new, &DiffOptions::default())
}

/// The schema coordinate a change is about, as the sentinel engine wrote it:
/// `Type`, `Type.field`, `Type.field(argument:)` or `Enum.VALUE`.
fn coordinate(change: &SemanticChange) -> String {
    let owner = change.location.schema.as_deref().unwrap_or("?");
    let path: Vec<&str> = change
        .location
        .field_path
        .segments()
        .iter()
        .map(|segment| match segment {
            FieldSegment::Property(name) => name.as_str(),
            other => panic!("unexpected segment {other:?} in {change:?}"),
        })
        .collect();
    match (&change.kind, path.as_slice()) {
        (ChangeKind::EnumValueAdded { value } | ChangeKind::EnumValueRemoved { value }, []) => {
            format!("{owner}.{}", value.as_str().unwrap_or("?"))
        }
        (_, []) => owner.to_owned(),
        (_, [member]) => format!("{owner}.{member}"),
        (_, [field, argument]) => format!("{owner}.{field}({argument}:)"),
        (_, _) => panic!("unexpected field path in {change:?}"),
    }
}

/// `(coordinate, rule id, severity)` for every change, sorted.
fn table(diff: &SpecDiff) -> Vec<(String, String, Severity)> {
    let mut rows: Vec<_> = diff
        .changes
        .iter()
        .map(|c| (coordinate(c), c.rule_id(), c.severity))
        .collect();
    rows.sort();
    rows
}

fn rows(expected: &[(&str, &str, Severity)]) -> Vec<(String, String, Severity)> {
    let mut rows: Vec<_> = expected
        .iter()
        .map(|(c, r, s)| ((*c).to_owned(), (*r).to_owned(), *s))
        .collect();
    rows.sort();
    rows
}

/// The highest severity reported at each coordinate.
fn worst(diff: &SpecDiff) -> BTreeMap<String, Severity> {
    let mut out = BTreeMap::new();
    for change in &diff.changes {
        let entry = out.entry(coordinate(change)).or_insert(change.severity);
        *entry = (*entry).max(change.severity);
    }
    out
}

fn severities(expected: &[(&str, Severity)]) -> BTreeMap<String, Severity> {
    expected
        .iter()
        .map(|(c, s)| ((*c).to_owned(), *s))
        .collect()
}

/// Failed checks of one case, collected so a run reports all of them.
#[derive(Debug, Default)]
struct Checks(Vec<String>);

impl Checks {
    fn check(&mut self, ok: bool, what: String) {
        if !ok {
            self.0.push(what);
        }
    }

    fn finish(self) {
        assert!(
            self.0.is_empty(),
            "{} check(s) failed:\n- {}",
            self.0.len(),
            self.0.join("\n- ")
        );
    }
}

// ---- SDL parsing (sentinel `src/graphql/sdl.rs`) ---------------------------

/// `sdl.rs` `strings_and_escapes`, read through `@deprecated(reason:)`.
#[test]
fn strings_and_escapes() {
    let schema = parse(concat!(
        "type Query {\n",
        r#"  a: Int @deprecated(reason: "a\"b\\c\/\n")"#,
        "\n",
        r#"  b: Int @deprecated(reason: "é\u{1F600}")"#,
        "\n",
        "  c: Int @deprecated(reason: \"😀\")\n",
        "  d: Int @deprecated(reason: \"\"\"\n    Hello,\n      World!\n\n    Yours \\\"\"\" truly\n  \"\"\")\n",
        "}\n",
    ));
    let reason = |field: &str| {
        schema
            .field("Query", field)
            .and_then(|f| f.deprecated.clone())
    };
    assert_eq!(reason("a").as_deref(), Some("a\"b\\c/\n"));
    assert_eq!(reason("b").as_deref(), Some("é😀"));
    assert_eq!(reason("c").as_deref(), Some("😀"));
    assert_eq!(
        reason("d").as_deref(),
        Some("Hello,\n  World!\n\nYours \"\"\" truly")
    );
    for bad in [r#""\uD83D""#, r#""\q""#] {
        let sdl = format!("type Query {{ a: Int @deprecated(reason: {bad}) }}");
        assert!(Schema::parse(&sdl).is_err(), "{sdl}");
    }
}

/// `sdl.rs` `literals_print_canonically`, read through argument defaults.
#[test]
fn default_literals_are_canonical() {
    let sdl = |ty: &str, default: &str| {
        format!(
            "type Query {{ f(x: {ty} = {default}): Int }}\n\
             input In {{ a: String b: [Float] c: Key }}\nenum Key {{ ASC }}"
        )
    };
    let default_of = |text: &str| -> Result<Option<String>, GraphqlError> {
        let schema = Schema::parse(text)?;
        Ok(schema
            .field("Query", "f")
            .and_then(|f| f.args.get("x"))
            .and_then(|x| x.default.clone()))
    };
    let mut checks = Checks::default();

    // Input object fields are unordered (GraphQL spec, Input Object Values):
    // writing them in another order is not a change, so it must not move the
    // canonical SDL, its hash or the diff.
    let written = sdl("In", r#"{ b: [1, 2.5e3], a: "x\"y" , c: ASC }"#);
    let sorted = sdl("In", r#"{a: "x\"y", b: [1, 2.5e3], c: ASC}"#);
    let (written_default, sorted_default) = (default_of(&written), default_of(&sorted));
    let (written, sorted) = (parse(&written), parse(&sorted));
    checks.check(
        written.to_sdl() == sorted.to_sdl(),
        format!(
            "reordered input object default prints differently: {written_default:?} vs {sorted_default:?}"
        ),
    );
    let changes = diff(&written, &sorted);
    checks.check(
        changes.changes.is_empty(),
        format!(
            "reordered input object default is reported as a change: {:?}",
            table(&changes)
        ),
    );

    // The first line of a block string keeps its indentation.
    let block = default_of(&sdl("String", "\"\"\"  multi\n  line\"\"\""));
    checks.check(
        block == Ok(Some(r#""  multi\nline""#.to_owned())),
        format!("block string default: {block:?}"),
    );
    let null = default_of(&sdl("String", "null"));
    checks.check(
        null == Ok(Some("null".to_owned())),
        format!("null default: {null:?}"),
    );
    // `1 2` is not one literal. SDL refuses `= 1 2` by its grammar, so the
    // literal itself is read where it stands alone: an introspection
    // `defaultValue`. It must not be cut down to its first literal.
    let introspected = |default: &str| {
        json!({"data": {"__schema": {"queryType": {"name": "Query"}, "types": [
            {"kind": "OBJECT", "name": "Query", "fields": [
                {"name": "f", "type": {"kind": "SCALAR", "name": "Int"}, "args": [
                    {"name": "x", "type": {"kind": "SCALAR", "name": "Int"}, "defaultValue": default}]}]}]}}})
        .to_string()
    };
    let two = default_of(&introspected("1 2"));
    checks.check(
        !matches!(&two, Ok(Some(d)) if d == "1"),
        format!("`1 2` read as the literal `1`: {two:?}"),
    );
    let variable = default_of(&sdl("Int", "$var"));
    checks.check(
        variable.is_err(),
        format!("a default value must be constant; `= $var` was accepted: {variable:?}"),
    );
    checks.finish();
}

/// `sdl.rs` `numbers_are_validated`.
#[test]
fn numbers_are_validated() {
    // Inside a list, where `0 07` or `12 abc` would also parse, so only the
    // number rules can refuse them.
    for bad in ["007", "1.", "12abc"] {
        let sdl = format!("type A {{ f(x: [Int] = [{bad}]): Int }}");
        assert!(Schema::parse(&sdl).is_err(), "{sdl}");
    }
    assert!(Schema::parse("type A { f(x: Float = -1.5e-3): Int }").is_ok());
}

/// `sdl.rs` `errors_report_line_and_column`.
#[test]
fn errors_report_line_and_column() {
    assert_eq!(
        Schema::parse("type Order {\n  id: ID!\n  name String\n}"),
        Err(GraphqlError::Syntax {
            line: 3,
            column: 8,
            message: "expected `:`, found `String`".to_owned(),
        })
    );
}

/// `sdl.rs` `executable_documents_are_refused`.
#[test]
fn executable_documents_are_refused() {
    let mut checks = Checks::default();
    for query in ["{ shop { name } }", "query Q { shop { name } }"] {
        let result = Schema::parse(query);
        let refused_as_operation = result
            .as_ref()
            .is_err_and(|e| e.to_string().contains("operation"));
        checks.check(
            refused_as_operation,
            format!("`{query}` must be refused as an operation, not a schema; got {result:?}"),
        );
    }
    let empty = Schema::parse("  # only a comment\n");
    checks.check(
        empty.is_err(),
        format!(
            "a document without definitions must be refused, not read as a schema; got types {:?}",
            empty.as_ref().map(|s| s.types().keys().collect::<Vec<_>>())
        ),
    );
    checks.finish();
}

/// `sdl.rs` `deep_nesting_is_bounded`.
#[test]
fn deep_nesting_is_bounded() {
    let deep = format!("type A {{ f: {}Int{} }}", "[".repeat(500), "]".repeat(500));
    assert!(matches!(
        Schema::parse(&deep),
        Err(GraphqlError::Syntax { .. })
    ));
    let value = format!(
        "type A {{ f(x: Int = {}1{}): Int }}",
        "[".repeat(500),
        "]".repeat(500)
    );
    assert!(matches!(
        Schema::parse(&value),
        Err(GraphqlError::Syntax { .. })
    ));
}

/// `sdl.rs` `duplicate_and_conflicting_definitions`.
#[test]
fn duplicate_and_conflicting_definitions() {
    assert!(Schema::parse("type A { x: Int }\ntype A { y: Int }").is_err());
    assert!(Schema::parse("type A { x: Int x: Int }").is_err());
    assert!(Schema::parse("type A { x: Int }\nextend enum A { B }").is_err());
    let merged = parse("extend type A { y: Int }\ntype A { x: Int }");
    assert_eq!(merged.get("A").map(|a| a.fields.len()), Some(2));
}

// ---- introspection (sentinel `src/graphql/introspection.rs`) ---------------

/// `introspection.rs` `queries_share_the_type_ref_fragment`.
#[test]
fn introspection_query_reads_deprecated_arguments_without_descriptions() {
    const TYPE_REF: &str = "fragment TypeRef on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } } }";
    assert!(INTROSPECTION_QUERY.ends_with(TYPE_REF));
    assert!(INTROSPECTION_QUERY.contains("args(includeDeprecated: true)"));
    assert!(!INTROSPECTION_QUERY.contains("description"));
    assert!(LEGACY_INTROSPECTION_QUERY.ends_with(TYPE_REF));
    assert!(!LEGACY_INTROSPECTION_QUERY.contains("args(includeDeprecated"));
    assert!(!LEGACY_INTROSPECTION_QUERY.contains("description"));
}

/// `introspection.rs` `errors_without_data_are_reported`.
#[test]
fn introspection_errors_without_data_are_reported() {
    let mut checks = Checks::default();
    let refused = Schema::parse(r#"{"errors":[{"message":"introspection is disabled"}]}"#);
    checks.check(
        refused
            .as_ref()
            .is_err_and(|e| e.to_string().contains("introspection is disabled")),
        format!("the server's error message must reach the caller; got {refused:?}"),
    );
    let empty = Schema::from_introspection("{}");
    checks.check(empty.is_err(), format!("`{{}}` holds no schema: {empty:?}"));
    let broken = Schema::from_introspection("[1,2");
    checks.check(broken.is_err(), format!("`[1,2` is not JSON: {broken:?}"));
    checks.finish();
}

/// `introspection.rs` `wrappers_need_of_type`.
#[test]
fn introspection_wrappers_need_of_type() {
    let body = r#"{"data":{"__schema":{"queryType":{"name":"Q"},"types":[
        {"kind":"OBJECT","name":"Q","fields":[{"name":"x","args":[],"type":{"kind":"NON_NULL","name":null,"ofType":null}}]}
    ]}}}"#;
    assert!(Schema::parse(body).is_err());
}

// ---- compatibility rules (sentinel `src/graphql/diff.rs`) ------------------

/// `diff.rs` `output_rules`: what a reader of an output field can still read.
#[test]
fn output_rules() {
    let old = parse("type Query { t: T } type T { a: String b: String! c: [Int] d: [Int] e: Int }");
    let new =
        parse("type Query { t: T } type T { a: String! b: String c: [Int!]! d: Int e: Float }");
    assert_eq!(
        worst(&diff(&old, &new)),
        severities(&[
            // Non-null is a subtype of nullable for readers.
            ("T.a", Severity::Info),
            ("T.b", Severity::Breaking),
            ("T.c", Severity::Info),
            ("T.d", Severity::Breaking),
            ("T.e", Severity::Breaking),
        ])
    );
}

/// `diff.rs` `input_rules`: what a writer of an argument can still send.
#[test]
fn input_rules() {
    let old = parse("type Query { f(a: ID!, b: ID, c: [ID!]!, d: ID, e: ID): Int }");
    let new = parse("type Query { f(a: ID, b: ID!, c: [ID], d: [ID], e: String): Int }");
    assert_eq!(
        worst(&diff(&old, &new)),
        severities(&[
            // Accepting null is a widening for writers.
            ("Query.f(a:)", Severity::Info),
            ("Query.f(b:)", Severity::Breaking),
            ("Query.f(c:)", Severity::Info),
            // Variables are checked strictly, so `T` to `[T]` breaks too.
            ("Query.f(d:)", Severity::Breaking),
            ("Query.f(e:)", Severity::Breaking),
        ])
    );
}

// ---- body formats (sentinel `src/graphql.rs`) ------------------------------

/// `graphql.rs` `body_format_is_detected`.
#[test]
fn body_format_is_detected() {
    let mut checks = Checks::default();
    let sdl = Schema::parse_bytes(b"type Query { shop: String }");
    checks.check(sdl.is_ok(), format!("SDL: {sdl:?}"));
    // The sentinel named these "not a schema". A syntax error at the first
    // byte says the same; an executable document, by contrast, must be named
    // as one (`executable_documents_are_refused`).
    let html = Schema::parse_bytes(b"<!doctype html><html></html>");
    checks.check(
        matches!(
            html,
            Err(GraphqlError::Syntax {
                line: 1,
                column: 1,
                ..
            })
        ),
        format!("HTML must be refused at its first byte: {html:?}"),
    );
    let binary = Schema::parse_bytes(&[0xff, 0xfe]);
    checks.check(
        binary
            .as_ref()
            .is_err_and(|e| e.to_string().contains("UTF-8")),
        format!("non-UTF-8 must be refused as such: {binary:?}"),
    );
    let denied = Schema::parse_bytes(br#"{"errors":[{"message":"denied"}]}"#);
    checks.check(
        denied
            .as_ref()
            .is_err_and(|e| e.to_string().contains("denied")),
        format!("the server's error message must reach the caller; got {denied:?}"),
    );
    checks.finish();
}

// ---- sentinel `tests/graphql.rs` --------------------------------------------

#[test]
fn sdl_parses_into_the_client_contract() {
    let schema = parse(OLD);
    assert_eq!(schema.query_type(), Some("QueryRoot"));
    assert_eq!(schema.mutation_type(), Some("Mutation"));
    assert_eq!(schema.subscription_type(), None);
    let order = schema.get("Order").unwrap();
    assert_eq!(order.kind, TypeKind::Object);
    assert_eq!(
        order
            .interfaces
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["HasMetafields", "Node"]
    );
    assert_eq!(
        order.fields["totalPrice"].deprecated.as_deref(),
        Some("Use `totalPriceSet` instead.")
    );
    let line_items = &order.fields["lineItems"];
    assert_eq!(line_items.ty.to_string(), "LineItemConnection!");
    assert_eq!(line_items.args["reverse"].default.as_deref(), Some("false"));
    assert!(!line_items.args["first"].is_required());
    assert_eq!(
        schema.field("QueryRoot", "orders").unwrap().args["sortKey"]
            .default
            .as_deref(),
        Some("PROCESSED_AT")
    );
    assert_eq!(schema.get("MetafieldReference").unwrap().members.len(), 2);
    // Built-in scalars are in the model, but never printed.
    assert_eq!(schema.get("String").map(|t| t.kind), Some(TypeKind::Scalar));
    assert!(!schema.to_sdl().contains("scalar String"));
}

#[test]
fn canonical_sdl_round_trips_and_ignores_documentation() {
    let schema = parse(OLD);
    let sdl = schema.to_sdl();
    assert_eq!(parse(&sdl), schema);
    assert_eq!(parse(&sdl).to_sdl(), sdl);
    assert!(
        !sdl.contains("A monetary value"),
        "descriptions are dropped"
    );

    // Reordered definitions, edited descriptions, commas and comments: same contract.
    let edited = OLD
        .replace(
            "\"A monetary value with currency.\"",
            "\"Money, now described differently.\"",
        )
        .replace("  CAD\n  EUR\n  USD", "  USD, EUR # sorted later\n  CAD");
    assert_ne!(edited, OLD);
    assert_eq!(parse(&edited).to_sdl(), sdl);
}

#[test]
fn introspection_results_match_the_sdl() {
    let sdl = r#"
        schema { query: QueryRoot }
        type QueryRoot {
          shop: Shop!
          orders(first: Int = 10, query: String = "status:open", sortKey: OrderSortKeys): [Order!]!
        }
        type Shop { name: String! }
        type Order { id: ID! email: String @deprecated }
        enum OrderSortKeys { ID PROCESSED_AT @deprecated(reason: "Use CREATED_AT.") CREATED_AT }
        input OrderInput { id: ID! note: String = "" }
    "#;
    let named = |kind: &str, name: &str| json!({"kind": kind, "name": name, "ofType": null});
    let non_null = |inner: Value| json!({"kind": "NON_NULL", "name": null, "ofType": inner});
    let list = |inner: Value| json!({"kind": "LIST", "name": null, "ofType": inner});
    let input = |name: &str, ty: Value, default: Option<&str>| json!({"name": name, "type": ty, "defaultValue": default, "isDeprecated": false, "deprecationReason": null});
    let field = |name: &str, args: Vec<Value>, ty: Value, deprecated: Option<Option<&str>>| {
        json!({"name": name, "args": args, "type": ty,
            "isDeprecated": deprecated.is_some(), "deprecationReason": deprecated.flatten()})
    };
    let result = json!({"data": {"__schema": {
        "queryType": {"name": "QueryRoot"}, "mutationType": null, "subscriptionType": null,
        "types": [
            {"kind": "OBJECT", "name": "QueryRoot", "interfaces": [], "fields": [
                field("shop", vec![], non_null(named("OBJECT", "Shop")), None),
                field("orders", vec![
                    input("first", named("SCALAR", "Int"), Some("10")),
                    input("query", named("SCALAR", "String"), Some("\"status:open\"")),
                    input("sortKey", named("ENUM", "OrderSortKeys"), None),
                ], non_null(list(non_null(named("OBJECT", "Order")))), None),
            ]},
            {"kind": "OBJECT", "name": "Shop", "interfaces": [], "fields": [
                field("name", vec![], non_null(named("SCALAR", "String")), None)]},
            {"kind": "OBJECT", "name": "Order", "interfaces": [], "fields": [
                field("id", vec![], non_null(named("SCALAR", "ID")), None),
                field("email", vec![], named("SCALAR", "String"), Some(None))]},
            {"kind": "ENUM", "name": "OrderSortKeys", "enumValues": [
                {"name": "ID", "isDeprecated": false, "deprecationReason": null},
                {"name": "PROCESSED_AT", "isDeprecated": true, "deprecationReason": "Use CREATED_AT."},
                {"name": "CREATED_AT", "isDeprecated": false, "deprecationReason": null}]},
            {"kind": "INPUT_OBJECT", "name": "OrderInput", "inputFields": [
                input("id", non_null(named("SCALAR", "ID")), None),
                input("note", named("SCALAR", "String"), Some("\"\""))]},
            {"kind": "SCALAR", "name": "String"},
            {"kind": "SCALAR", "name": "Boolean"},
            {"kind": "OBJECT", "name": "__Schema", "fields": []},
        ]
    }}});
    let from_json = Schema::parse_bytes(&serde_json::to_vec(&result).unwrap()).unwrap();
    assert_eq!(from_json, parse(sdl));
    assert_eq!(from_json.to_sdl(), parse(sdl).to_sdl());
}

/// The sentinel's `subjects` (coordinates plus the URL's API version, for
/// detections) is plumbing and not ported; the table pins which coordinates
/// change at which severity.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one table row per expected change between the two fixtures"
)]
fn shopify_style_upgrade_is_classified() {
    let (old, new) = (parse(OLD), parse(NEW));
    let changes = diff(&old, &new);
    let at = |wanted: &str| {
        changes
            .changes
            .iter()
            .find(|c| coordinate(c) == wanted)
            .unwrap_or_else(|| panic!("no change at {wanted}: {:#?}", table(&changes)))
    };

    // A root field is addressed by its root type and its name; other changes
    // sit on the type that owns them.
    let order_close = at("Mutation.orderClose");
    assert_eq!(order_close.location.surface.to_string(), "POST /graphql");
    assert_eq!(
        order_close.location.surface.operation_id(),
        Some("Mutation")
    );
    assert_eq!(order_close.location.part, ContractPart::Operation);
    assert_eq!(order_close.location.field_path.to_string(), "$.orderClose");
    let total_price = at("Order.totalPrice");
    assert_eq!(total_price.location.field_path.to_string(), "$.totalPrice");
    assert_eq!(total_price.location.schema.as_deref(), Some("Order"));
    // Union and interface rows name the member that left or arrived.
    let variant = |wanted: &str| match &at(wanted).kind {
        ChangeKind::VariantAdded { variant } | ChangeKind::VariantRemoved { variant } => {
            variant.clone()
        }
        other => panic!("{wanted}: {other:?}"),
    };
    assert_eq!(variant("MetafieldReference"), "Order");
    assert_eq!(variant("Node"), "Fulfillment");
    assert_eq!(changes.summary().breaking, 14);

    assert_eq!(
        table(&changes),
        rows(&[
            (
                "CurrencyCode.GBP",
                "response-enum-value-added",
                Severity::Risky
            ),
            ("Fulfillment", "operation-added", Severity::Info),
            (
                "MetafieldReference",
                "response-variant-removed",
                Severity::Breaking
            ),
            (
                "Mutation.orderClose",
                "operation-removed",
                Severity::Breaking
            ),
            // `Fulfillment implements Node`: a new type a `Node` may now be.
            ("Node", "response-variant-added", Severity::Risky),
            (
                "Order.currentTotalPriceSet",
                "response-required-property-added",
                Severity::Info,
            ),
            // Deprecated in this version, removable in the next.
            (
                "Order.email",
                "response-property-deprecated",
                Severity::Risky
            ),
            (
                "Order.lineItems(first:)",
                "request-property-became-required",
                Severity::Breaking,
            ),
            (
                "Order.statusPageUrl",
                "response-became-nullable",
                Severity::Breaking
            ),
            (
                "Order.totalPrice",
                "response-property-removed",
                Severity::Breaking
            ),
            ("OrderCloseInput", "operation-removed", Severity::Breaking),
            ("OrderClosePayload", "operation-removed", Severity::Breaking),
            (
                "OrderDisplayFinancialStatus.VOIDED",
                "response-enum-value-removed",
                Severity::Breaking,
            ),
            (
                "OrderInput.note",
                "request-property-removed",
                Severity::Breaking
            ),
            (
                "OrderInput.presentmentCurrencyCode",
                "request-required-property-added",
                Severity::Breaking,
            ),
            (
                "OrderInput.tags",
                "request-property-became-required",
                Severity::Breaking,
            ),
            ("OrderSortKey", "operation-added", Severity::Info),
            ("OrderSortKeys", "operation-removed", Severity::Breaking),
            (
                "QueryRoot.order(includeClosed:)",
                "request-required-property-added",
                Severity::Breaking,
            ),
            (
                "QueryRoot.orders(reverse:)",
                "request-optional-property-added",
                Severity::Info,
            ),
            (
                "QueryRoot.orders(sortKey:)",
                "request-type-changed",
                Severity::Breaking,
            ),
        ])
    );
}

#[test]
fn compatible_changes_are_not_breaking() {
    let old = parse(
        "type Query { a: String b(x: Int!): [Int] }\ninput I { f: ID! }\nenum E { A }\ninput J { e: E }",
    );
    let new = parse(
        "type Query { a: String! b(x: Int, y: Int = 1): [Int!] c: Int @deprecated }\ninput I { f: ID g: String }\nenum E { A B }\ninput J { e: E }",
    );
    let changes = diff(&old, &new);
    assert!(
        changes
            .changes
            .iter()
            .all(|c| c.severity < Severity::Breaking),
        "{:#?}",
        table(&changes)
    );
    // A new value of an enum only ever sent by clients is harmless.
    let added = changes
        .changes
        .iter()
        .find(|c| coordinate(c) == "E.B")
        .unwrap();
    assert_eq!(added.severity, Severity::Info);
    // The stored canonical SDL, read back, is the same schema.
    assert_eq!(diff(&parse(&new.to_sdl()), &new).changes, []);
}

#[test]
fn defaults_decide_whether_inputs_are_required() {
    let old = parse("type Query { f(limit: Int! = 10): Int }\ninput I { x: Int }");
    let new = parse("type Query { f(limit: Int!): Int }\ninput I { x: Int! = 5 }");
    assert_eq!(
        table(&diff(&old, &new)),
        rows(&[
            // Left out, `x` is 5; an explicit `null`, valid before, now fails.
            ("I.x", "request-became-non-nullable", Severity::Breaking),
            ("I.x", "request-constraint-tightened", Severity::Risky),
            // Without its default, `limit` must now be sent.
            (
                "Query.f(limit:)",
                "request-property-became-required",
                Severity::Breaking,
            ),
        ])
    );
}

/// `malformed_bodies_are_classified`, without the HTTP fetch and the
/// failure class (sentinel plumbing).
#[test]
fn malformed_bodies_are_refused() {
    let truncated = Schema::parse("type Order {\n  id: ID!\n  name String\n}");
    assert!(
        matches!(truncated, Err(GraphqlError::Syntax { line: 3, .. })),
        "{truncated:?}"
    );
    let login = Schema::parse("<!doctype html><title>Log in</title>");
    assert!(
        matches!(
            login,
            Err(GraphqlError::Syntax {
                line: 1,
                column: 1,
                ..
            })
        ),
        "{login:?}"
    );
    // Refused as an introspection result, not read as SDL.
    let wrong = Schema::parse("{\"data\": {\"__schema\": {\"types\": 7}}}");
    assert!(
        matches!(
            wrong,
            Err(GraphqlError::Json(_) | GraphqlError::NotIntrospection)
        ),
        "{wrong:?}"
    );
}

/// `introspection_falls_back_to_the_legacy_query`, without the HTTP `POST`
/// and the fallback itself (tested in the hosted service): the answer a
/// legacy query gets (no `ofType`, mutation or subscription keys, no built-in
/// scalars) loads.
#[test]
fn legacy_introspection_answer_loads() {
    let answer = json!({"data": {"__schema": {
        "queryType": {"name": "QueryRoot"},
        "types": [{"kind": "OBJECT", "name": "QueryRoot", "fields": [
            {"name": "shop", "args": [], "type": {"kind": "SCALAR", "name": "String"},
             "isDeprecated": false, "deprecationReason": null}]}]
    }}});
    let schema = parse(&answer.to_string());
    assert_eq!(schema.query_type(), Some("QueryRoot"));
}

/// `polling_records_snapshots_and_a_broadcast_detection`, without polling
/// and the store (sentinel plumbing): a documentation-only edit is not a
/// change, and the upgrade's breaking changes are counted.
#[test]
fn documentation_only_edits_are_not_a_change() {
    let docs_only = OLD.replace("Returns an Order resource by ID.", "Fetches one order.");
    assert_ne!(docs_only, OLD);
    let (old, edited) = (parse(OLD), parse(&docs_only));
    assert_eq!(edited.to_sdl(), old.to_sdl());
    assert_eq!(diff(&old, &edited).changes, []);
    assert_eq!(diff(&old, &parse(NEW)).summary().breaking, 14);
}

/// `nul_in_upstream_schema_names_is_cleaned`, without the store, which is
/// where the sentinel replaced NUL. A name outside GraphQL's `Name` grammar
/// would carry the control character into every message and check
/// annotation that shows it, so the engine refuses the introspection result
/// instead of keeping the name as served.
#[test]
fn control_characters_in_introspected_names_are_refused() {
    let shop = |args: Value| {
        json!({"name": "shop", "args": args, "type": {"kind": "SCALAR", "name": "String"},
            "isDeprecated": false, "deprecationReason": null})
    };
    let result = |field: Value| {
        json!({"data": {"__schema": {
            "queryType": {"name": "QueryRoot"},
            "types": [{"kind": "OBJECT", "name": "QueryRoot", "fields": [field]}]
        }}})
        .to_string()
    };
    let required = json!({"name": "le\u{0}gacy", "defaultValue": null, "isDeprecated": false,
        "deprecationReason": null, "type": {"kind": "NON_NULL", "name": null,
        "ofType": {"kind": "SCALAR", "name": "String", "ofType": null}}});
    parse(&result(shop(json!([]))));
    let error = Schema::parse(&result(shop(json!([required]))))
        .unwrap_err()
        .to_string();
    assert_eq!(
        error,
        "invalid GraphQL schema: argument `le\\0gacy` is not a GraphQL name"
    );
}
