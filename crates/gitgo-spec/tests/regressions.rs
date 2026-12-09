//! Regressions for reliability findings in the breaking-change engine:
//! equivalent 3.0/3.1 rewrites and reordered union branches are not
//! changes, discriminator changes are reported, `/pets` and `/pets/` are
//! different endpoints, and one unreadable operation does not stop the diff.

use gitgo_spec::gitgo_core::{
    ChangeKind, ContractPart, Direction, SemanticChange, Severity, SpecDiff,
};
use gitgo_spec::{DiffOptions, Document, diff_documents};
use serde_json::{Value, json};

fn spec(openapi: &str, paths: &Value, schemas: &Value) -> Value {
    json!({
        "openapi": openapi,
        "info": {"title": "Regressions", "version": "1"},
        "paths": paths,
        "components": {"schemas": schemas}
    })
}

fn diff(old: &Value, new: &Value) -> SpecDiff {
    diff_documents(
        &Document::from_value(old.clone()).expect("old document"),
        &Document::from_value(new.clone()).expect("new document"),
        &DiffOptions::default(),
    )
    .expect("diff succeeds")
}

fn dump(diff: &SpecDiff) -> String {
    diff.changes
        .iter()
        .map(|c| {
            format!(
                "  {:<8} {:<40} {}  {}",
                c.severity,
                c.rule_id(),
                c.location,
                c.message
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn breaking(diff: &SpecDiff) -> Vec<&SemanticChange> {
    diff.breaking().collect()
}

/// `schema` as a query parameter, the request body and the response body of `POST /items`.
fn everywhere(schema: &Value) -> Value {
    json!({"/items": {"post": {
        "parameters": [{"name": "q", "in": "query", "schema": schema}],
        "requestBody": {"content": {"application/json": {"schema": schema}}},
        "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": schema}}}}
    }}})
}

/// `schema` as the request body of `POST /items` only.
fn request_body(schema: &Value) -> Value {
    json!({"/items": {"post": {
        "requestBody": {"content": {"application/json": {"schema": schema}}},
        "responses": {"204": {"description": "done"}}
    }}})
}

fn no_schemas() -> Value {
    json!({})
}

mod dialects {
    use super::*;

    #[test]
    fn one_of_types_and_a_type_array_are_the_same_schema() {
        let forms = [
            (
                json!({"oneOf": [{"type": "string"}, {"type": "integer"}]}),
                json!({"type": ["string", "integer"]}),
            ),
            (
                json!({"oneOf": [{"type": "string", "maxLength": 5}, {"type": "integer", "minimum": 0}]}),
                json!({"type": ["string", "integer"], "maxLength": 5, "minimum": 0}),
            ),
            (
                json!({"oneOf": [{"type": "string"}, {"type": "integer"}], "nullable": true}),
                json!({"type": ["string", "integer", "null"]}),
            ),
            (
                json!({"anyOf": [{"type": "string", "enum": ["a"]}, {"type": "integer", "enum": [1]}]}),
                json!({"type": ["string", "integer"], "enum": ["a", 1]}),
            ),
        ];
        for (v30, v31) in &forms {
            for (old, new) in [
                (
                    spec("3.0.3", &everywhere(v30), &no_schemas()),
                    spec("3.1.0", &everywhere(v31), &no_schemas()),
                ),
                (
                    spec("3.1.0", &everywhere(v31), &no_schemas()),
                    spec("3.0.3", &everywhere(v30), &no_schemas()),
                ),
            ] {
                let d = diff(&old, &new);
                assert!(d.changes.is_empty(), "{v30} vs {v31}:\n{}", dump(&d));
            }
        }
    }

    #[test]
    fn dropping_a_type_from_a_type_array_still_breaks_senders() {
        let old = spec(
            "3.0.3",
            &request_body(&json!({"oneOf": [{"type": "string"}, {"type": "integer"}]})),
            &no_schemas(),
        );
        let new = spec(
            "3.1.0",
            &request_body(&json!({"type": ["string"]})),
            &no_schemas(),
        );
        let d = diff(&old, &new);
        let found = breaking(&d);
        let [change] = found[..] else {
            panic!("expected one breaking change:\n{}", dump(&d));
        };
        assert_eq!(change.rule_id(), "request-variant-removed");
        assert_eq!(
            change.kind,
            ChangeKind::VariantRemoved {
                variant: "integer".into()
            }
        );
    }

    #[test]
    fn swapped_inline_object_branches_pair_by_shape_not_position() {
        let card = json!({"type": "object", "required": ["card"], "properties": {"card": {"type": "string"}}});
        let bank = json!({"type": "object", "required": ["bank"], "properties": {"bank": {"type": "string"}}});
        let old = spec(
            "3.0.3",
            &everywhere(&json!({"oneOf": [card, bank]})),
            &no_schemas(),
        );
        let new = spec(
            "3.0.3",
            &everywhere(&json!({"oneOf": [bank, card]})),
            &no_schemas(),
        );
        let d = diff(&old, &new);
        assert!(d.changes.is_empty(), "{}", dump(&d));

        // A real change to one branch is reported on that branch only.
        let mut card_cvc = card.clone();
        card_cvc["required"] = json!(["card", "cvc"]);
        card_cvc["properties"]["cvc"] = json!({"type": "string"});
        let new = spec(
            "3.0.3",
            &request_body(&json!({"oneOf": [bank, card_cvc]})),
            &no_schemas(),
        );
        let old = spec(
            "3.0.3",
            &request_body(&json!({"oneOf": [card, bank]})),
            &no_schemas(),
        );
        let d = diff(&old, &new);
        let [change] = &d.changes[..] else {
            panic!("expected one change:\n{}", dump(&d));
        };
        assert_eq!(change.rule_id(), "request-required-property-added");
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(change.location.field_path.to_string(), "$<object#1>.cvc");
    }

    #[test]
    fn boolean_exclusive_bounds_match_numeric_exclusive_bounds() {
        let v30 = json!({"type": "integer", "minimum": 0, "exclusiveMinimum": true,
                         "maximum": 10, "exclusiveMaximum": true});
        let v31 = json!({"type": "integer", "exclusiveMinimum": 0, "exclusiveMaximum": 10});
        for (old, new) in [(&v30, &v31), (&v31, &v30)] {
            let d = diff(
                &spec("3.0.3", &everywhere(old), &no_schemas()),
                &spec("3.1.0", &everywhere(new), &no_schemas()),
            );
            assert!(d.changes.is_empty(), "{old} vs {new}:\n{}", dump(&d));
        }

        // `exclusiveMinimum: false` is the plain inclusive bound.
        let inclusive = json!({"type": "integer", "minimum": 0, "exclusiveMinimum": false});
        let d = diff(
            &spec("3.0.3", &everywhere(&inclusive), &no_schemas()),
            &spec(
                "3.1.0",
                &everywhere(&json!({"type": "integer", "minimum": 0})),
                &no_schemas(),
            ),
        );
        assert!(d.changes.is_empty(), "{}", dump(&d));
    }

    #[test]
    fn making_a_bound_exclusive_or_raising_it_still_breaks_senders() {
        let cases = [
            (
                json!({"type": "integer", "minimum": 0}),
                json!({"type": "integer", "minimum": 0, "exclusiveMinimum": true}),
            ),
            (
                json!({"type": "integer", "minimum": 0, "exclusiveMinimum": true}),
                json!({"type": "integer", "exclusiveMinimum": 1}),
            ),
        ];
        for (old, new) in &cases {
            let d = diff(
                &spec("3.0.3", &request_body(old), &no_schemas()),
                &spec("3.1.0", &request_body(new), &no_schemas()),
            );
            let found = breaking(&d);
            let [change] = found[..] else {
                panic!(
                    "{old} -> {new}: expected one breaking change:\n{}",
                    dump(&d)
                );
            };
            assert_eq!(change.rule_id(), "request-constraint-tightened");
            assert!(
                matches!(&change.kind, ChangeKind::ConstraintTightened { constraint, .. }
                    if constraint == "exclusiveMinimum"),
                "{:?}",
                change.kind
            );
        }
    }
}

mod discriminator {
    use super::*;

    fn payments(discriminator: &Value) -> Value {
        let schemas = json!({
            "card": {"type": "object", "required": ["type", "number"], "properties": {
                "type": {"type": "string"}, "number": {"type": "string"}}},
            "bank": {"type": "object", "required": ["type", "iban"], "properties": {
                "type": {"type": "string"}, "iban": {"type": "string"}}},
            "payment": {
                "oneOf": [
                    {"$ref": "#/components/schemas/card"},
                    {"$ref": "#/components/schemas/bank"}
                ],
                "discriminator": discriminator
            }
        });
        let payment = json!({"$ref": "#/components/schemas/payment"});
        let paths = json!({"/payments": {"post": {
            "requestBody": {"content": {"application/json": {"schema": payment}}},
            "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": payment}}}}
        }}});
        spec("3.0.3", &paths, &schemas)
    }

    fn mapping(card_key: &str) -> Value {
        json!({"propertyName": "type", "mapping": {
            card_key: "#/components/schemas/card",
            "bank": "#/components/schemas/bank"
        }})
    }

    fn at<'d>(diff: &'d SpecDiff, rule: &str) -> &'d SemanticChange {
        let found: Vec<_> = diff
            .changes
            .iter()
            .filter(|c| c.rule_id() == rule)
            .collect();
        let [change] = found[..] else {
            panic!("expected one `{rule}`:\n{}", dump(diff));
        };
        change
    }

    #[test]
    fn renamed_mapping_key_breaks_senders_and_readers() {
        let d = diff(
            &payments(&mapping("card")),
            &payments(&mapping("credit_card")),
        );
        for (rule, direction) in [
            ("request-discriminator-value-removed", Direction::Outbound),
            ("response-discriminator-value-removed", Direction::Inbound),
        ] {
            let removed = at(&d, rule);
            assert_eq!(removed.severity, Severity::Breaking, "{rule}");
            assert_eq!(removed.direction, Some(direction));
            assert_eq!(
                removed.kind,
                ChangeKind::DiscriminatorValueRemoved {
                    value: "card".into()
                }
            );
            assert_eq!(removed.location.field_path.to_string(), "$.type");
            assert_eq!(removed.location.schema.as_deref(), Some("payment"));
        }
        assert_eq!(
            at(&d, "request-discriminator-value-added").severity,
            Severity::Info
        );
        assert_eq!(
            at(&d, "response-discriminator-value-added").severity,
            Severity::Risky
        );
        assert_eq!(d.changes.len(), 4, "{}", dump(&d));
    }

    #[test]
    fn removed_mapping_key_breaks_even_when_the_branch_stays() {
        // Without a mapping entry a branch is named by its component.
        let explicit = payments(&mapping("card"));
        let implicit = payments(&json!({"propertyName": "type", "mapping": {
            "bank": "#/components/schemas/bank"
        }}));
        assert_eq!(diff(&explicit, &implicit).changes, []);

        // `cc` goes away; the `card` branch is now sent and read as `card`.
        let d = diff(&payments(&mapping("cc")), &implicit);
        let removed = at(&d, "request-discriminator-value-removed");
        assert_eq!(
            removed.kind,
            ChangeKind::DiscriminatorValueRemoved { value: "cc".into() }
        );
        assert_eq!(removed.severity, Severity::Breaking);
        assert!(
            removed
                .message
                .starts_with("discriminator value \"cc\" was removed from $.type"),
            "{}",
            removed.message
        );
        assert_eq!(
            at(&d, "response-discriminator-value-removed").severity,
            Severity::Breaking
        );
        assert_eq!(
            at(&d, "request-discriminator-value-added").kind,
            ChangeKind::DiscriminatorValueAdded {
                value: "card".into()
            }
        );
    }

    #[test]
    fn changed_property_name_breaks_senders_and_readers() {
        let old = payments(&mapping("card"));
        let mut changed = mapping("card");
        changed["propertyName"] = json!("kind");
        let d = diff(&old, &payments(&changed));
        let rules: Vec<_> = d.changes.iter().map(SemanticChange::rule_id).collect();
        assert_eq!(
            rules,
            [
                "request-discriminator-changed",
                "response-discriminator-changed"
            ],
            "{}",
            dump(&d)
        );
        for change in &d.changes {
            assert_eq!(change.severity, Severity::Breaking);
            assert_eq!(
                change.kind,
                ChangeKind::DiscriminatorChanged {
                    from: Some("type".into()),
                    to: Some("kind".into()),
                }
            );
        }
    }

    #[test]
    fn new_mapping_key_is_like_a_new_enum_value() {
        let old = payments(&mapping("card"));
        let mut added = mapping("card");
        added["mapping"]["debit"] = json!("#/components/schemas/card");
        let d = diff(&old, &payments(&added));
        assert!(!d.has_breaking(), "{}", dump(&d));
        assert_eq!(
            at(&d, "request-discriminator-value-added").severity,
            Severity::Info
        );
        assert_eq!(
            at(&d, "response-discriminator-value-added").severity,
            Severity::Risky
        );
    }
}

mod trailing_slash {
    use super::*;

    fn pets(with_bare: bool) -> Value {
        let list = |schema: Value| {
            json!({"get": {"responses": {"200": {"description": "ok",
                "content": {"application/json": {"schema": schema}}}}}})
        };
        let mut paths = json!({
            "/pets/": list(json!({"type": "object", "required": ["page"],
                "properties": {"page": {"type": "integer"}}}))
        });
        if with_bare {
            paths["/pets"] = list(json!({"type": "array", "items": {"type": "string"}}));
        }
        spec("3.0.3", &paths, &no_schemas())
    }

    #[test]
    fn trailing_slash_paths_are_separate_operations() {
        assert_eq!(diff(&pets(true), &pets(true)).changes, []);
        let d = diff(&pets(true), &pets(false));
        let [change] = &d.changes[..] else {
            panic!("expected one change:\n{}", dump(&d));
        };
        assert_eq!(change.kind, ChangeKind::OperationRemoved);
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(change.location.surface.to_string(), "GET /pets");
    }
}

mod unreadable_operation {
    use super::*;

    fn ok(schema: &Value) -> Value {
        json!({"200": {"description": "ok", "content": {"application/json": {"schema": schema}}}})
    }

    fn api(broken: bool, with_c: bool, b_has_name: bool) -> Value {
        let mut b_props = json!({"id": {"type": "string"}});
        if b_has_name {
            b_props["name"] = json!({"type": "string"});
        }
        let param = if broken {
            json!({"$ref": "#/components/parameters/Missing"})
        } else {
            json!({"name": "limit", "in": "query", "schema": {"type": "integer"}})
        };
        let mut paths = json!({
            "/a": {"get": {"parameters": [param], "responses": ok(&json!({"type": "string"}))}},
            "/b": {"get": {"responses": ok(&json!({"type": "object", "required": ["id"], "properties": b_props}))}}
        });
        if with_c {
            paths["/c"] = json!({"get": {"responses": ok(&json!({"type": "string"}))}});
        }
        spec("3.0.3", &paths, &no_schemas())
    }

    fn not_compared(d: &SpecDiff) -> &SemanticChange {
        let found: Vec<_> = d
            .changes
            .iter()
            .filter(|c| c.message.contains("could not be compared"))
            .collect();
        let [change] = found[..] else {
            panic!("expected one not-compared change:\n{}", dump(d));
        };
        assert_eq!(change.severity, Severity::Risky);
        assert_eq!(change.direction, None);
        assert_eq!(change.rule_id(), "operation-not-compared");
        assert!(matches!(
            change.kind,
            ChangeKind::OperationNotCompared { .. }
        ));
        assert_eq!(change.location.part, ContractPart::Operation);
        assert_eq!(change.location.surface.to_string(), "GET /a");
        change
    }

    #[test]
    fn unresolved_parameter_ref_skips_one_operation_and_reports_the_rest() {
        // v1 has a broken operation; the rest of v2's changes are still found.
        let d = diff(&api(true, true, true), &api(true, false, false));
        let skipped = not_compared(&d);
        assert_eq!(
            skipped.message,
            "GET /a could not be compared, so its changes are not reported: in the old \
             version, reference `#/components/parameters/Missing` does not resolve inside \
             the document"
        );
        let removed = d
            .changes
            .iter()
            .find(|c| c.kind == ChangeKind::OperationRemoved)
            .unwrap_or_else(|| panic!("GET /c removal:\n{}", dump(&d)));
        assert_eq!(removed.location.surface.to_string(), "GET /c");
        assert_eq!(removed.severity, Severity::Breaking);
        assert!(
            d.changes
                .iter()
                .any(|c| c.rule_id() == "response-property-removed"
                    && c.location.surface.to_string() == "GET /b"
                    && c.location.field_path.to_string() == "$.name"),
            "{}",
            dump(&d)
        );
        assert_eq!(d.changes.len(), 3, "{}", dump(&d));
    }

    #[test]
    fn an_operation_broken_in_the_new_version_is_reported_not_fatal() {
        let d = diff(&api(false, true, true), &api(true, true, true));
        assert!(not_compared(&d).message.contains("in the new version"));
        assert_eq!(d.changes.len(), 1, "{}", dump(&d));
    }

    #[test]
    fn an_unreadable_path_item_skips_only_its_operations() {
        let mut old = api(false, true, true);
        old["paths"]["/a"] = json!({"$ref": "#/components/pathItems/Missing"});
        let d = diff(&old, &api(false, false, true));
        let skipped = not_compared(&d);
        assert!(
            skipped.message.contains("#/components/pathItems/Missing"),
            "{}",
            skipped.message
        );
        assert!(
            d.changes
                .iter()
                .any(|c| c.kind == ChangeKind::OperationRemoved),
            "{}",
            dump(&d)
        );
        assert_eq!(d.changes.len(), 2, "{}", dump(&d));
    }
}

/// Stripe added `format: currency` to `currency` fields across its spec
/// (2023-10-16 to 2025-03-31.basil). The values are the same three-letter
/// codes; flagging every `paymentIntents.create({ currency })` as risky was
/// noise. A format JSON Schema checks (`date-time`) still counts.
#[test]
fn vendor_format_labels_are_not_risky() {
    let schema = |format: Option<&str>| {
        let mut s = json!({"type": "object", "properties": {"currency": {"type": "string"}}});
        if let Some(f) = format {
            s["properties"]["currency"]["format"] = json!(f);
        }
        s
    };
    for label in ["currency", "unix-time", "decimal"] {
        let added = diff(
            &spec("3.0.0", &everywhere(&schema(None)), &json!({})),
            &spec("3.0.0", &everywhere(&schema(Some(label))), &json!({})),
        );
        let dropped = diff(
            &spec("3.0.0", &everywhere(&schema(Some(label))), &json!({})),
            &spec("3.0.0", &everywhere(&schema(None)), &json!({})),
        );
        for d in [&added, &dropped] {
            assert!(
                d.changes.iter().all(|c| c.severity == Severity::Info),
                "{label}:\n{}",
                dump(d)
            );
            assert!(
                d.changes
                    .iter()
                    .any(|c| matches!(c.kind, ChangeKind::FormatChanged { .. })),
                "{label} still reported:\n{}",
                dump(d)
            );
        }
    }
    let checked = diff(
        &spec("3.0.0", &request_body(&schema(None)), &json!({})),
        &spec(
            "3.0.0",
            &request_body(&schema(Some("date-time"))),
            &json!({}),
        ),
    );
    assert!(
        checked
            .changes
            .iter()
            .any(|c| c.severity == Severity::Risky
                && matches!(c.kind, ChangeKind::FormatChanged { .. })),
        "{}",
        dump(&checked)
    );
}

/// gitgo-scenario-action-openapi PR #1 renames `getOrder` to
/// `retrieveOrder`. Requests do not change, but a client generated from
/// the description loses its `getOrder` method; the diff reported nothing.
#[test]
fn a_renamed_operation_id_is_breaking() {
    let op = |id: Option<&str>| {
        let mut op = json!({"responses": {"200": {"description": "ok"}}});
        if let Some(id) = id {
            op["operationId"] = json!(id);
        }
        op
    };
    let old = spec(
        "3.0.3",
        &json!({
            "/orders/{orderId}": {"get": op(Some("getOrder"))},
            "/orders": {"get": op(None)},
            "/orders/{orderId}/ship": {"post": op(Some("shipOrder"))}
        }),
        &no_schemas(),
    );
    let new = spec(
        "3.0.3",
        &json!({
            "/orders/{orderId}": {"get": op(Some("retrieveOrder"))},
            "/orders": {"get": op(Some("listOrders"))},
            "/orders/{orderId}/ship": {"post": op(None)}
        }),
        &no_schemas(),
    );
    let diff = diff(&old, &new);
    assert_eq!(diff.changes.len(), 1, "{}", dump(&diff));
    let change = &diff.changes[0];
    assert_eq!(change.severity, Severity::Breaking);
    assert_eq!(change.rule_id(), "operation-id-changed");
    assert_eq!(
        change.kind,
        ChangeKind::OperationIdChanged {
            from: "getOrder".to_owned(),
            to: "retrieveOrder".to_owned()
        }
    );
    assert_eq!(change.location.part, ContractPart::Operation);
    assert_eq!(change.location.surface.to_string(), "GET /orders/{orderId}");
    assert_eq!(
        change.message,
        "operationId getOrder was renamed to retrieveOrder; clients generated from this \
         description no longer have a getOrder method"
    );
}

/// Line breaks, other control characters and bidirectional formatting
/// characters, which reorder or hide text where a message is shown.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

#[test]
fn messages_show_hidden_characters_in_names_escaped() {
    // Property names reach check annotations through the change message.
    let paths = |properties: Value| {
        json!({"/a": {"get": {"responses": {"200": {"description": "ok",
            "content": {"application/json": {"schema": {
                "type": "object", "properties": properties}}}}}}}})
    };
    let old = spec(
        "3.1.0",
        &paths(json!({
            "fee\u{202e}gnp.exe": {"type": "string"},
            "a\u{85}b": {"type": "string"},
            "c\u{2066}d": {"type": "string"}
        })),
        &json!({}),
    );
    let new = spec("3.1.0", &paths(json!({})), &json!({}));
    let diff = diff(&old, &new);
    assert_eq!(diff.changes.len(), 3, "{}", dump(&diff));
    for change in &diff.changes {
        assert!(!change.message.chars().any(hidden), "{:?}", change.message);
    }
    let messages: Vec<&str> = diff.changes.iter().map(|c| c.message.as_str()).collect();
    assert!(
        messages.iter().any(|m| m.contains("fee\\u{202e}gnp.exe")),
        "{messages:?}"
    );
}

#[test]
fn paths_with_bidirectional_characters_are_refused() {
    for key in ["/a\u{202e}b", "/a\u{2067}b", "/a\u{200f}b"] {
        let doc = json!({
            "openapi": "3.1.0",
            "info": {"title": "t", "version": "1"},
            "paths": {key: {"get": {"responses": {"200": {"description": "ok"}}}}}
        });
        let bytes = serde_json::to_vec(&doc).unwrap();
        let error = gitgo_spec::diff(&bytes, &bytes).expect_err(key).to_string();
        assert!(!error.chars().any(hidden), "{key:?}: {error:?}");
    }
}
