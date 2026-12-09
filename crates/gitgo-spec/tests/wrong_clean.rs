//! Diffs that read as clean (or as the wrong change) although the contract
//! changed: a union's own keywords, path items the engine cannot read,
//! `required` names without a property schema, `allOf` overrides and
//! wrappers with keywords beside them, nullability declared through a
//! `null` branch, and a fan-out that copied long values without charging.

use gitgo_spec::gitgo_core::{
    ChangeKind, ContractPart, HttpMethod, SemanticChange, Severity, SpecDiff,
};
use gitgo_spec::{DiffOptions, Document, SpecError, diff_documents};
use serde_json::{Value, json};

fn spec(openapi: &str, paths: &Value, schemas: &Value) -> Value {
    json!({
        "openapi": openapi,
        "info": {"title": "Wrong clean", "version": "1"},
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

/// The one change in `d`.
fn only(d: &SpecDiff) -> &SemanticChange {
    let [change] = &d.changes[..] else {
        panic!("expected one change:\n{}", dump(d));
    };
    change
}

/// `schema` as the response body of `GET /items`.
fn response(schema: &Value) -> Value {
    json!({"/items": {"get": {
        "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": schema}}}}
    }}})
}

/// `schema` as the request body of `POST /items`.
fn request(schema: &Value) -> Value {
    json!({"/items": {"post": {
        "requestBody": {"content": {"application/json": {"schema": schema}}},
        "responses": {"204": {"description": "done"}}
    }}})
}

/// `schema` as both the request and the response body of `POST /items`.
fn both(schema: &Value) -> Value {
    json!({"/items": {"post": {
        "requestBody": {"content": {"application/json": {"schema": schema}}},
        "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": schema}}}}
    }}})
}

fn branches() -> Value {
    json!({
        "card": {"type": "object", "required": ["card"], "properties": {"card": {"type": "string"}}},
        "bank": {"type": "object", "required": ["bank"], "properties": {"bank": {"type": "string"}}}
    })
}

/// A. A union's own `properties` hold for every branch.
mod union_siblings {
    use super::*;

    fn payment(keyword: &str, props: &Value, required: &[&str]) -> Value {
        json!({
            "type": "object",
            "required": required,
            "properties": props,
            keyword: [
                {"$ref": "#/components/schemas/card"},
                {"$ref": "#/components/schemas/bank"}
            ]
        })
    }

    #[test]
    fn a_property_removed_beside_one_of_breaks_readers() {
        let old = payment(
            "oneOf",
            &json!({"id": {"type": "string"}, "amount": {"type": "integer"}}),
            &[],
        );
        let new = payment("oneOf", &json!({"id": {"type": "string"}}), &[]);
        let d = diff(
            &spec("3.0.3", &response(&old), &branches()),
            &spec("3.0.3", &response(&new), &branches()),
        );
        let change = only(&d);
        assert_eq!(change.kind, ChangeKind::PropertyRemoved);
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(change.rule_id(), "response-property-removed");
        assert_eq!(change.location.field_path.to_string(), "$.amount");
    }

    #[test]
    fn a_required_property_added_beside_any_of_breaks_senders() {
        let old = payment("anyOf", &json!({"id": {"type": "string"}}), &["id"]);
        let new = payment(
            "anyOf",
            &json!({"id": {"type": "string"}, "currency": {"type": "string"}}),
            &["id", "currency"],
        );
        let d = diff(
            &spec("3.0.3", &request(&old), &branches()),
            &spec("3.0.3", &request(&new), &branches()),
        );
        let change = only(&d);
        assert_eq!(change.kind, ChangeKind::PropertyAdded { required: true });
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(change.rule_id(), "request-required-property-added");
        assert_eq!(change.location.field_path.to_string(), "$.currency");
    }

    /// The whole old object is not one of the new branches: its properties
    /// are still there, and the branches are one more condition.
    #[test]
    fn adding_one_of_beside_properties_is_a_new_condition_not_a_removal() {
        let props = json!({"id": {"type": "string"}, "amount": {"type": "integer"}});
        let old = json!({"type": "object", "properties": props});
        let new = json!({"type": "object", "properties": props, "oneOf": [
            {"type": "object", "required": ["card"], "properties": {"card": {"type": "string"}}},
            {"type": "object", "required": ["bank"], "properties": {"bank": {"type": "string"}}}
        ]});
        let d = diff(
            &spec("3.0.3", &both(&old), &json!({})),
            &spec("3.0.3", &both(&new), &json!({})),
        );
        assert_eq!(d.changes.len(), 2, "{}", dump(&d));
        let tightened = ChangeKind::ConstraintTightened {
            constraint: "oneOf".into(),
            from: None,
            to: Some(json!(["object", "object#1"])),
        };
        for change in &d.changes {
            assert_eq!(change.kind, tightened, "{}", dump(&d));
            assert_eq!(change.location.field_path.to_string(), "$");
        }
        let sent = d
            .changes
            .iter()
            .find(|c| matches!(c.location.part, ContractPart::RequestBody { .. }))
            .unwrap_or_else(|| panic!("request change:\n{}", dump(&d)));
        assert_eq!(sent.rule_id(), "request-constraint-tightened");
        assert_eq!(sent.severity, Severity::Breaking);
        let read = d
            .changes
            .iter()
            .find(|c| matches!(c.location.part, ContractPart::Response { .. }))
            .unwrap_or_else(|| panic!("response change:\n{}", dump(&d)));
        assert_eq!(read.rule_id(), "response-constraint-tightened");
        assert_eq!(read.severity, Severity::Info);

        // And back: the condition is lifted.
        let d = diff(
            &spec("3.0.3", &both(&new), &json!({})),
            &spec("3.0.3", &both(&old), &json!({})),
        );
        assert_eq!(d.changes.len(), 2, "{}", dump(&d));
        assert!(
            d.changes.iter().all(|c| matches!(
                &c.kind, ChangeKind::ConstraintRelaxed { constraint, .. } if constraint == "oneOf"
            )),
            "{}",
            dump(&d)
        );
        assert!(!d.has_breaking(), "{}", dump(&d));
    }
}

/// B. A path item the engine cannot read is never silently skipped.
mod unreadable_path_items {
    use super::*;

    fn ok() -> Value {
        json!({"200": {"description": "ok", "content": {"application/json": {"schema": {"type": "string"}}}}})
    }

    fn api(a: Option<Value>) -> Value {
        let mut paths = json!({"/b": {"get": {"responses": ok()}}});
        if let Some(a) = a {
            paths["/a"] = a;
        }
        let mut doc = spec("3.1.0", &paths, &json!({}));
        doc["webhooks"] = json!({"refund.created": {"$ref": "./hooks/refund.yaml"}});
        doc
    }

    fn external() -> Value {
        json!({"$ref": "./paths/a.yaml"})
    }

    /// Every change is "not compared" on `path`, one per method, from `version`.
    fn assert_not_compared(d: &SpecDiff, path: &str, version: &str, reference: &str) {
        let at: Vec<_> = d
            .changes
            .iter()
            .filter(|c| {
                c.location
                    .surface
                    .to_string()
                    .ends_with(&format!(" {path}"))
            })
            .collect();
        let methods: Vec<_> = at.iter().map(|c| c.location.surface.method()).collect();
        assert_eq!(methods, HttpMethod::ALL, "{}", dump(d));
        for change in at {
            assert!(
                matches!(change.kind, ChangeKind::OperationNotCompared { .. }),
                "{}",
                dump(d)
            );
            assert_eq!(change.severity, Severity::Risky);
            assert_eq!(change.rule_id(), "operation-not-compared");
            assert_eq!(change.location.part, ContractPart::Operation);
            assert!(
                change
                    .message
                    .contains(&format!("in the {version} version"))
                    && change.message.contains(reference),
                "{}",
                change.message
            );
        }
    }

    fn assert_webhook_not_compared(d: &SpecDiff) {
        let hooks: Vec<_> = d
            .changes
            .iter()
            .filter(|c| c.location.surface.is_webhook())
            .collect();
        assert_eq!(hooks.len(), HttpMethod::ALL.len(), "{}", dump(d));
        assert!(hooks.iter().all(|c| {
            c.rule_id() == "webhook-operation-not-compared"
                && c.severity == Severity::Risky
                && c.message.contains("./hooks/refund.yaml")
        }));
    }

    #[test]
    fn a_path_item_unreadable_in_both_versions_is_reported() {
        let d = diff(&api(Some(external())), &api(Some(external())));
        assert_not_compared(&d, "/a", "old", "./paths/a.yaml");
        assert_webhook_not_compared(&d);
        assert_eq!(d.changes.len(), 2 * HttpMethod::ALL.len(), "{}", dump(&d));
    }

    #[test]
    fn an_unreadable_path_item_that_is_then_removed_is_reported() {
        let d = diff(&api(Some(external())), &api(None));
        assert_not_compared(&d, "/a", "old", "./paths/a.yaml");
        assert!(
            !d.changes
                .iter()
                .any(|c| c.kind == ChangeKind::OperationRemoved),
            "{}",
            dump(&d)
        );
    }

    #[test]
    fn a_new_unreadable_path_item_is_reported() {
        let d = diff(&api(None), &api(Some(external())));
        assert_not_compared(&d, "/a", "new", "./paths/a.yaml");
    }

    #[test]
    fn a_readable_operation_still_carries_the_report_alone() {
        // Old `/a` unreadable, new `/a` has GET: only GET is reported, as before.
        let new = api(Some(json!({"get": {"responses": ok()}})));
        let d = diff(&api(Some(external())), &new);
        let at: Vec<_> = d
            .changes
            .iter()
            .filter(|c| !c.location.surface.is_webhook())
            .collect();
        let [change] = at[..] else {
            panic!("expected one change on /a:\n{}", dump(&d));
        };
        assert_eq!(change.location.surface.to_string(), "GET /a");
        assert!(matches!(
            change.kind,
            ChangeKind::OperationNotCompared { .. }
        ));
    }
}

/// C. `required` binds names that are not under `properties`.
mod required_without_properties {
    use super::*;

    fn card(required: &[&str]) -> Value {
        json!({"type": "object", "required": required, "properties": {"card": {"type": "string"}}})
    }

    #[test]
    fn a_new_required_name_breaks_senders() {
        let d = diff(
            &spec("3.0.3", &request(&card(&["card"])), &json!({})),
            &spec("3.0.3", &request(&card(&["card", "cvc"])), &json!({})),
        );
        let change = only(&d);
        assert_eq!(change.kind, ChangeKind::PropertyBecameRequired);
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(change.rule_id(), "request-property-became-required");
        assert_eq!(change.location.field_path.to_string(), "$.cvc");
    }

    #[test]
    fn a_new_required_name_in_a_branch_breaks_senders() {
        let bank = json!({"type": "object", "required": ["iban"], "properties": {"iban": {"type": "string"}}});
        let union = |card: Value| json!({"oneOf": [card, bank]});
        let d = diff(
            &spec("3.0.3", &request(&union(card(&["card"]))), &json!({})),
            &spec(
                "3.0.3",
                &request(&union(card(&["card", "cvc"]))),
                &json!({}),
            ),
        );
        let change = only(&d);
        assert_eq!(change.kind, ChangeKind::PropertyBecameRequired);
        assert_eq!(change.severity, Severity::Breaking);
        assert!(
            change.location.field_path.property_chain().last() == Some("cvc"),
            "{}",
            dump(&d)
        );
    }

    #[test]
    fn a_dropped_required_name_breaks_readers() {
        let d = diff(
            &spec("3.0.3", &response(&card(&["card", "cvc"])), &json!({})),
            &spec("3.0.3", &response(&card(&["card"])), &json!({})),
        );
        let change = only(&d);
        assert_eq!(change.kind, ChangeKind::PropertyBecameOptional);
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(change.rule_id(), "response-property-became-optional");
        assert_eq!(change.location.field_path.to_string(), "$.cvc");
    }
}

/// D. A one-member wrapper with keywords beside it is not just its member.
mod wrapper_siblings {
    use super::*;

    fn body(id: &Value) -> Value {
        request(&json!({"type": "object", "properties": {"id": id}}))
    }

    fn ids() -> Value {
        json!({"Id": {"type": "string"}})
    }

    fn assert_max_length_tightened(d: &SpecDiff) {
        let change = only(d);
        assert_eq!(
            change.kind,
            ChangeKind::ConstraintTightened {
                constraint: "maxLength".into(),
                from: Some(json!(50)),
                to: Some(json!(20)),
            }
        );
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(change.rule_id(), "request-constraint-tightened");
        assert_eq!(change.location.field_path.to_string(), "$.id");
    }

    #[test]
    fn a_bound_beside_a_single_all_of_is_compared() {
        let id =
            |max: u64| json!({"allOf": [{"$ref": "#/components/schemas/Id"}], "maxLength": max});
        let d = diff(
            &spec("3.0.3", &body(&id(50)), &ids()),
            &spec("3.0.3", &body(&id(20)), &ids()),
        );
        assert_max_length_tightened(&d);
    }

    #[test]
    fn a_bound_beside_a_3_1_ref_is_compared() {
        let id = |max: u64| json!({"$ref": "#/components/schemas/Id", "maxLength": max});
        let d = diff(
            &spec("3.1.0", &body(&id(50)), &ids()),
            &spec("3.1.0", &body(&id(20)), &ids()),
        );
        assert_max_length_tightened(&d);
        // 3.0 ignores the keywords beside a `$ref`.
        let d = diff(
            &spec("3.0.3", &body(&id(50)), &ids()),
            &spec("3.0.3", &body(&id(20)), &ids()),
        );
        assert!(d.changes.is_empty(), "{}", dump(&d));
    }
}

/// E. An `allOf` member narrows what the others allow.
mod all_of_overrides {
    use super::*;

    #[test]
    fn narrowing_an_overriding_enum_breaks_senders() {
        let schemas =
            json!({"Status": {"type": "string", "enum": ["active", "archived", "deleted"]}});
        let status = |values: Value| {
            json!({"type": "object", "properties": {"status": {"allOf": [
                {"$ref": "#/components/schemas/Status"},
                {"enum": values}
            ]}}})
        };
        let d = diff(
            &spec(
                "3.0.3",
                &request(&status(json!(["active", "archived"]))),
                &schemas,
            ),
            &spec("3.0.3", &request(&status(json!(["active"]))), &schemas),
        );
        let change = only(&d);
        assert_eq!(
            change.kind,
            ChangeKind::EnumValueRemoved {
                value: json!("archived")
            }
        );
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(change.rule_id(), "request-enum-value-removed");
        assert_eq!(change.location.field_path.to_string(), "$.status");
    }

    #[test]
    fn the_tighter_bound_of_two_members_wins() {
        let schemas = json!({"Name": {"type": "string", "maxLength": 100}});
        let name = |max: u64| {
            json!({"type": "object", "properties": {"name": {"allOf": [
                {"$ref": "#/components/schemas/Name"},
                {"maxLength": max}
            ]}}})
        };
        let d = diff(
            &spec("3.0.3", &request(&name(50)), &schemas),
            &spec("3.0.3", &request(&name(20)), &schemas),
        );
        let change = only(&d);
        assert_eq!(
            change.kind,
            ChangeKind::ConstraintTightened {
                constraint: "maxLength".into(),
                from: Some(json!(50)),
                to: Some(json!(20)),
            }
        );
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(change.rule_id(), "request-constraint-tightened");
    }
}

/// F. A component that admits `null` through a `null` branch.
#[test]
fn a_component_made_nullable_by_a_null_branch_breaks_readers() {
    let schemas = |customer: Value| json!({"Customer": customer});
    let body = response(&json!({"type": "object", "properties": {
        "customer": {"$ref": "#/components/schemas/Customer"}
    }}));
    let d = diff(
        &spec("3.1.0", &body, &schemas(json!({"type": "string"}))),
        &spec(
            "3.1.0",
            &body,
            &schemas(json!({"anyOf": [{"type": "string"}, {"type": "null"}]})),
        ),
    );
    let change = only(&d);
    assert_eq!(
        change.kind,
        ChangeKind::NullabilityChanged { nullable: true }
    );
    assert_eq!(change.severity, Severity::Breaking);
    assert_eq!(change.rule_id(), "response-became-nullable");
    assert_eq!(change.location.field_path.to_string(), "$.customer");
}

/// G. `L0` has two inline properties that both merge `L1`, and so on: the
/// comparison reaches the leaf once per path, 2^16 times, and each change
/// there copies both long `pattern`s (8 GiB in all). The work budget must
/// stop it long before memory does.
#[test]
fn a_long_pattern_reached_by_many_paths_runs_out_of_budget_not_memory() {
    const LEVELS: usize = 16;
    let doc = |fill: &str| {
        let mut schemas = serde_json::Map::new();
        for level in 0..LEVELS {
            let next = json!({"$ref": format!("#/components/schemas/L{}", level + 1)});
            schemas.insert(
                format!("L{level}"),
                json!({"type": "object", "properties": {
                    "a": {"allOf": [next.clone(), {"description": "a"}]},
                    "b": {"allOf": [next, {"description": "b"}]}
                }}),
            );
        }
        schemas.insert(
            format!("L{LEVELS}"),
            json!({"type": "string", "pattern": fill.repeat(1 << 16)}),
        );
        let root = json!({"$ref": "#/components/schemas/L0"});
        Document::from_value(spec("3.0.3", &response(&root), &Value::Object(schemas)))
            .expect("valid document")
    };
    let (old, new) = (doc("a"), doc("b"));
    let started = std::time::Instant::now();
    let reason = match diff_documents(&old, &new, &DiffOptions::default()) {
        Err(SpecError::Invalid { reason, .. }) => reason,
        Err(other) => panic!("expected the work budget to run out, got {other}"),
        Ok(d) => panic!(
            "expected the work budget to run out, got {} changes",
            d.changes.len()
        ),
    };
    assert!(reason.contains("steps"), "{reason}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(30),
        "{:?}",
        started.elapsed()
    );
}
