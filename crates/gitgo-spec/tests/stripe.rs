//! Stripe payload breaking-change detection.
//!
//! The fixtures are trimmed, Stripe-shaped `OpenAPI` 3.0 documents (form-encoded
//! request bodies, `anyOf` expandable fields with `x-expansionResources`, nullable
//! `$ref` wrappers, list objects, recursive resources). `stripe-2022-11-15.json`
//! carries the real 2022-11-15 upgrade: `PaymentIntent.charges` removed in favour
//! of `latest_charge`, `Charge.refunds` no longer included by default, plus the
//! `capture_method: automatic_async` enum addition and removal of the legacy
//! `POST /v1/charges/{charge}/refund` endpoint. Every other test mutates the
//! 2022-08-01 fixture to isolate one class of change.

use gitgo_spec::gitgo_core::{
    ChangeKind, ContractPart, Direction, HttpMethod, ParamLocation, SemanticChange, Severity,
    SpecDiff, Surface,
};
use gitgo_spec::{DiffOptions, Document, SpecError, diff_documents};
use pretty_assertions::assert_eq;
use serde_json::{Map, Value, json};

const V2022_08_01: &str = include_str!("fixtures/stripe-2022-08-01.json");
const V2022_11_15: &str = include_str!("fixtures/stripe-2022-11-15.json");

fn base() -> Value {
    serde_json::from_str(V2022_08_01).expect("fixture parses")
}

fn try_diff(old: Value, new: Value, options: &DiffOptions) -> Result<SpecDiff, SpecError> {
    diff_documents(
        &Document::from_value(old)?,
        &Document::from_value(new)?,
        options,
    )
}

fn diff_with(old: Value, new: Value, options: &DiffOptions) -> SpecDiff {
    try_diff(old, new, options).expect("diff succeeds")
}

/// Diff the 2022-08-01 fixture against a mutated copy of itself.
fn mutate(f: impl FnOnce(&mut Value)) -> SpecDiff {
    mutate_with(&DiffOptions::default(), f)
}

fn mutate_with(options: &DiffOptions, f: impl FnOnce(&mut Value)) -> SpecDiff {
    let mut new = base();
    f(&mut new);
    diff_with(base(), new, options)
}

/// Apply `setup` to both sides, then `f` to the new side only.
fn mutate_both(setup: impl Fn(&mut Value), f: impl FnOnce(&mut Value)) -> SpecDiff {
    let mut old = base();
    setup(&mut old);
    let mut new = base();
    setup(&mut new);
    f(&mut new);
    diff_with(old, new, &DiffOptions::default())
}

fn node<'a>(doc: &'a mut Value, pointer: &str) -> &'a mut Value {
    doc.pointer_mut(pointer)
        .unwrap_or_else(|| panic!("fixture has no {pointer}"))
}

fn escape(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

fn schema(name: &str) -> String {
    format!("/components/schemas/{name}")
}

fn operation(path: &str, method: &str) -> String {
    format!("/paths/{}/{method}", escape(path))
}

fn form(path: &str, method: &str) -> String {
    format!(
        "{}/requestBody/content/application~1x-www-form-urlencoded/schema",
        operation(path, method)
    )
}

fn object(value: &mut Value) -> &mut Map<String, Value> {
    value.as_object_mut().expect("object")
}

fn dump(diff: &SpecDiff) -> String {
    diff.changes
        .iter()
        .map(|c| format!("  {:<8} {:<40} {}", c.severity, c.rule_id(), c.location))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The single change matching `rule` on `surface` (`"GET /v1/charges/{charge}"`) at `field`.
fn find<'a>(diff: &'a SpecDiff, rule: &str, surface: &str, field: &str) -> &'a SemanticChange {
    let matches: Vec<_> = diff
        .changes
        .iter()
        .filter(|c| {
            c.rule_id() == rule
                && c.location.surface.to_string() == surface
                && c.location.field_path.to_string() == field
        })
        .collect();
    match matches.as_slice() {
        [one] => one,
        [] => panic!(
            "no `{rule}` at {surface} {field}; diff was:\n{}",
            dump(diff)
        ),
        many => panic!(
            "{} `{rule}` at {surface} {field}; diff was:\n{}",
            many.len(),
            dump(diff)
        ),
    }
}

fn only(diff: &SpecDiff) -> &SemanticChange {
    assert_eq!(
        diff.changes.len(),
        1,
        "expected exactly one change:\n{}",
        dump(diff)
    );
    &diff.changes[0]
}

fn rules(diff: &SpecDiff) -> Vec<String> {
    let mut rules: Vec<String> = diff.changes.iter().map(SemanticChange::rule_id).collect();
    rules.sort();
    rules.dedup();
    rules
}

const INTENT_ENDPOINTS: [&str; 4] = [
    "POST /v1/payment_intents",
    "GET /v1/payment_intents/{intent}",
    "POST /v1/payment_intents/{intent}",
    "POST /v1/payment_intents/{intent}/confirm",
];

mod upgrade_2022_11_15 {
    use super::*;
    use pretty_assertions::assert_eq;

    fn upgrade() -> SpecDiff {
        gitgo_spec::diff(V2022_08_01.as_bytes(), V2022_11_15.as_bytes()).expect("fixtures diff")
    }

    #[test]
    fn payment_intent_charges_removal_breaks_every_intent_endpoint() {
        let diff = upgrade();
        for surface in INTENT_ENDPOINTS {
            let change = find(&diff, "response-property-removed", surface, "$.charges");
            assert_eq!(change.severity, Severity::Breaking);
            assert_eq!(change.direction, Some(Direction::Inbound));
            assert_eq!(change.kind, ChangeKind::PropertyRemoved);
            assert_eq!(change.location.schema.as_deref(), Some("payment_intent"));
            assert_eq!(
                change.location.part,
                ContractPart::Response {
                    status: "200".into(),
                    media_type: Some("application/json".into())
                }
            );
        }
        let list = find(
            &diff,
            "response-property-removed",
            "GET /v1/payment_intents",
            "$.data[].charges",
        );
        assert_eq!(
            list.location
                .field_path
                .property_chain()
                .collect::<Vec<_>>(),
            ["data", "charges"]
        );
        assert_eq!(
            list.location.surface.operation_id(),
            Some("GetPaymentIntents")
        );
    }

    #[test]
    fn latest_charge_replacement_is_additive() {
        let diff = upgrade();
        for surface in INTENT_ENDPOINTS {
            let change = find(
                &diff,
                "response-required-property-added",
                surface,
                "$.latest_charge",
            );
            assert_eq!(change.severity, Severity::Info);
        }
    }

    #[test]
    fn charge_refunds_no_longer_included_by_default() {
        let diff = upgrade();
        let optional = find(
            &diff,
            "response-property-became-optional",
            "GET /v1/charges/{charge}",
            "$.refunds",
        );
        let nullable = find(
            &diff,
            "response-became-nullable",
            "GET /v1/charges/{charge}",
            "$.refunds",
        );
        assert_eq!(
            (optional.severity, nullable.severity),
            (Severity::Breaking, Severity::Breaking)
        );
        assert_eq!(optional.location.schema.as_deref(), Some("charge"));
    }

    #[test]
    fn automatic_async_capture_method_is_risky_to_read_and_safe_to_send() {
        let diff = upgrade();
        let inbound = find(
            &diff,
            "response-enum-value-added",
            "GET /v1/payment_intents/{intent}",
            "$.capture_method",
        );
        assert_eq!(inbound.severity, Severity::Risky);
        assert_eq!(
            inbound.kind,
            ChangeKind::EnumValueAdded {
                value: json!("automatic_async")
            }
        );
        let outbound = find(
            &diff,
            "request-enum-value-added",
            "POST /v1/payment_intents",
            "$.capture_method",
        );
        assert_eq!(outbound.severity, Severity::Info);
        assert_eq!(
            outbound.location.part,
            ContractPart::RequestBody {
                media_type: Some("application/x-www-form-urlencoded".into())
            }
        );
    }

    #[test]
    fn legacy_refund_endpoint_removal_is_breaking() {
        let diff = upgrade();
        let removed = find(
            &diff,
            "operation-removed",
            "POST /v1/charges/{charge}/refund",
            "$",
        );
        assert_eq!(removed.severity, Severity::Breaking);
        assert_eq!(
            removed.location.surface.operation_id(),
            Some("PostChargesChargeRefund")
        );
        assert_eq!(
            removed.message,
            "POST /v1/charges/{charge}/refund was removed"
        );
    }

    #[test]
    fn upgrade_has_no_false_positives() {
        let diff = upgrade();
        assert_eq!(
            (diff.from_version.as_str(), diff.to_version.as_str()),
            ("2022-08-01", "2022-11-15")
        );
        assert_eq!(diff.title.as_deref(), Some("Stripe API"));
        let s = diff.summary();
        assert_eq!(
            (s.breaking, s.risky, s.info, s.operations_broken),
            (8, 5, 7, 7),
            "diff was:\n{}",
            dump(&diff)
        );
        assert_eq!(
            rules(&diff),
            [
                "operation-removed",
                "request-enum-value-added",
                "response-became-nullable",
                "response-enum-value-added",
                "response-property-became-optional",
                "response-property-removed",
                "response-required-property-added",
            ]
        );
    }

    #[test]
    fn messages_explain_the_change() {
        let diff = upgrade();
        let change = find(
            &diff,
            "response-property-removed",
            "GET /v1/payment_intents/{intent}",
            "$.charges",
        );
        assert_eq!(
            change.message,
            "$.charges in response 200 (application/json) was removed"
        );
        let enum_add = find(
            &diff,
            "request-enum-value-added",
            "POST /v1/payment_intents",
            "$.capture_method",
        );
        assert_eq!(
            enum_add.message,
            "enum value \"automatic_async\" was added to $.capture_method in request body (application/x-www-form-urlencoded)"
        );
    }

    #[test]
    fn diff_is_deterministic_and_serializable() {
        let first = upgrade();
        assert_eq!(first, upgrade());
        let json = serde_json::to_string(&first).unwrap();
        let back: SpecDiff = serde_json::from_str(&json).unwrap();
        assert_eq!(back, first);
    }

    #[test]
    fn identical_documents_have_no_changes() {
        let diff = gitgo_spec::diff(V2022_08_01.as_bytes(), V2022_08_01.as_bytes()).unwrap();
        assert!(diff.changes.is_empty(), "{}", dump(&diff));
        let doc = Document::parse(V2022_11_15.as_bytes()).unwrap();
        let same = diff_documents(
            &doc,
            &doc,
            &DiffOptions {
                follow_expansions: true,
                ..DiffOptions::default()
            },
        )
        .unwrap();
        assert!(same.changes.is_empty(), "{}", dump(&same));
    }
}

mod request_payloads {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn newly_required_body_param_breaks_create() {
        let diff = mutate(|d| {
            let required = node(
                d,
                &format!("{}/required", form("/v1/payment_intents", "post")),
            );
            required.as_array_mut().unwrap().push(json!("return_url"));
        });
        let change = only(&diff);
        assert_eq!(change.rule_id(), "request-property-became-required");
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(change.direction, Some(Direction::Outbound));
        assert_eq!(change.location.field_path.to_string(), "$.return_url");
    }

    #[test]
    fn new_required_body_param_breaks_and_new_optional_is_info() {
        let diff = mutate(|d| {
            let body = node(d, &form("/v1/payment_intents", "post"));
            object(&mut body["properties"])
                .insert("mandate_data".into(), json!({"type": "object"}));
            object(&mut body["properties"]).insert(
                "statement_descriptor".into(),
                json!({"maxLength": 22, "type": "string"}),
            );
            body["required"]
                .as_array_mut()
                .unwrap()
                .push(json!("mandate_data"));
        });
        let required = find(
            &diff,
            "request-required-property-added",
            "POST /v1/payment_intents",
            "$.mandate_data",
        );
        assert_eq!(required.severity, Severity::Breaking);
        let optional = find(
            &diff,
            "request-optional-property-added",
            "POST /v1/payment_intents",
            "$.statement_descriptor",
        );
        assert_eq!(optional.severity, Severity::Info);
    }

    #[test]
    fn removed_body_param_breaks_because_stripe_rejects_unknown_params() {
        let diff = mutate(|d| {
            object(&mut node(d, &form("/v1/payment_intents", "post"))["properties"])
                .remove("receipt_email");
        });
        let change = only(&diff);
        assert_eq!(change.rule_id(), "request-property-removed");
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(change.location.field_path.to_string(), "$.receipt_email");
    }

    #[test]
    fn removed_request_enum_value_breaks() {
        let diff = mutate(|d| {
            node(
                d,
                &format!(
                    "{}/properties/setup_future_usage/enum",
                    form("/v1/payment_intents", "post")
                ),
            )
            .as_array_mut()
            .unwrap()
            .retain(|v| v != "on_session");
        });
        let change = only(&diff);
        assert_eq!(change.rule_id(), "request-enum-value-removed");
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(
            change.kind,
            ChangeKind::EnumValueRemoved {
                value: json!("on_session")
            }
        );
    }

    #[test]
    fn dropping_the_empty_string_unset_variant_from_metadata_breaks() {
        let diff = mutate(|d| {
            *node(
                d,
                &format!(
                    "{}/properties/metadata",
                    form("/v1/payment_intents", "post")
                ),
            ) = json!({"additionalProperties": {"type": "string"}, "type": "object"});
        });
        let change = only(&diff);
        assert_eq!(change.rule_id(), "request-variant-removed");
        assert_eq!(
            change.kind,
            ChangeKind::VariantRemoved {
                variant: "string-enum".into()
            }
        );
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(change.location.field_path.to_string(), "$.metadata");
    }

    #[test]
    fn union_branch_type_regression_is_paired_not_reported_as_add_remove() {
        let diff = mutate(|d| {
            *node(
                d,
                &format!(
                    "{}/properties/off_session/anyOf/0",
                    form("/v1/payment_intents/{intent}/confirm", "post")
                ),
            ) = json!({"type": "integer"});
        });
        let change = only(&diff);
        assert_eq!(change.rule_id(), "request-type-changed");
        assert_eq!(
            change.kind,
            ChangeKind::TypeChanged {
                from: vec!["boolean".into()],
                to: vec!["integer".into()]
            }
        );
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(
            change.location.field_path.to_string(),
            "$.off_session<integer>"
        );
    }

    #[test]
    fn max_length_tightening_breaks_and_relaxing_is_info() {
        let pointer = format!(
            "{}/properties/description/maxLength",
            form("/v1/payment_intents", "post")
        );
        let tightened = mutate(|d| *node(d, &pointer) = json!(500));
        let change = only(&tightened);
        assert_eq!(change.rule_id(), "request-constraint-tightened");
        assert_eq!(
            change.kind,
            ChangeKind::ConstraintTightened {
                constraint: "maxLength".into(),
                from: Some(json!(1000)),
                to: Some(json!(500))
            }
        );
        assert_eq!(change.severity, Severity::Breaking);

        let relaxed = mutate(|d| *node(d, &pointer) = json!(5000));
        assert_eq!(only(&relaxed).rule_id(), "request-constraint-relaxed");
        assert_eq!(only(&relaxed).severity, Severity::Info);
    }

    #[test]
    fn amount_type_narrowing_breaks_and_widening_is_info() {
        let pointer = format!(
            "{}/properties/amount/type",
            form("/v1/payment_intents", "post")
        );
        let narrowed = mutate(|d| *node(d, &pointer) = json!("string"));
        assert_eq!(only(&narrowed).rule_id(), "request-type-changed");
        assert_eq!(only(&narrowed).severity, Severity::Breaking);

        let widened = mutate(|d| *node(d, &pointer) = json!("number"));
        assert_eq!(only(&widened).rule_id(), "request-type-changed");
        assert_eq!(only(&widened).severity, Severity::Info);
    }

    #[test]
    fn query_parameter_type_and_range_regressions_break() {
        let diff = mutate(|d| {
            let params = node(
                d,
                &format!("{}/parameters", operation("/v1/payment_intents", "get")),
            );
            let limit = params
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|p| p["name"] == "limit")
                .unwrap();
            limit["schema"] = json!({"type": "string", "maximum": 100});
        });
        let change = find(
            &diff,
            "request-type-changed",
            "GET /v1/payment_intents",
            "$",
        );
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(
            change.location.part,
            ContractPart::Parameter {
                location: ParamLocation::Query,
                name: "limit".into()
            }
        );
        let bound = find(
            &diff,
            "request-constraint-tightened",
            "GET /v1/payment_intents",
            "$",
        );
        assert_eq!(bound.severity, Severity::Breaking);
    }

    #[test]
    fn optional_query_param_becoming_required_breaks_and_removal_breaks() {
        let diff = mutate(|d| {
            let params = node(
                d,
                &format!("{}/parameters", operation("/v1/payment_intents", "get")),
            )
            .as_array_mut()
            .unwrap();
            params.iter_mut().find(|p| p["name"] == "customer").unwrap()["required"] = json!(true);
            params.retain(|p| p["name"] != "starting_after");
        });
        let required = find(
            &diff,
            "request-parameter-became-required",
            "GET /v1/payment_intents",
            "$",
        );
        assert_eq!(required.severity, Severity::Breaking);
        let removed = find(
            &diff,
            "request-parameter-removed",
            "GET /v1/payment_intents",
            "$",
        );
        assert_eq!(
            removed.location.part,
            ContractPart::Parameter {
                location: ParamLocation::Query,
                name: "starting_after".into()
            }
        );
        assert_eq!(removed.severity, Severity::Breaking);
    }

    #[test]
    fn new_required_header_breaks_and_header_names_are_case_insensitive() {
        let diff = mutate_both(
            |d| {
                object(node(d, &operation("/v1/payment_intents", "post"))).insert(
                    "parameters".into(),
                    json!([{"in": "header", "name": "stripe-version", "required": false, "schema": {"type": "string"}}]),
                );
            },
            |d| {
                *node(
                    d,
                    &format!("{}/parameters", operation("/v1/payment_intents", "post")),
                ) = json!([
                    {"in": "header", "name": "Stripe-Version", "required": false, "schema": {"type": "string"}},
                    {"in": "header", "name": "Idempotency-Key", "required": true, "schema": {"maxLength": 255, "type": "string"}}
                ]);
            },
        );
        let change = only(&diff);
        assert_eq!(change.rule_id(), "request-required-parameter-added");
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(
            change.location.part,
            ContractPart::Parameter {
                location: ParamLocation::Header,
                name: "Idempotency-Key".into()
            }
        );
    }

    #[test]
    fn renaming_path_parameters_is_not_a_change() {
        let diff = mutate(|d| {
            let paths = object(node(d, "/paths"));
            for (from, to) in [
                ("/v1/payment_intents/{intent}", "/v1/payment_intents/{id}"),
                (
                    "/v1/payment_intents/{intent}/confirm",
                    "/v1/payment_intents/{id}/confirm",
                ),
            ] {
                let mut item = paths.remove(from).unwrap();
                for op in object(&mut item).values_mut() {
                    for p in op["parameters"].as_array_mut().unwrap() {
                        if p["in"] == "path" {
                            p["name"] = json!("id");
                        }
                    }
                }
                paths.insert(to.into(), item);
            }
        });
        assert!(diff.changes.is_empty(), "{}", dump(&diff));
    }

    #[test]
    fn switching_from_form_encoding_to_json_breaks() {
        let diff = mutate(|d| {
            let content = object(node(
                d,
                &format!(
                    "{}/requestBody/content",
                    operation("/v1/payment_intents", "post")
                ),
            ));
            let form = content.remove("application/x-www-form-urlencoded").unwrap();
            content.insert("application/json".into(), form);
        });
        let removed = find(
            &diff,
            "request-media-type-removed",
            "POST /v1/payment_intents",
            "$",
        );
        assert_eq!(removed.severity, Severity::Breaking);
        assert_eq!(
            removed.location.part,
            ContractPart::RequestBody {
                media_type: Some("application/x-www-form-urlencoded".into())
            }
        );
        assert_eq!(
            find(
                &diff,
                "request-media-type-added",
                "POST /v1/payment_intents",
                "$"
            )
            .severity,
            Severity::Info
        );
    }

    #[test]
    fn body_becoming_required_breaks() {
        let diff = mutate(|d| {
            node(
                d,
                &format!(
                    "{}/requestBody",
                    operation("/v1/payment_intents/{intent}", "post")
                ),
            )["required"] = json!(true);
        });
        assert_eq!(only(&diff).rule_id(), "request-body-became-required");
        assert_eq!(only(&diff).severity, Severity::Breaking);
    }

    #[test]
    fn param_becoming_read_only_breaks_senders() {
        let diff = mutate(|d| {
            node(
                d,
                &format!(
                    "{}/properties/customer",
                    form("/v1/payment_intents", "post")
                ),
            )["readOnly"] = json!(true);
        });
        assert_eq!(only(&diff).rule_id(), "request-became-read-only");
        assert_eq!(only(&diff).severity, Severity::Breaking);
    }

    #[test]
    fn dropping_an_auth_scheme_breaks_every_operation() {
        let diff = mutate(|d| d["security"] = json!([{"bearerAuth": []}]));
        assert_eq!(diff.changes.len(), 9, "{}", dump(&diff));
        for change in &diff.changes {
            assert_eq!(change.rule_id(), "security-requirement-removed");
            assert_eq!(
                change.kind,
                ChangeKind::SecurityRequirementRemoved {
                    schemes: vec!["basicAuth".into()]
                }
            );
            assert_eq!(change.severity, Severity::Breaking);
        }
    }
}

mod response_payloads {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn field_becoming_nullable_breaks_readers() {
        let diff = mutate(|d| {
            node(
                d,
                &format!("{}/properties/amount_received", schema("payment_intent")),
            )["nullable"] = json!(true);
        });
        let change = find(
            &diff,
            "response-became-nullable",
            "GET /v1/payment_intents/{intent}",
            "$.amount_received",
        );
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(
            change.kind,
            ChangeKind::NullabilityChanged { nullable: true }
        );
        assert_eq!(
            diff.changes.len(),
            5,
            "list + 4 intent endpoints:\n{}",
            dump(&diff)
        );
    }

    #[test]
    fn nullable_wrapper_removed_is_info_for_readers() {
        let diff = mutate(|d| {
            *node(
                d,
                &format!("{}/properties/last_payment_error", schema("payment_intent")),
            ) = json!({"$ref": "#/components/schemas/api_errors"});
        });
        let change = find(
            &diff,
            "response-became-non-nullable",
            "GET /v1/payment_intents/{intent}",
            "$.last_payment_error",
        );
        assert_eq!(change.severity, Severity::Info);
    }

    #[test]
    fn response_type_changes_break_including_integer_widening() {
        let pointer = format!("{}/properties/created/type", schema("payment_intent"));
        let to_string = mutate(|d| *node(d, &pointer) = json!("string"));
        let change = find(
            &to_string,
            "response-type-changed",
            "GET /v1/payment_intents/{intent}",
            "$.created",
        );
        assert_eq!(change.severity, Severity::Breaking);

        let to_number = mutate(|d| *node(d, &pointer) = json!("number"));
        let change = find(
            &to_number,
            "response-type-changed",
            "GET /v1/payment_intents/{intent}",
            "$.created",
        );
        assert_eq!(
            change.severity,
            Severity::Breaking,
            "integer parsers break on fractional values"
        );
    }

    #[test]
    fn removed_response_enum_value_is_info() {
        let diff = mutate(|d| {
            node(
                d,
                &format!("{}/properties/status/enum", schema("payment_intent")),
            )
            .as_array_mut()
            .unwrap()
            .retain(|v| v != "requires_confirmation");
        });
        let change = find(
            &diff,
            "response-enum-value-removed",
            "GET /v1/payment_intents/{intent}",
            "$.status",
        );
        assert_eq!(change.severity, Severity::Info);
    }

    #[test]
    fn id_field_becoming_expandable_is_risky() {
        let diff = mutate_both(
            |d| {
                let pi = node(d, &schema("payment_intent"));
                object(&mut pi["properties"]).insert(
                    "on_behalf_of".into(),
                    json!({"maxLength": 5000, "nullable": true, "type": "string"}),
                );
                object(node(d, "/components/schemas")).insert(
                    "account".into(),
                    json!({"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}),
                );
            },
            |d| {
                *node(
                    d,
                    &format!("{}/properties/on_behalf_of", schema("payment_intent")),
                ) = json!({
                    "anyOf": [{"maxLength": 5000, "type": "string"}, {"$ref": "#/components/schemas/account"}],
                    "nullable": true,
                    "x-expansionResources": {"oneOf": [{"$ref": "#/components/schemas/account"}]}
                });
            },
        );
        let change = find(
            &diff,
            "response-variant-added",
            "GET /v1/payment_intents/{intent}",
            "$.on_behalf_of",
        );
        assert_eq!(
            change.kind,
            ChangeKind::VariantAdded {
                variant: "account".into()
            }
        );
        assert_eq!(change.severity, Severity::Risky);
        let sent = find(
            &diff,
            "response-variant-added",
            "POST /v1/payment_intents",
            "$.on_behalf_of",
        );
        assert_eq!(sent.severity, Severity::Risky);
    }

    #[test]
    fn nested_component_change_is_reported_with_full_path() {
        let diff = mutate(|d| {
            let address = node(d, &schema("address"));
            object(&mut address["properties"]).remove("line2");
            address["required"]
                .as_array_mut()
                .unwrap()
                .retain(|v| v != "line2");
        });
        let change = only(&diff);
        assert_eq!(change.rule_id(), "response-property-removed");
        assert_eq!(
            change.location.surface.to_string(),
            "GET /v1/customers/{customer}"
        );
        assert_eq!(
            change.location.field_path.to_string(),
            "$<customer>.address.line2"
        );
        assert_eq!(
            change
                .location
                .field_path
                .property_chain()
                .collect::<Vec<_>>(),
            ["address", "line2"]
        );
        assert_eq!(change.location.schema.as_deref(), Some("address"));
    }

    #[test]
    fn expandable_fields_are_only_followed_on_request() {
        let remove_email = |d: &mut Value| {
            let customer = node(d, &schema("customer"));
            object(&mut customer["properties"]).remove("email");
            customer["required"]
                .as_array_mut()
                .unwrap()
                .retain(|v| v != "email");
        };
        let shallow = mutate(remove_email);
        assert_eq!(
            only(&shallow).location.surface.to_string(),
            "GET /v1/customers/{customer}"
        );
        assert_eq!(
            only(&shallow).location.field_path.to_string(),
            "$<customer>.email"
        );

        let deep = mutate_with(
            &DiffOptions {
                follow_expansions: true,
                ..DiffOptions::default()
            },
            remove_email,
        );
        find(
            &deep,
            "response-property-removed",
            "GET /v1/customers/{customer}",
            "$<customer>.email",
        );
        find(
            &deep,
            "response-property-removed",
            "GET /v1/payment_intents/{intent}",
            "$.customer<customer>.email",
        );
        find(
            &deep,
            "response-property-removed",
            "GET /v1/payment_intents",
            "$.data[].customer<customer>.email",
        );
        find(
            &deep,
            "response-property-removed",
            "GET /v1/charges/{charge}",
            "$.customer<customer>.email",
        );
        find(
            &deep,
            "response-property-removed",
            "POST /v1/refunds",
            "$.charge<charge>.customer<customer>.email",
        );
    }

    #[test]
    fn recursive_resources_terminate_and_report_once_per_operation() {
        let options = DiffOptions {
            follow_expansions: true,
            ..DiffOptions::default()
        };
        let diff = mutate_with(&options, |d| {
            let sub = node(d, &schema("subscription"));
            object(&mut sub["properties"]).remove("status");
            sub["required"]
                .as_array_mut()
                .unwrap()
                .retain(|v| v != "status");
        });
        let mut per_surface = std::collections::BTreeMap::<String, usize>::new();
        for change in &diff.changes {
            assert_eq!(change.rule_id(), "response-property-removed");
            *per_surface
                .entry(change.location.surface.to_string())
                .or_default() += 1;
        }
        assert!(per_surface.values().all(|n| *n == 1), "{per_surface:?}");
        assert_eq!(
            per_surface.len(),
            9,
            "every operation reaches subscriptions through customer:\n{}",
            dump(&diff)
        );
        find(
            &diff,
            "response-property-removed",
            "GET /v1/customers/{customer}",
            "$<customer>.subscriptions.data[].status",
        );
    }

    #[test]
    fn success_status_removal_breaks_error_status_removal_does_not() {
        let diff = mutate(|d| {
            let responses = object(node(
                d,
                &format!("{}/responses", operation("/v1/charges/{charge}", "get")),
            ));
            let ok = responses.remove("200").unwrap();
            responses.insert("202".into(), ok);
            responses.remove("default");
        });
        let by_status = |status: &str| -> Vec<(String, Severity)> {
            diff.changes
                .iter()
                .filter(|c| matches!(&c.location.part, ContractPart::Response { status: s, media_type: None } if s == status))
                .map(|c| (c.rule_id(), c.severity))
                .collect()
        };
        assert_eq!(
            by_status("200"),
            [("response-status-removed".to_owned(), Severity::Breaking)]
        );
        assert_eq!(
            by_status("202"),
            [("response-status-added".to_owned(), Severity::Risky)]
        );
        assert_eq!(
            by_status("default"),
            [("response-status-removed".to_owned(), Severity::Info)]
        );
        assert_eq!(diff.changes.len(), 3, "{}", dump(&diff));
    }

    #[test]
    fn response_media_type_removal_breaks() {
        let diff = mutate(|d| {
            let content = object(node(
                d,
                &format!(
                    "{}/responses/200/content",
                    operation("/v1/charges/{charge}", "get")
                ),
            ));
            let json = content.remove("application/json").unwrap();
            content.insert("application/vnd.stripe+json".into(), json);
        });
        assert_eq!(
            find(
                &diff,
                "response-media-type-removed",
                "GET /v1/charges/{charge}",
                "$"
            )
            .severity,
            Severity::Breaking
        );
    }

    #[test]
    fn required_response_header_removal_breaks() {
        let header = json!({"required": true, "schema": {"maxLength": 255, "type": "string"}});
        let diff = mutate_both(
            |d| {
                object(node(d, &format!("{}/responses/200", operation("/v1/charges/{charge}", "get"))))
                    .insert("headers".into(), json!({"Request-Id": header.clone(), "Stripe-Version": {"schema": {"type": "string"}}}));
            },
            |d| {
                *node(
                    d,
                    &format!(
                        "{}/responses/200/headers",
                        operation("/v1/charges/{charge}", "get")
                    ),
                ) = json!({"stripe-version": {"schema": {"type": "string"}}});
            },
        );
        let change = only(&diff);
        assert_eq!(change.rule_id(), "response-header-removed");
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(
            change.location.part,
            ContractPart::ResponseHeader {
                status: "200".into(),
                name: "Request-Id".into()
            }
        );
    }

    #[test]
    fn deprecations_are_risky() {
        let diff = mutate(|d| {
            node(d, &operation("/v1/charges/{charge}", "get"))["deprecated"] = json!(true);
            node(
                d,
                &format!(
                    "{}/properties/confirmation_method",
                    schema("payment_intent")
                ),
            )["deprecated"] = json!(true);
            let params = node(
                d,
                &format!("{}/parameters", operation("/v1/payment_intents", "get")),
            );
            params
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|p| p["name"] == "starting_after")
                .unwrap()["deprecated"] = json!(true);
        });
        assert_eq!(
            find(
                &diff,
                "operation-deprecated",
                "GET /v1/charges/{charge}",
                "$"
            )
            .severity,
            Severity::Risky
        );
        assert_eq!(
            find(
                &diff,
                "request-parameter-deprecated",
                "GET /v1/payment_intents",
                "$"
            )
            .severity,
            Severity::Risky
        );
        let property = find(
            &diff,
            "response-property-deprecated",
            "GET /v1/payment_intents/{intent}",
            "$.confirmation_method",
        );
        assert_eq!(property.severity, Severity::Risky);
    }

    #[test]
    fn write_only_property_is_ignored_in_responses() {
        let diff = mutate_both(
            |d| {
                let pi = node(d, &schema("payment_intent"));
                object(&mut pi["properties"]).insert(
                    "secret_hint".into(),
                    json!({"type": "string", "writeOnly": true}),
                );
            },
            |d| {
                object(&mut node(d, &schema("payment_intent"))["properties"]).remove("secret_hint");
            },
        );
        assert!(diff.changes.is_empty(), "{}", dump(&diff));
    }
}

mod dialects_and_options {
    use super::*;
    use pretty_assertions::assert_eq;

    /// Rewrite every 3.0 `nullable: true` into its 3.1 form.
    fn to_openapi_3_1(value: &mut Value) {
        match value {
            Value::Object(map) => {
                if map.remove("nullable") == Some(Value::Bool(true)) {
                    if let Some(Value::String(t)) = map.get("type").cloned() {
                        map.insert("type".into(), json!([t, "null"]));
                    } else if let Some(Value::Array(any_of)) = map.get_mut("anyOf") {
                        any_of.push(json!({"type": "null"}));
                    } else if let Some(Value::Array(values)) = map.get_mut("enum") {
                        values.push(Value::Null);
                    }
                }
                map.values_mut().for_each(to_openapi_3_1);
            }
            Value::Array(items) => items.iter_mut().for_each(to_openapi_3_1),
            _ => {}
        }
    }

    #[test]
    fn openapi_3_1_nullable_forms_match_3_0() {
        let mut v31 = base();
        to_openapi_3_1(&mut v31);
        v31["openapi"] = json!("3.1.0");
        assert!(
            !serde_json::to_string(&v31)
                .unwrap()
                .contains("\"nullable\"")
        );
        let diff = diff_with(
            base(),
            v31,
            &DiffOptions {
                follow_expansions: true,
                ..DiffOptions::default()
            },
        );
        assert!(diff.changes.is_empty(), "{}", dump(&diff));
    }

    #[test]
    fn yaml_and_json_documents_are_equivalent() {
        let yaml = gitgo_spec::to_yaml_string(&base());
        let diff = gitgo_spec::diff(V2022_08_01.as_bytes(), yaml.as_bytes()).unwrap();
        assert!(diff.changes.is_empty(), "{}", dump(&diff));
        let upgrade = gitgo_spec::diff(yaml.as_bytes(), V2022_11_15.as_bytes()).unwrap();
        assert_eq!(upgrade.summary().breaking, 8);
    }

    #[test]
    fn webhook_payloads_use_inbound_severity() {
        let spec = |payload: Value, hooks: &[&str]| {
            let mut webhooks = Map::new();
            for hook in hooks {
                webhooks.insert((*hook).into(), json!({"post": {
                    "operationId": format!("webhook_{}", hook.replace('.', "_")),
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/event"}}}},
                    "responses": {"200": {"description": "Acknowledge receipt."}}
                }}));
            }
            json!({
                "openapi": "3.1.0",
                "info": {"title": "Stripe events", "version": "2024-06-20"},
                "webhooks": webhooks,
                "components": {"schemas": {"event": payload}}
            })
        };
        let event = |types: Value, with_livemode: bool| {
            let mut props = json!({"id": {"type": "string"}, "type": {"type": "string", "enum": types}, "livemode": {"type": "boolean"}});
            if !with_livemode {
                object(&mut props).remove("livemode");
            }
            json!({"type": "object", "required": ["id", "type", "livemode"], "properties": props})
        };
        let old = spec(
            event(json!(["payment_intent.succeeded"]), true),
            &["payment_intent.succeeded", "charge.refunded"],
        );
        let new = spec(
            event(
                json!([
                    "payment_intent.succeeded",
                    "payment_intent.partially_funded"
                ]),
                false,
            ),
            &["payment_intent.succeeded"],
        );
        let diff = diff_with(old, new, &DiffOptions::default());

        let removed_field = find(
            &diff,
            "webhook-request-property-removed",
            "webhook payment_intent.succeeded (POST)",
            "$.livemode",
        );
        assert_eq!(removed_field.severity, Severity::Breaking);
        assert_eq!(removed_field.direction, Some(Direction::Inbound));
        let new_type = find(
            &diff,
            "webhook-request-enum-value-added",
            "webhook payment_intent.succeeded (POST)",
            "$.type",
        );
        assert_eq!(new_type.severity, Severity::Risky);
        let gone = find(
            &diff,
            "webhook-operation-removed",
            "webhook charge.refunded (POST)",
            "$",
        );
        assert_eq!(gone.severity, Severity::Breaking);
        assert!(matches!(
            &gone.location.surface,
            Surface::Webhook {
                method: HttpMethod::Post,
                ..
            }
        ));
    }

    #[test]
    fn all_of_composition_is_merged() {
        let spec = |base_props: Value| {
            json!({
                "openapi": "3.0.3",
                "info": {"title": "Stripe", "version": "x"},
                "paths": {"/v2/refunds/{id}": {"get": {"responses": {"200": {"description": "ok",
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/refund_v2"}}}}}}}},
                "components": {"schemas": {
                    "resource": {"type": "object", "required": ["id", "object"], "properties": base_props},
                    "refund_v2": {"allOf": [
                        {"$ref": "#/components/schemas/resource"},
                        {"type": "object", "required": ["amount"], "properties": {"amount": {"type": "integer"}}}
                    ]}
                }}
            })
        };
        let diff = diff_with(
            spec(json!({"id": {"type": "string"}, "object": {"type": "string"}})),
            spec(json!({"id": {"type": "string"}})),
            &DiffOptions::default(),
        );
        let change = only(&diff);
        assert_eq!(change.rule_id(), "response-property-removed");
        assert_eq!(change.location.field_path.to_string(), "$.object");
        assert_eq!(change.location.schema.as_deref(), Some("refund_v2"));
    }

    #[test]
    fn include_info_false_keeps_only_actionable_changes() {
        let options = DiffOptions {
            include_info: false,
            ..DiffOptions::default()
        };
        let diff = diff_with(base(), serde_json::from_str(V2022_11_15).unwrap(), &options);
        assert!(diff.changes.iter().all(|c| c.severity >= Severity::Risky));
        assert_eq!(diff.changes.len(), 13);
    }

    #[test]
    fn component_depth_limit_stops_descent() {
        let options = DiffOptions {
            max_component_depth: Some(0),
            ..DiffOptions::default()
        };
        let diff = mutate_with(&options, |d| {
            object(&mut node(d, &schema("address"))["properties"]).remove("line2");
        });
        assert!(diff.changes.is_empty(), "{}", dump(&diff));
    }

    #[test]
    fn invalid_documents_are_rejected() {
        let unresolved = {
            let mut new = base();
            *node(
                &mut new,
                &format!("{}/properties/outcome", schema("charge")),
            ) = json!({"$ref": "#/components/schemas/missing"});
            try_diff(base(), new, &DiffOptions::default())
        };
        assert_eq!(
            unresolved.unwrap_err(),
            SpecError::UnresolvedRef("#/components/schemas/missing".into())
        );

        let external = {
            let mut new = base();
            *node(
                &mut new,
                &format!("{}/properties/outcome", schema("charge")),
            ) = json!({"$ref": "outcome.yaml#/Outcome"});
            try_diff(base(), new, &DiffOptions::default())
        };
        assert!(matches!(external, Err(SpecError::ExternalRef(_))));

        assert!(matches!(
            gitgo_spec::diff(br#"{"swagger": "2.0"}"#, V2022_08_01.as_bytes()),
            Err(SpecError::UnsupportedVersion(_))
        ));
        assert!(matches!(
            gitgo_spec::diff(b"{not json", V2022_08_01.as_bytes()),
            Err(SpecError::Parse { format: "JSON", .. })
        ));
    }

    #[test]
    fn dense_cyclic_component_graph_is_linear() {
        const NODES: usize = 400;
        const OPERATIONS: usize = 150;
        let spec = |drop_last_id: bool| {
            let mut schemas = Map::new();
            for i in 0..NODES {
                let r = |j: usize| json!({"$ref": format!("#/components/schemas/node_{j}")});
                let mut props = json!({
                    "id": {"type": "string"},
                    "next": r((i + 1) % NODES),
                    "skip": r((i * 7 + 3) % NODES),
                    "root": r(0),
                    "children": {"type": "array", "items": r((i + 11) % NODES)}
                });
                if drop_last_id && i == NODES - 1 {
                    object(&mut props).remove("id");
                }
                schemas.insert(
                    format!("node_{i}"),
                    json!({"type": "object", "properties": props}),
                );
            }
            let mut paths = Map::new();
            for i in 0..OPERATIONS {
                paths.insert(format!("/v1/nodes_{i}/{{id}}"), json!({"get": {"responses": {"200": {"description": "ok",
                    "content": {"application/json": {"schema": {"$ref": format!("#/components/schemas/node_{i}")}}}}}}}));
            }
            json!({"openapi": "3.0.0", "info": {"title": "graph", "version": "1"}, "paths": paths, "components": {"schemas": schemas}})
        };
        let started = std::time::Instant::now();
        let diff = diff_with(spec(false), spec(true), &DiffOptions::default());
        assert_eq!(diff.changes.len(), OPERATIONS, "one report per operation");
        assert!(
            diff.changes
                .iter()
                .all(|c| c.rule_id() == "response-property-removed")
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "took {:?}",
            started.elapsed()
        );
    }
}
