//! SDK call → operation mapping, with a spec and by convention.

use gitgo_ast::{OperationIndex, detect, normalize_path, same_operation};
use gitgo_core::{HttpMethod, Language, OperationRef};
use gitgo_spec::Document;
use pretty_assertions::assert_eq;
use serde_json::json;

const V2022_08_01: &str = include_str!("../../gitgo-spec/tests/fixtures/stripe-2022-08-01.json");

fn resolved(index: &OperationIndex, sdk_path: &str) -> String {
    index
        .resolve_stripe(sdk_path)
        .map_or_else(|| "unresolved".to_owned(), |op| op.to_string())
}

/// A Stripe-shaped spec whose resources carry `x-stripeOperations`, including
/// mappings the naming convention would get wrong.
fn annotated_spec() -> Document {
    Document::from_value(json!({
        "openapi": "3.0.0",
        "info": {"title": "Stripe API", "version": "2024-06-20"},
        "paths": {
            "/v1/balance": {"get": {"responses": {}}},
            "/v1/checkout/sessions": {"post": {"responses": {}}},
            "/v1/checkout/sessions/{session}/line_items": {"get": {"responses": {}}},
            "/v1/invoices/upcoming": {"get": {"responses": {}}},
            "/v1/payment_intents/{intent}": {"get": {"responses": {}}}
        },
        "components": {"schemas": {
            "balance": {
                "x-resourceId": "balance",
                "x-stripeOperations": [
                    {"method_name": "retrieve", "method_on": "service", "method_type": "custom",
                     "operation": "get", "path": "/v1/balance"}
                ]
            },
            "checkout.session": {
                "x-resourceId": "checkout.session",
                "x-stripeOperations": [
                    {"method_name": "create", "method_on": "service", "method_type": "create",
                     "operation": "post", "path": "/v1/checkout/sessions"},
                    {"method_name": "list_line_items", "method_on": "service", "method_type": "custom",
                     "operation": "get", "path": "/v1/checkout/sessions/{session}/line_items"}
                ]
            },
            "invoice": {
                "x-stripeResource": {"class_name": "Invoice", "in_package": ""},
                "x-stripeOperations": [
                    {"method_name": "upcoming", "method_on": "service", "method_type": "custom",
                     "operation": "get", "path": "/v1/invoices/upcoming"}
                ]
            }
        }}
    }))
    .expect("valid spec")
}

#[test]
fn spec_operations_override_the_convention() {
    let index = OperationIndex::from_document(&annotated_spec());
    assert_eq!(index.sdk_method_count(), 4);
    assert_eq!(index.operation_count(), 5);
    // The convention would say GET /v1/balance/{id}.
    assert_eq!(resolved(&index, "balance.retrieve"), "GET /v1/balance");
    assert_eq!(
        resolved(&OperationIndex::new(), "balance.retrieve"),
        "GET /v1/balance/{id}"
    );
    // Node, Python and StripeClient spellings land on the same operation.
    for sdk_path in [
        "checkout.sessions.listLineItems",
        "checkout.Session.list_line_items",
        "v1.checkout.sessions.list_line_items",
    ] {
        assert_eq!(
            resolved(&index, sdk_path),
            "GET /v1/checkout/sessions/{session}/line_items",
            "{sdk_path}"
        );
    }
    // `x-stripeResource` names the resource when `x-resourceId` is absent.
    assert_eq!(
        resolved(&index, "invoices.upcoming"),
        "GET /v1/invoices/upcoming"
    );
    assert_eq!(
        resolved(&index, "Invoice.upcoming"),
        "GET /v1/invoices/upcoming"
    );
    // Without an annotation, the convention result takes the spec's template.
    assert_eq!(
        resolved(&index, "paymentIntents.retrieve"),
        "GET /v1/payment_intents/{intent}"
    );
}

#[test]
fn convention_alone_follows_stripe_naming() {
    let index = OperationIndex::default();
    let cases = [
        ("paymentIntents.create", "POST /v1/payment_intents"),
        ("paymentIntents.retrieve", "GET /v1/payment_intents/{id}"),
        ("paymentIntents.update", "POST /v1/payment_intents/{id}"),
        ("paymentIntents.list", "GET /v1/payment_intents"),
        ("customers.del", "DELETE /v1/customers/{id}"),
        ("customers.search", "GET /v1/customers/search"),
        (
            "paymentIntents.capture",
            "POST /v1/payment_intents/{id}/capture",
        ),
        (
            "paymentIntents.confirm",
            "POST /v1/payment_intents/{id}/confirm",
        ),
        ("setupIntents.cancel", "POST /v1/setup_intents/{id}/cancel"),
        ("checkout.sessions.create", "POST /v1/checkout/sessions"),
        (
            "billingPortal.sessions.create",
            "POST /v1/billing_portal/sessions",
        ),
        (
            "customers.createBalanceTransaction",
            "POST /v1/customers/{id}/balance_transactions",
        ),
        (
            "customers.listBalanceTransactions",
            "GET /v1/customers/{id}/balance_transactions",
        ),
        ("PaymentIntent.create", "POST /v1/payment_intents"),
        ("PaymentIntent.modify", "POST /v1/payment_intents/{id}"),
        (
            "PaymentIntent.retrieve_async",
            "GET /v1/payment_intents/{id}",
        ),
        ("SetupIntent.confirm", "POST /v1/setup_intents/{id}/confirm"),
        ("checkout.Session.create", "POST /v1/checkout/sessions"),
        (
            "payment_intents.cancel",
            "POST /v1/payment_intents/{id}/cancel",
        ),
        ("v1.customers.retrieve", "GET /v1/customers/{id}"),
        ("charges.refund", "POST /v1/charges/{id}/refund"),
        ("Charge.refund", "POST /v1/charges/{id}/refund"),
    ];
    for (sdk_path, operation) in cases {
        assert_eq!(resolved(&index, sdk_path), operation, "{sdk_path}");
    }
    assert_eq!(resolved(&index, "create"), "unresolved");
}

#[test]
fn convention_paths_take_the_spec_template_and_ignore_parameter_names() {
    let doc = Document::parse(V2022_08_01.as_bytes()).expect("fixture parses");
    let index = OperationIndex::from_document(&doc);
    assert_eq!(
        index.sdk_method_count(),
        0,
        "the fixture has no x-stripeOperations"
    );
    assert_eq!(
        resolved(&index, "charges.refund"),
        "POST /v1/charges/{charge}/refund"
    );
    assert_eq!(
        resolved(&index, "PaymentIntent.confirm"),
        "POST /v1/payment_intents/{intent}/confirm"
    );
    assert_eq!(
        resolved(&index, "customers.retrieve"),
        "GET /v1/customers/{customer}"
    );
    assert_eq!(
        index.template(HttpMethod::Get, "/v1/charges/{id}"),
        Some("/v1/charges/{charge}")
    );
    assert_eq!(
        normalize_path("/v1/charges/{charge}/refund"),
        "/v1/charges/{}/refund"
    );
    assert!(same_operation(
        &OperationRef {
            method: HttpMethod::Get,
            path: "/v1/payment_intents/{intent}".into()
        },
        &OperationRef {
            method: HttpMethod::Get,
            path: "/v1/payment_intents/{id}".into()
        },
    ));
}

#[test]
fn detection_uses_the_index() {
    let mut index = OperationIndex::from_document(&annotated_spec());
    index.merge(OperationIndex::from_document(
        &Document::parse(V2022_08_01.as_bytes()).expect("fixture parses"),
    ));
    let src = "import Stripe from 'stripe';\n\
               const stripe = new Stripe('sk');\n\
               const b = await stripe.balance.retrieve();\n\
               const pi = await stripe.paymentIntents.retrieve('pi_1');\n";
    let usages = detect(Language::TypeScript, "a.ts", src, &index);
    let ops: Vec<String> = usages
        .iter()
        .filter_map(|u| u.operation.as_ref().map(ToString::to_string))
        .collect();
    assert_eq!(ops, ["GET /v1/balance", "GET /v1/payment_intents/{intent}"]);
}
