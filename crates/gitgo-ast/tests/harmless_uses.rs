//! Enum value changes that the code around a use makes harmless, from the
//! dev sweeps' false positives, next to the uses that must still be
//! reported:
//!
//! * documenso `sync-stripe-customer-subscription.ts:172`:
//!   `subscription.status === 'trialing'` was reported as "status can now
//!   be paused". A new value takes the same branch as every other value
//!   that is not `'trialing'`.
//! * vercel/nextjs-subscription-payments `admin.ts:205` and rallly
//!   `mutations.ts:149`: `payment_method[payment_method.type]` was reported
//!   as "type can now be alma, ...". A new type indexes its own sub-object.
//! * saleor `stripe_api.py:203`: `PaymentMethod.list(type="card")` was a
//!   BREAKING "`card_present` was removed from query parameter type", and
//!   rallly `invoice-pending-prorations.ts:200`:
//!   `pending_invoice_items_behavior: "include"` a BREAKING
//!   "`include_and_require` was removed". Neither request sends a removed
//!   value.

mod common;

use common::TempDir;
use gitgo_ast::{OperationIndex, ScanOptions, ScanReport, scan_repo};
use gitgo_core::{Impact, SpecDiff, VecSink};
use gitgo_spec::Document;
use serde_json::{Value, json};

fn get(schema: &str, parameters: &Value) -> Value {
    json!({"get": {
        "parameters": parameters,
        "responses": {"200": {"description": "ok", "content": {"application/json": {
            "schema": {"$ref": format!("#/components/schemas/{schema}")}
        }}}}
    }})
}

/// A cut-down Stripe description: `old` before the enum changes, else after.
fn stripe(old: bool) -> Vec<u8> {
    let mut statuses = vec!["active", "canceled", "trialing"];
    let mut types = vec!["card"];
    let mut listed = vec!["card"];
    let mut behaviors = vec!["exclude", "include"];
    if old {
        listed.push("card_present");
        behaviors.push("include_and_require");
    } else {
        statuses.push("paused");
        types.extend(["alma", "amazon_pay"]);
    }
    let doc = json!({
        "openapi": "3.0.0",
        "info": {"title": "Stripe API", "version": if old { "2023-10-16" } else { "2025-03-31.basil" }},
        "paths": {
            "/v1/subscriptions/{subscription_exposed_id}": get("subscription", &json!([])),
            "/v1/payment_methods/{payment_method}": get("payment_method", &json!([])),
            "/v1/payment_methods": get("payment_method", &json!([
                {"name": "customer", "in": "query", "schema": {"type": "string"}},
                {"name": "type", "in": "query", "schema": {"type": "string", "enum": listed}}
            ])),
            "/v1/invoices": {"post": {
                "requestBody": {"content": {"application/x-www-form-urlencoded": {
                    "schema": {"type": "object", "properties": {
                        "customer": {"type": "string"},
                        "pending_invoice_items_behavior": {"type": "string", "enum": behaviors}
                    }}
                }}},
                "responses": {"200": {"description": "ok", "content": {"application/json": {
                    "schema": {"$ref": "#/components/schemas/invoice"}
                }}}}
            }}
        },
        "components": {"schemas": {
            "subscription": {"type": "object", "required": ["id", "status"], "properties": {
                "id": {"type": "string"},
                "status": {"type": "string", "enum": statuses}
            }},
            "payment_method": {"type": "object", "required": ["id", "type"], "properties": {
                "id": {"type": "string"},
                "type": {"type": "string", "enum": types}
            }},
            "invoice": {"type": "object", "properties": {"id": {"type": "string"}}}
        }}
    });
    serde_json::to_vec(&doc).expect("serialize")
}

fn scan(dir: &TempDir) -> ScanReport {
    let (old, new) = (stripe(true), stripe(false));
    let diff: SpecDiff = gitgo_spec::diff(&old, &new).expect("specs diff");
    let mut index = OperationIndex::from_document(&Document::parse(&old).expect("old parses"));
    index.merge(OperationIndex::from_document(
        &Document::parse(&new).expect("new parses"),
    ));
    let options = ScanOptions {
        scan_id: "harmless-uses".into(),
        diff: Some(diff),
        index,
        ..ScanOptions::default()
    };
    scan_repo(dir.path(), &options, &VecSink::new())
}

/// One-based lines of the enum value findings in `file`.
fn enum_lines(impacts: &[Impact], file: &str) -> Vec<u32> {
    let mut lines: Vec<u32> = impacts
        .iter()
        .filter(|i| i.focus().file == file && i.change.kind.code().starts_with("enum-value"))
        .map(|i| i.focus().start.line + 1)
        .collect();
    lines.sort_unstable();
    lines
}

fn all(impacts: &[Impact]) -> Vec<String> {
    impacts
        .iter()
        .map(|i| format!("{} {}", i.focus(), i.change.message))
        .collect()
}

#[test]
fn a_status_compared_with_another_literal_is_not_reported() {
    let dir = TempDir::new("harmless-compare");
    let file = "src/subscription.ts";
    dir.write(
        file,
        "import Stripe from 'stripe';

const stripe = new Stripe(process.env.KEY!, { apiVersion: '2023-10-16' });

export async function check(id: string) {
  const subscription = await stripe.subscriptions.retrieve(id);
  const trialing = subscription.status === 'trialing' && subscription.id;
  const open = 'canceled' !== (subscription.status as string);
  const paused = subscription.status === 'paused';
  const live = ['active', 'trialing'].includes(subscription.status);
  return { trialing, open, paused, live };
}
",
    );
    let report = scan(&dir);
    // 7 and 8 compare with other literals; 9 with the new value, and 10 is
    // a set the new value is not in: both kept.
    assert_eq!(
        enum_lines(&report.impacts, file),
        [9, 10],
        "{:#?}",
        all(&report.impacts)
    );
}

#[test]
fn a_type_used_as_a_key_into_its_own_object_is_not_reported() {
    let dir = TempDir::new("harmless-key");
    let file = "src/payment_method.ts";
    dir.write(
        file,
        "import Stripe from 'stripe';

const stripe = new Stripe(process.env.KEY!, { apiVersion: '2023-10-16' });
const labels: Record<string, string> = { card: 'Card' };

export async function copy(id: string) {
  const payment_method = await stripe.paymentMethods.retrieve(id);
  return {
    details: { ...payment_method[payment_method.type] },
    data: payment_method[payment_method.type as string],
    label: labels[payment_method.type],
    kind: payment_method.type,
  };
}
",
    );
    let report = scan(&dir);
    // 9 and 10 index the payment method itself; 11 looks the type up
    // elsewhere and 12 stores it: both kept.
    assert_eq!(
        enum_lines(&report.impacts, file),
        [11, 12],
        "{:#?}",
        all(&report.impacts)
    );
}

#[test]
fn a_literal_argument_that_is_not_a_removed_value_is_not_reported() {
    let dir = TempDir::new("harmless-argument");
    let file = "src/invoices.ts";
    dir.write(
        file,
        "import Stripe from 'stripe';

const stripe = new Stripe(process.env.KEY!, { apiVersion: '2023-10-16' });

export async function draft(customer: string, behavior: 'include' | 'exclude') {
  await stripe.invoices.create({ customer, pending_invoice_items_behavior: 'include' });
  await stripe.invoices.create({ customer, pending_invoice_items_behavior: 'include_and_require' });
  await stripe.invoices.create({ customer, pending_invoice_items_behavior: behavior });
}
",
    );
    let report = scan(&dir);
    // 6 sends a value that stays; 7 sends the removed one and 8 a value
    // GitGo cannot see: both kept.
    assert_eq!(
        enum_lines(&report.impacts, file),
        [7, 8],
        "{:#?}",
        all(&report.impacts)
    );
}

#[test]
fn python_literal_arguments_and_comparisons() {
    let dir = TempDir::new("harmless-python");
    let file = "payments/stripe_api.py";
    dir.write(
        file,
        "import stripe

stripe.api_version = \"2023-10-16\"


def cards(customer):
    return stripe.PaymentMethod.list(customer=customer, type=\"card\")


def present(customer):
    return stripe.PaymentMethod.list(customer=customer, type=\"card_present\")


def status(subscription_id):
    subscription = stripe.Subscription.retrieve(subscription_id)
    if subscription.status == \"trialing\":
        return 1
    if subscription.status in (\"active\", \"trialing\"):
        return 2
    return 3


def details(payment_method_id):
    payment_method = stripe.PaymentMethod.retrieve(payment_method_id)
    return payment_method[payment_method.type]
",
    );
    let report = scan(&dir);
    // 7 sends a value that stays, 16 compares with another literal, 25
    // indexes the payment method itself. 11 sends the removed value and 18
    // tests a set: kept.
    assert_eq!(
        enum_lines(&report.impacts, file),
        [11, 18],
        "{:#?}",
        all(&report.impacts)
    );
}
