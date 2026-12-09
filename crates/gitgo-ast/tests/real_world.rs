//! Regressions from running `gitgo bump` on public repositories moving from
//! Stripe API 2022-08-01 / 2023-10-16 to 2025-03-31.basil. The specs here
//! keep only the shapes of Stripe's own descriptions that each case needs.
//!
//! * documenso: `packages/ee` imports the client from the `@documenso/lib`
//!   workspace package; none of its calls were found.
//! * stripe-samples/subscription-use-cases: `invoices.retrieveUpcoming` and
//!   `Invoice.upcoming` (`GET /v1/invoices/upcoming`, removed in basil) did
//!   not resolve to an operation.
//! * `inv.lines.data.map((l) => l.plan?.id)`: the read of the removed
//!   invoice line `plan` inside an array callback was missed.
//! * stripe-samples (legacy usage sample): `expand: ['payment_intent']` on
//!   an invoice; basil removed `invoice.payment_intent`, so the request
//!   fails, and the expand list was never read.
//! * gitgo-scenario-action-node (an internal test repository): a webhook
//!   handler reads `invoice.subscription` from `event.data.object` under
//!   `event.type === 'invoice.payment_succeeded'`; basil removed it.
//! * stripe-samples/subscription-use-cases (fixed-price, legacy usage):
//!   `const dataObject = event.data.object;` above `switch (event.type)`,
//!   then `dataObject['subscription']` and `dataObject['payment_intent']`
//!   under `case 'invoice.payment_succeeded'`; basil removed both.
//! * vercel/nextjs-subscription-payments: `cancel_at_period_end` became
//!   nullable and optional, reported as two breaking changes on one read.
//! * documenso (`sync-stripe-customer-subscription.ts:174`): the
//!   subscription reaches `handleLiveSubscription` as a destructured option
//!   typed `subscription: Stripe.Subscription`; its `current_period_end`
//!   read was missed. nextjs-subscription-payments types its helpers'
//!   parameters the same way (`product: Stripe.Product`).

mod common;

use std::fmt::Write as _;

use common::TempDir;
use gitgo_ast::{OperationIndex, ScanOptions, ScanReport, scan_repo};
use gitgo_core::{ChangeKind, Impact, Severity, SpecDiff, VecSink};
use gitgo_spec::Document;
use serde_json::{Value, json};

fn get(schema: &str) -> Value {
    json!({"get": {
        "parameters": [],
        "responses": {"200": {"description": "ok", "content": {"application/json": {
            "schema": {"$ref": format!("#/components/schemas/{schema}")}
        }}}}
    }})
}

fn post(schema: &str) -> Value {
    json!({"post": {
        "requestBody": {"content": {"application/x-www-form-urlencoded": {
            "schema": {"type": "object", "properties": {"quantity": {"type": "integer"}}}
        }}},
        "responses": {"200": {"description": "ok", "content": {"application/json": {
            "schema": {"$ref": format!("#/components/schemas/{schema}")}
        }}}}
    }})
}

/// Stripe 2023-10-16 (`old`) or 2025-03-31.basil (`!old`), cut down.
fn stripe(old: bool) -> Vec<u8> {
    let mut line = json!({"type": "object", "required": ["id"], "properties": {
        "id": {"type": "string"},
        "amount": {"type": "integer"}
    }});
    let mut subscription = json!({"type": "object", "required": ["id", "cancel_at_period_end"], "properties": {
        "id": {"type": "string"},
        "cancel_at_period_end": {"type": "boolean"}
    }});
    let mut payment_types = vec!["card"];
    if !old {
        payment_types.extend(["alma", "amazon_pay", "twint"]);
    }
    let mut paths = json!({
        "/v1/payment_methods/{payment_method}": get("payment_method"),
        "/v1/invoices/{invoice}": get("invoice"),
        "/v1/subscriptions/{subscription_exposed_id}": get("subscription"),
        "/v1/subscriptions": {"get": {"responses": {"200": {"description": "ok"}}}}
    });
    let mut invoice = json!({"type": "object", "required": ["id", "lines"], "properties": {
        "id": {"type": "string"},
        "lines": {"type": "object", "required": ["data"], "properties": {
            "data": {"type": "array", "items": {"$ref": "#/components/schemas/line_item"}}
        }}
    }});
    if old {
        invoice["properties"]["subscription"] = json!({"nullable": true, "type": "string"});
        invoice["properties"]["payment_intent"] = json!({"nullable": true,
            "anyOf": [{"type": "string"}, {"type": "object", "properties": {"id": {"type": "string"}}}]});
        line["properties"]["plan"] = json!({"type": "object", "nullable": true,
            "properties": {"id": {"type": "string"}}});
        subscription["properties"]["current_period_end"] = json!({"type": "integer"});
        subscription["required"]
            .as_array_mut()
            .expect("array")
            .push(json!("current_period_end"));
        paths["/v1/invoices/upcoming"] = get("invoice");
        paths["/v1/subscription_items/{subscription_item}/usage_records"] = post("usage_record");
    } else {
        subscription["required"] = json!(["id"]);
        subscription["properties"]["cancel_at_period_end"] =
            json!({"type": "boolean", "nullable": true});
    }
    let version = if old {
        "2023-10-16"
    } else {
        "2025-03-31.basil"
    };
    let doc = json!({
        "openapi": "3.0.0",
        "info": {"title": "Stripe API", "version": version},
        "paths": paths,
        "components": {"schemas": {
            "invoice": invoice,
            "line_item": line,
            "payment_method": {"type": "object", "required": ["id", "type"], "properties": {
                "id": {"type": "string"},
                "type": {"type": "string", "enum": payment_types}
            }},
            "subscription": subscription,
            "usage_record": {"type": "object", "properties": {"id": {"type": "string"}}}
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
        scan_id: "real-world".into(),
        diff: Some(diff),
        index,
        ..ScanOptions::default()
    };
    scan_repo(dir.path(), &options, &VecSink::new())
}

/// `file:line severity message` per impact.
fn lines(impacts: &[Impact]) -> Vec<String> {
    impacts
        .iter()
        .map(|i| {
            let span = i.focus();
            format!(
                "{}:{} {} {}",
                span.file,
                span.start.line + 1,
                i.change.severity,
                i.change.message
            )
        })
        .collect()
}

fn hits<'a>(impacts: &'a [Impact], file: &str, needle: &str) -> Vec<&'a Impact> {
    impacts
        .iter()
        .filter(|i| i.focus().file == file && i.change.message.contains(needle))
        .collect()
}

#[test]
fn workspace_package_imports_are_followed() {
    let dir = TempDir::new("workspace");
    dir.write(
        "packages/lib/server-only/stripe/index.ts",
        "import Stripe from 'stripe';\n\nexport const stripe = new Stripe(process.env.KEY ?? '', {\n  apiVersion: '2023-10-16',\n});\n\nexport { Stripe };\n",
    );
    dir.write(
        "packages/ee/server-only/stripe/sync-stripe-customer-subscription.ts",
        "import { type Stripe, stripe } from '@documenso/lib/server-only/stripe';\n\nexport const periodEnd = async (id: string) => {\n  const subscription = await stripe.subscriptions.retrieve(id);\n  return new Date(subscription.current_period_end * 1000);\n};\n",
    );
    let report = scan(&dir);
    let file = "packages/ee/server-only/stripe/sync-stripe-customer-subscription.ts";
    assert!(
        report
            .usages
            .iter()
            .any(|u| u.span.file == file && u.operation.is_some()),
        "{:#?}",
        report.usages
    );
    let found = hits(&report.impacts, file, "current_period_end");
    assert_eq!(found.len(), 1, "{:#?}", lines(&report.impacts));
    assert_eq!(found[0].change.severity, Severity::Breaking);
}

#[test]
fn collection_methods_resolve_to_their_operation() {
    let dir = TempDir::new("upcoming");
    dir.write(
        "server/node/server.js",
        "const stripe = require('stripe')(process.env.KEY, { apiVersion: '2023-10-16' });\n\nasync function preview(customer) {\n  const invoice = await stripe.invoices.retrieveUpcoming({ customer });\n  return invoice.id;\n}\n\nmodule.exports = { preview };\n",
    );
    dir.write(
        "server/python/server.py",
        "import stripe\n\nstripe.api_version = '2023-10-16'\n\n\ndef preview(customer):\n    invoice = stripe.Invoice.upcoming(customer=customer)\n    return invoice.id\n",
    );
    let report = scan(&dir);
    for file in ["server/node/server.js", "server/python/server.py"] {
        let removed: Vec<_> = report
            .impacts
            .iter()
            .filter(|i| {
                i.focus().file == file
                    && matches!(i.change.kind, ChangeKind::OperationRemoved)
                    && i.change.message.contains("/v1/invoices/upcoming")
            })
            .collect();
        assert_eq!(removed.len(), 1, "{file}: {:#?}", lines(&report.impacts));
    }
}

#[test]
fn reads_inside_array_callbacks_count() {
    let dir = TempDir::new("callbacks");
    dir.write(
        "src/billing.ts",
        "import Stripe from 'stripe';\n\nconst stripe = new Stripe(process.env.KEY!);\n\nexport async function invoicePlans(id: string) {\n  const inv = await stripe.invoices.retrieve(id);\n  return inv.lines.data.map((l) => l.plan?.id);\n}\n\nexport async function amounts(id: string) {\n  const inv = await stripe.invoices.retrieve(id);\n  inv.lines.data.forEach(({ amount }) => console.log(amount));\n}\n",
    );
    let report = scan(&dir);
    let plan = hits(&report.impacts, "src/billing.ts", "plan");
    assert_eq!(plan.len(), 1, "{:#?}", lines(&report.impacts));
    assert_eq!(plan[0].focus().start.line + 1, 7);
    assert_eq!(plan[0].change.severity, Severity::Breaking);
    // `amount` did not change: nothing on line 12.
    assert!(
        report
            .impacts
            .iter()
            .all(|i| i.focus().start.line + 1 != 12),
        "{:#?}",
        lines(&report.impacts)
    );
}

#[test]
fn a_field_that_became_nullable_and_optional_is_one_finding() {
    let dir = TempDir::new("nullable");
    dir.write(
        "utils/admin.ts",
        "import Stripe from 'stripe';\n\nconst stripe = new Stripe(process.env.KEY!);\n\nexport async function copy(id: string) {\n  const subscription = await stripe.subscriptions.retrieve(id);\n  return { cancel_at_period_end: subscription.cancel_at_period_end };\n}\n",
    );
    let report = scan(&dir);
    let found = hits(&report.impacts, "utils/admin.ts", "cancel_at_period_end");
    assert_eq!(found.len(), 1, "{:#?}", lines(&report.impacts));
    assert!(
        found[0]
            .change
            .message
            .ends_with("can now be null or absent"),
        "{}",
        found[0].change.message
    );
}

#[test]
fn expanded_fields_count_as_reads() {
    let dir = TempDir::new("expand");
    dir.write(
        "server/node/server.js",
        "const stripe = require('stripe')(process.env.KEY, { apiVersion: '2023-10-16' });\n\nasync function invoice(id) {\n  return stripe.invoices.retrieve(id, {\n    expand: ['payment_intent'],\n  });\n}\n\nmodule.exports = { invoice };\n",
    );
    dir.write(
        "server/python/server.py",
        "import stripe\n\nstripe.api_version = '2023-10-16'\n\n\ndef invoice(invoice_id):\n    return stripe.Invoice.retrieve(\n        invoice_id,\n        expand=['payment_intent'],\n    )\n",
    );
    let report = scan(&dir);
    for (file, line) in [("server/node/server.js", 5), ("server/python/server.py", 9)] {
        let found = hits(&report.impacts, file, "payment_intent");
        assert_eq!(found.len(), 1, "{file}: {:#?}", lines(&report.impacts));
        assert_eq!(found[0].focus().start.line + 1, line, "{file}");
        assert_eq!(found[0].change.severity, Severity::Breaking);
    }
}

#[test]
fn webhook_event_objects_are_checked_like_responses() {
    let dir = TempDir::new("webhook");
    dir.write(
        "src/webhooks.ts",
        "import Stripe from 'stripe';\n\nconst stripe = new Stripe(process.env.KEY!);\n\nexport async function handle(body: string, sig: string) {\n  let event: Stripe.Event;\n  event = stripe.webhooks.constructEvent(body, sig, process.env.SECRET!);\n  if (event.type === 'invoice.payment_succeeded') {\n    const invoice = event.data.object;\n    const subscriptionId = invoice.subscription as string;\n    console.log(invoice.id, subscriptionId);\n  }\n  switch (event.type) {\n    case 'invoice.paid': {\n      console.log(event.data.object.subscription);\n      break;\n    }\n  }\n  if (event.type !== 'invoice.created') {\n    console.log((event.data.object as Stripe.Invoice).subscription);\n  }\n}\n",
    );
    let report = scan(&dir);
    let found = hits(&report.impacts, "src/webhooks.ts", "$.subscription");
    let at: Vec<u32> = found.iter().map(|i| i.focus().start.line + 1).collect();
    assert_eq!(at, vec![10, 15], "{:#?}", lines(&report.impacts));
    assert!(
        found
            .iter()
            .all(|i| i.change.severity == Severity::Breaking)
    );
    // `invoice.id` did not change; the negated comparison guards nothing.
    assert!(
        report
            .impacts
            .iter()
            .all(|i| ![11, 20].contains(&(i.focus().start.line + 1))),
        "{:#?}",
        lines(&report.impacts)
    );
}

#[test]
fn webhook_objects_bound_before_the_dispatch_are_followed() {
    let dir = TempDir::new("webhook-alias");
    // stripe-samples/subscription-use-cases fixed-price-subscriptions/server/node/server.js:
    // a client from `require('stripe')(key)`, which alone did not count as
    // binding Stripe, so no event dispatch in the file was read.
    dir.write(
        "server/node/server.js",
        "const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY, { apiVersion: '2022-08-01' });\n\n\n\napp.post('/webhook', bodyParser.raw({ type: 'application/json' }), async (req, res) => {\n  let event;\n  try {\n    event = stripe.webhooks.constructEvent(req.body, req.header('Stripe-Signature'), process.env.SECRET);\n  } catch (err) {\n    return res.sendStatus(400);\n  }\n  // Extract the object from the event.\n  const dataObject = event.data.object;\n  switch (event.type) {\n    case 'invoice.payment_succeeded':\n      if (dataObject['billing_reason'] == 'subscription_create') {\n        const subscription_id = dataObject['subscription'];\n        const payment_intent_id = dataObject['payment_intent'];\n        console.log(subscription_id, payment_intent_id);\n      }\n      break;\n    case 'customer.subscription.deleted':\n      console.log(dataObject.id);\n      break;\n  }\n  res.sendStatus(200);\n});\n",
    );
    let report = scan(&dir);
    for (needle, line) in [("$.subscription ", 17), ("$.payment_intent ", 18)] {
        let found = hits(&report.impacts, "server/node/server.js", needle);
        assert_eq!(found.len(), 1, "{needle}: {:#?}", lines(&report.impacts));
        assert_eq!(found[0].focus().start.line + 1, line, "{needle}");
        assert_eq!(found[0].change.severity, Severity::Breaking);
    }
    // The other case reads only `id`, which did not change.
    assert!(
        report
            .impacts
            .iter()
            .all(|i| i.focus().start.line + 1 != 23),
        "{:#?}",
        lines(&report.impacts)
    );
}

/// The engine review of 2026-12-01 (internal repros in
/// `review-r2/mk/wh` and `mk/near`). A name bound to `event.data.object` in
/// one `case {}` or `if {}` made same-named variables in later branches
/// count as the event's object: lines 48 and 61 read database rows and were
/// reported as `current_period_end` reads. The other shapes were missed:
/// `||` guards (9), an early return (16), `const { type, data } = event`
/// (23), `let o; o = event.data.object` (70), `const { object } =
/// event.data` (79).
#[test]
fn webhook_branches_bind_names_by_block() {
    let dir = TempDir::new("webhook-blocks");
    dir.write(
        "src/stripe.ts",
        "import Stripe from 'stripe';\nexport const stripe = new Stripe(process.env.KEY!, { apiVersion: '2023-10-16' });\n",
    );
    dir.write("src/webhooks.ts", "import Stripe from 'stripe';\nimport { stripe } from './stripe';\n\ndeclare const db: any;\n\nexport async function orGuard(event: Stripe.Event) {\n  if (event.type === 'invoice.paid' || event.type === 'invoice.payment_succeeded') {\n    const invoice = event.data.object;\n    console.log(invoice.subscription);\n  }\n}\n\nexport async function earlyReturn(event: Stripe.Event) {\n  if (event.type !== 'invoice.paid') return;\n  const invoice = event.data.object;\n  console.log(invoice.subscription);\n}\n\nexport async function destructured(event: Stripe.Event) {\n  const { type, data } = event;\n  switch (type) {\n    case 'invoice.paid':\n      console.log(data.object.subscription);\n      break;\n  }\n}\n\nexport async function asyncConstruct(body: string, sig: string) {\n  const event = await stripe.webhooks.constructEventAsync(body, sig, 'whsec');\n  switch (event.type) {\n    case 'invoice.paid': {\n      const inv = event.data.object;\n      console.log(inv.subscription);\n      break;\n    }\n  }\n}\n\nexport async function sameNameAcrossCases(event: Stripe.Event) {\n  switch (event.type) {\n    case 'invoice.paid': {\n      const obj = event.data.object;\n      console.log(obj.id);\n      break;\n    }\n    case 'customer.subscription.updated': {\n      const obj = await db.subscriptions.findOne({ id: 'x' });\n      console.log(obj.current_period_end);\n      break;\n    }\n  }\n}\n\nexport async function sameNameAcrossIfs(event: Stripe.Event) {\n  if (event.type === 'invoice.paid') {\n    const row = event.data.object;\n    console.log(row.id);\n  }\n  if (event.type === 'customer.subscription.deleted') {\n    const row = await db.rows.findOne({ id: 'x' });\n    console.log(row.current_period_end);\n  }\n}\n\nexport async function assignedBefore(event: Stripe.Event) {\n  let dataObject;\n  dataObject = event.data.object;\n  switch (event.type) {\n    case 'invoice.paid':\n      console.log(dataObject.subscription);\n      break;\n  }\n}\n\nexport async function destructuredObject(event: Stripe.Event) {\n  const { object } = event.data;\n  switch (event.type) {\n    case 'invoice.paid':\n      console.log(object.subscription);\n      break;\n  }\n}\n");
    let report = scan(&dir);
    let at = |needle: &str| {
        let mut at: Vec<u32> = hits(&report.impacts, "src/webhooks.ts", needle)
            .iter()
            .map(|i| i.focus().start.line + 1)
            .collect();
        at.sort_unstable();
        at
    };
    assert_eq!(
        at("$.subscription "),
        [9, 16, 23, 33, 70, 79],
        "{:#?}",
        lines(&report.impacts)
    );
    assert!(
        at("$.current_period_end").is_empty(),
        "{:#?}",
        lines(&report.impacts)
    );
}

/// The same review: with one alias above the switch and a same-named
/// binding in every case, the reads grew with the square of the number of
/// cases (500 cases: 41 s, 8.2 GB).
#[test]
fn webhook_reads_grow_with_the_number_of_cases() {
    let cases = 300;
    let mut src = String::from(
        "import Stripe from 'stripe';\n\nexport function handle(event: Stripe.Event) {\n  const dataObject = event.data.object;\n  switch (event.type) {\n",
    );
    for i in 0..cases {
        let name = if i % 2 == 0 {
            "invoice.paid"
        } else {
            "customer.subscription.updated"
        };
        write!(
            src,
            "    case '{name}': {{\n      const obj = event.data.object;\n      console.log(obj.id, dataObject.id);\n      break;\n    }}\n"
        )
        .unwrap();
    }
    src.push_str("  }\n}\n");
    let dir = TempDir::new("webhook-many");
    dir.write("src/webhooks.ts", &src);
    let report = scan(&dir);
    let reads: usize = report.usages.iter().map(|u| u.response_fields.len()).sum();
    assert!(reads <= 3 * cases, "{reads} reads for {cases} cases");
}

#[test]
fn values_typed_as_stripe_objects_are_checked() {
    let dir = TempDir::new("typed");
    dir.write(
        "packages/lib/server-only/stripe/index.ts",
        "import Stripe from 'stripe';\n\nexport const stripe = new Stripe(process.env.KEY ?? '', {\n  apiVersion: '2023-10-16',\n});\n\nexport { Stripe };\n",
    );
    let file = "packages/ee/server-only/stripe/sync-stripe-customer-subscription.ts";
    dir.write(
        file,
        "import { type Stripe, stripe } from '@documenso/lib/server-only/stripe';

const LIVE: Stripe.Subscription.Status[] = ['active', 'trialing'];

type HandleLiveSubscriptionOptions = {
  organisation: { id: string };
  subscription: Stripe.Subscription;
  customerId: string;
};

const handleLiveSubscription = async ({
  organisation,
  subscription,
  customerId,
}: HandleLiveSubscriptionOptions) => {
  const periodEnd = new Date(subscription.current_period_end * 1000);
  return { id: organisation.id, customerId, periodEnd, sub: subscription.id };
};

export const renewal = (sub: Stripe.Subscription | null) => sub?.current_period_end;

type Row = { current_period_end: number };
export const local = ({ current_period_end }: Row, other: Row) =>
  current_period_end + other.current_period_end;

export { handleLiveSubscription, LIVE };
",
    );
    let report = scan(&dir);
    let mut found: Vec<String> = hits(&report.impacts, file, "current_period_end")
        .iter()
        .map(|i| format!("{}:{}", i.focus().start.line + 1, i.change.severity))
        .collect();
    found.sort();
    assert_eq!(
        found,
        ["16:breaking", "20:breaking"],
        "{:#?}",
        lines(&report.impacts)
    );
}

/// One finding per changed field per place in the code. A variable typed
/// `Stripe.Subscription` that holds a `subscriptions.retrieve` result is
/// both a call and a typed value; its `current_period_end` read is one
/// finding, not one per way it was matched.
#[test]
fn one_finding_per_field_per_read() {
    let dir = TempDir::new("one-per-read");
    let file = "src/billing.ts";
    dir.write(
        file,
        "import Stripe from 'stripe';

const stripe = new Stripe(process.env.KEY!, { apiVersion: '2023-10-16' });

export async function periodEnd(id: string) {
  const subscription: Stripe.Subscription = await stripe.subscriptions.retrieve(id);
  return subscription.current_period_end;
}
",
    );
    let report = scan(&dir);
    let found = hits(&report.impacts, file, "current_period_end");
    assert_eq!(found.len(), 1, "{:#?}", lines(&report.impacts));
    assert_eq!(found[0].focus().start.line + 1, 7);
    assert_eq!(found[0].usage.kind, gitgo_core::UsageKind::Call);
}

/// nextjs-subscription-payments `utils/supabase/admin.ts`: the helper takes
/// `payment_method: Stripe.PaymentMethod` and reads `payment_method.type`.
/// basil added 16 payment method types; that read is one finding listing
/// them, not 16. The repository's own read indexes the payment method with
/// its type, which is not reported at all (`harmless_uses.rs`).
#[test]
fn values_added_to_one_enum_are_one_finding_per_read() {
    let dir = TempDir::new("enum-merge");
    let file = "utils/supabase/admin.ts";
    dir.write(
        file,
        "import Stripe from 'stripe';

const stripe = new Stripe(process.env.KEY!, { apiVersion: '2023-10-16' });

const copyBillingDetails = async (uuid: string, payment_method: Stripe.PaymentMethod) => {
  return { uuid, kind: payment_method.type };
};

export { copyBillingDetails, stripe };
",
    );
    let report = scan(&dir);
    let found = hits(&report.impacts, file, "enum value");
    assert_eq!(found.len(), 1, "{:#?}", lines(&report.impacts));
    assert_eq!(found[0].focus().start.line + 1, 6);
    assert_eq!(
        found[0].change.kind,
        ChangeKind::EnumValueAdded {
            value: json!(["alma", "amazon_pay", "twint"])
        }
    );
    assert_eq!(found[0].change.severity, Severity::Risky);
}

/// `file:line` of each impact in `file` on the field named `leaf`.
fn reads_of(impacts: &[Impact], file: &str, leaf: &str) -> Vec<usize> {
    let mut lines: Vec<usize> = impacts
        .iter()
        .filter(|i| {
            i.focus().file == file && i.change.location.field_path.leaf_property() == Some(leaf)
        })
        .map(|i| i.focus().start.line as usize + 1)
        .collect();
    lines.sort_unstable();
    lines.dedup();
    lines
}

/// Values typed as Stripe objects in the ways real code types them:
/// arrays, casts outside webhook handlers, types imported by name from
/// the package, and types declared in another file. Only `Stripe.X`
/// annotations on plain values were followed.
#[test]
fn typed_values_in_arrays_casts_imports_and_other_files() {
    let dir = TempDir::new("typed-more");
    dir.write(
        "src/types.ts",
        "import type Stripe from 'stripe';

export interface BillingProps {
  subscription: Stripe.Subscription;
  invoices: Stripe.Invoice[];
}

export type Sub = Stripe.Subscription;
",
    );
    let file = "src/billing.ts";
    dir.write(
        file,
        "import Stripe from 'stripe';
import type { Subscription, Invoice } from 'stripe';
import type { BillingProps, Sub } from './types';

export const ends = (subs: Stripe.Subscription[]) => subs.map((s) => s.current_period_end);
export function first(list: Array<Invoice>) {
  return list[0].subscription;
}
export const named = (s: Subscription) => s.current_period_end;
export async function fromApi(res: Response) {
  const sub = (await res.json()) as Stripe.Subscription;
  return sub.current_period_end;
}
export const cast = (x: unknown) => (x as Stripe.Subscription).current_period_end;
export function props({ subscription, invoices }: BillingProps) {
  return [subscription.current_period_end, invoices.map((i) => i.subscription)];
}
export const aliased = (s: Sub) => s.current_period_end;
export function whole(p: BillingProps) {
  return p.subscription.current_period_end;
}
export const counted = (subs: Stripe.Subscription[]) => subs.length;
",
    );
    let report = scan(&dir);
    assert_eq!(
        reads_of(&report.impacts, file, "current_period_end"),
        [5, 9, 12, 14, 16, 18, 20],
        "{:#?}",
        lines(&report.impacts)
    );
    assert_eq!(
        reads_of(&report.impacts, file, "subscription"),
        [7, 16],
        "{:#?}",
        lines(&report.impacts)
    );
}

/// boxyhq/saas-starter-kit (`pages/api/webhooks/stripe.ts`): `switch
/// (event.type)` passes the event to `handleSubscriptionUpdated(event)`,
/// which destructures `current_period_end` from `event.data.object as
/// Stripe.Subscription`. The cast was skipped as an event object and the
/// handler never reads the type, so the upgrade to basil passed clean.
/// Where the function does read the type, the type decides, as before.
#[test]
fn event_object_casts_in_handlers_that_never_read_the_type() {
    let dir = TempDir::new("cast-handlers");
    let file = "pages/api/webhooks/stripe.ts";
    dir.write(
        file,
        "import Stripe from 'stripe';

const stripe = new Stripe('sk');

export async function POST(body: string, sig: string) {
  const event = stripe.webhooks.constructEvent(body, sig, 'whsec');
  switch (event.type) {
    case 'customer.subscription.updated':
      await updated(event);
      break;
    case 'customer.subscription.deleted':
      console.log((event.data.object as Stripe.Subscription).id);
      break;
  }
}

async function updated(event: Stripe.Event) {
  const { id, current_period_end } = event.data.object as Stripe.Subscription;
  console.log(id, current_period_end);
}

export const created = (e: Stripe.Event) => {
  const sub = e.data.object as Stripe.Subscription;
  return sub.current_period_end;
};

export function guarded(event: Stripe.Event) {
  if (event.type === 'invoice.paid') {
    const sub = event.data.object as Stripe.Subscription;
    console.log(sub.current_period_end);
  }
}

export function nested(event: Stripe.Event) {
  const { type } = event;
  switch (type) {
    case 'invoice.paid':
      return [1].map(() => (event.data.object as Stripe.Subscription).current_period_end);
  }
}
",
    );
    let report = scan(&dir);
    assert_eq!(
        reads_of(&report.impacts, file, "current_period_end"),
        [18, 24],
        "{:#?}",
        lines(&report.impacts)
    );
}

/// rallly (`apps/web/src/features/billing/webhook/mutations.ts`): the
/// client is built by `createStripeClient` in the `@rallly/billing`
/// workspace package, cached by a lazy `getStripe()` in a file that never
/// imports `stripe`, and the webhook handlers read `current_period_start` /
/// `current_period_end` from `getExpandedSubscription(id)`, a local helper
/// that returns `getStripe().subscriptions.retrieve(id, ...)`. The import
/// scan skipped `@scope/pkg` imports, so `getStripe` was never known to
/// return a client; and neither the call on its result nor the helper's
/// return was followed. The upgrade to basil reported none of the 8 reads.
#[test]
fn calls_on_a_factory_result_and_helpers_that_return_them() {
    let dir = TempDir::new("factory-result");
    dir.write(
        "packages/billing/src/index.ts",
        "export * from './lib/stripe';\n",
    );
    dir.write(
        "packages/billing/src/lib/stripe.ts",
        "import Stripe from 'stripe';

export type { Stripe } from 'stripe';

export function createStripeClient({ secretKey }: { secretKey: string }) {
  return new Stripe(secretKey, { apiVersion: '2025-03-31.basil' });
}
",
    );
    dir.write(
        "apps/web/src/service.ts",
        "import type { Stripe } from '@acme/billing';
import { createStripeClient } from '@acme/billing';

let client: Stripe | undefined;

export function getStripe() {
  if (!client) {
    client = createStripeClient({ secretKey: 'sk' });
  }
  return client;
}
",
    );
    let file = "apps/web/src/mutations.ts";
    dir.write(
        file,
        "import { getStripe } from './service';

async function getExpanded(id: string) {
  return getStripe().subscriptions.retrieve(id, { expand: ['items'] });
}

const load = (id: string) => getStripe().subscriptions.retrieve(id);

export async function direct(id: string) {
  const sub = await getStripe().subscriptions.retrieve(id);
  return sub.current_period_end;
}

export async function updated(id: string) {
  const subscription = await getExpanded(id);
  return { end: subscription.current_period_end };
}

export async function arrow(id: string) {
  const { current_period_end } = await load(id);
  return current_period_end;
}

function unrelated() {
  return { subscriptions: { retrieve: (id: string) => ({ current_period_end: 0 }) } };
}

export function local(id: string) {
  return unrelated().subscriptions.retrieve(id).current_period_end;
}
",
    );
    let report = scan(&dir);
    assert_eq!(
        reads_of(&report.impacts, file, "current_period_end"),
        [11, 16, 20],
        "{:#?}",
        lines(&report.impacts)
    );
}

/// Dokploy's shape: an expandable value typed `Stripe.Invoice | string |
/// null`, read after a `typeof` guard, and a retrieve whose missing object
/// is caught with `.catch(() => null)`. A union of two Stripe objects stays
/// unknown.
#[test]
fn expandable_unions_and_caught_retrieves_are_read() {
    let dir = TempDir::new("expandable-union");
    let file = "server/billing.ts";
    dir.write(
        file,
        "import Stripe from 'stripe';

const stripe = new Stripe('sk', { apiVersion: '2025-03-31.basil' });

export const refund = async (invoice: Stripe.Invoice | string | null) => {
  if (!invoice || typeof invoice === 'string') return;
  return invoice.payment_intent;
};

export const renews = (sub: string | Stripe.Subscription) =>
  typeof sub === 'string' ? 0 : sub.current_period_end;

export async function cancel(id: string) {
  const sub = await stripe.subscriptions.retrieve(id).catch(() => null);
  return sub?.current_period_end;
}

export const either = (x: Stripe.Subscription | Stripe.Invoice) =>
  (x as { current_period_end?: number }).current_period_end;
",
    );
    let report = scan(&dir);
    assert_eq!(
        reads_of(&report.impacts, file, "payment_intent"),
        [7],
        "{:#?}",
        lines(&report.impacts)
    );
    assert_eq!(
        reads_of(&report.impacts, file, "current_period_end"),
        [11, 15],
        "{:#?}",
        lines(&report.impacts)
    );
}

/// Python type hints: `sub: stripe.Subscription`, a class imported from
/// `stripe`, `Optional[...]`, lists and annotated variables.
#[test]
fn python_values_typed_as_stripe_objects_are_checked() {
    let dir = TempDir::new("typed-python");
    let file = "app/billing.py";
    dir.write(
        file,
        "import stripe
from stripe import Subscription
from typing import List, Optional


def ends(sub: stripe.Subscription) -> int:
    return sub.current_period_end


def maybe(sub: Optional[Subscription] = None):
    return sub[\"current_period_end\"]


def each(invoices: List[stripe.Invoice]):
    for inv in invoices:
        print(inv.subscription)


def annotated(fetch):
    sub: \"stripe.Subscription\" = fetch()
    return sub.get(\"current_period_end\")


def untyped(sub):
    return sub.current_period_end
",
    );
    let report = scan(&dir);
    assert_eq!(
        reads_of(&report.impacts, file, "current_period_end"),
        [7, 11, 21],
        "{:#?}",
        lines(&report.impacts)
    );
    assert_eq!(
        reads_of(&report.impacts, file, "subscription"),
        [16],
        "{:#?}",
        lines(&report.impacts)
    );
}

/// Stripe's Python samples dispatch through variables (`event_type =
/// event['type']`, `data_object = data['object']`, set from the raw request
/// when no secret is configured) and read the event's object there. Neither
/// the dispatch nor the reads were followed.
#[test]
fn python_webhook_dispatch_and_event_object_reads() {
    let dir = TempDir::new("webhook-python");
    let file = "server/webhooks.py";
    dir.write(
        file,
        "import stripe


def handle(payload, sig):
    if sig:
        event = stripe.Webhook.construct_event(payload, sig, \"whsec\")
        data = event[\"data\"]
        event_type = event[\"type\"]
    else:
        data = payload[\"data\"]
        event_type = payload[\"type\"]
    data_object = data[\"object\"]

    if event_type == \"invoice.paid\":
        print(data_object[\"subscription\"])
    elif event_type == \"customer.subscription.updated\" or event_type == \"customer.subscription.created\":
        print(data_object[\"current_period_end\"])
    if event[\"type\"] != \"invoice.payment_failed\":
        return
    print(event.data.object.subscription)


def matched(payload, sig):
    event = stripe.Webhook.construct_event(payload, sig, \"whsec\")
    match event.type:
        case \"invoice.paid\":
            print(event.data.object.subscription)
        case \"customer.subscription.deleted\":
            print(event[\"data\"][\"object\"][\"current_period_end\"])


def unverified(event):
    if event[\"type\"] == \"invoice.paid\":
        print(event[\"data\"][\"object\"][\"subscription\"])
",
    );
    let report = scan(&dir);
    assert_eq!(
        reads_of(&report.impacts, file, "subscription"),
        [15, 20, 27],
        "{:#?}",
        lines(&report.impacts)
    );
    assert_eq!(
        reads_of(&report.impacts, file, "current_period_end"),
        [17, 29],
        "{:#?}",
        lines(&report.impacts)
    );
}
