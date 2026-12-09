//! Detection fixtures: one file per language and pattern. Every expected
//! usage is listed with its exact span text, zero-based start position,
//! resolved operation, request fields and response fields.

use gitgo_ast::{OperationIndex, detect};
use gitgo_core::{ApiUsage, FieldUse, Language, UsageKind};
use pretty_assertions::assert_eq;

struct Want {
    kind: UsageKind,
    sdk_path: &'static str,
    text: &'static str,
    at: (u32, u32),
    operation: Option<&'static str>,
    arguments: &'static [(&'static str, &'static str, (u32, u32))],
    responses: &'static [(&'static str, &'static str, (u32, u32))],
}

fn render(src: &str, fields: &[FieldUse]) -> Vec<(String, String, (u32, u32))> {
    fields
        .iter()
        .map(|f| {
            (
                f.path.to_string(),
                src[f.span.bytes.start..f.span.bytes.end].to_owned(),
                (f.span.start.line, f.span.start.column),
            )
        })
        .collect()
}

fn expected(fields: &[(&str, &str, (u32, u32))]) -> Vec<(String, String, (u32, u32))> {
    fields
        .iter()
        .map(|(p, t, at)| ((*p).to_owned(), (*t).to_owned(), *at))
        .collect()
}

fn check(language: Language, file: &str, src: &str, wants: &[Want]) -> Vec<ApiUsage> {
    let usages = detect(language, file, src, &OperationIndex::default());
    let summary: Vec<String> = usages
        .iter()
        .map(|u| {
            format!(
                "{:?} {} {:?}",
                u.kind,
                u.sdk_path,
                &src[u.span.bytes.start..u.span.bytes.end]
            )
        })
        .collect();
    assert_eq!(
        usages.len(),
        wants.len(),
        "usages found:\n{}",
        summary.join("\n")
    );
    for (usage, want) in usages.iter().zip(wants) {
        assert_eq!(usage.language, language);
        assert_eq!(usage.span.file, file);
        assert_eq!(
            (usage.kind, usage.sdk_path.as_str()),
            (want.kind, want.sdk_path)
        );
        assert_eq!(
            &src[usage.span.bytes.start..usage.span.bytes.end],
            want.text
        );
        assert_eq!(
            (usage.span.start.line, usage.span.start.column),
            want.at,
            "start of {}",
            want.text
        );
        let end_line = want.at.0 + u32::try_from(want.text.matches('\n').count()).unwrap();
        assert_eq!(usage.span.end.line, end_line, "end line of {}", want.text);
        assert_eq!(
            usage.operation.as_ref().map(ToString::to_string).as_deref(),
            want.operation,
            "operation of {}",
            want.text
        );
        assert_eq!(
            render(src, &usage.arguments),
            expected(want.arguments),
            "arguments of {}",
            want.text
        );
        assert_eq!(
            render(src, &usage.response_fields),
            expected(want.responses),
            "responses of {}",
            want.text
        );
    }
    usages
}

#[test]
fn ts_client_init() {
    let src = include_str!("fixtures/ts/client_init.ts");
    let usages = check(
        Language::TypeScript,
        "src/billing.ts",
        src,
        &[
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "Stripe",
                text: "new Stripe(process.env.STRIPE_SECRET_KEY!, {\n  apiVersion: '2022-08-01',\n  maxNetworkRetries: 2,\n})",
                at: (2, 22),
                operation: None,
                arguments: &[
                    ("$.apiVersion", "apiVersion", (3, 2)),
                    ("$.maxNetworkRetries", "maxNetworkRetries", (4, 2)),
                ],
                responses: &[],
            },
            Want {
                kind: UsageKind::VersionPin,
                sdk_path: "2022-08-01",
                text: "'2022-08-01'",
                at: (3, 14),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "Stripe",
                text: "new Stripe(key, { apiVersion: '2022-11-15' })",
                at: (11, 18),
                operation: None,
                arguments: &[("$.apiVersion", "apiVersion", (11, 36))],
                responses: &[],
            },
            Want {
                kind: UsageKind::VersionPin,
                sdk_path: "2022-11-15",
                text: "'2022-11-15'",
                at: (11, 48),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "refunds.create",
                text: "this.stripe.refunds.create({ charge })",
                at: (15, 11),
                operation: Some("POST /v1/refunds"),
                arguments: &[("$.charge", "charge", (15, 40))],
                responses: &[],
            },
        ],
    );
    assert!(usages.iter().all(|u| u.vendor == "stripe"));
}

#[test]
fn js_require() {
    let src = include_str!("fixtures/ts/require.js");
    let usages = check(
        Language::JavaScript,
        "lib/customers.js",
        src,
        &[
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "Stripe",
                text: "Stripe(process.env.STRIPE_KEY, { apiVersion: '2020-08-27' })",
                at: (1, 15),
                operation: None,
                arguments: &[("$.apiVersion", "apiVersion", (1, 48))],
                responses: &[],
            },
            Want {
                kind: UsageKind::VersionPin,
                sdk_path: "2020-08-27",
                text: "'2020-08-27'",
                at: (1, 60),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "require('stripe')",
                text: "require('stripe')('sk_test_123')",
                at: (2, 15),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "customers.create",
                text: "stripe.customers.create({ email, metadata: { source: 'web' } })",
                at: (5, 25),
                operation: Some("POST /v1/customers"),
                arguments: &[
                    ("$.email", "email", (5, 51)),
                    ("$.metadata", "metadata", (5, 58)),
                    ("$.metadata.source", "source", (5, 70)),
                ],
                responses: &[("$.id", "customer.id", (6, 35))],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "customers.retrieve",
                text: "legacy.customers.retrieve(customer.id)",
                at: (6, 9),
                operation: Some("GET /v1/customers/{id}"),
                arguments: &[],
                responses: &[],
            },
        ],
    );
    assert!(usages.iter().all(|u| u.vendor == "stripe"));
}

#[test]
fn ts_calls() {
    let src = include_str!("fixtures/ts/calls.ts");
    let usages = check(
        Language::TypeScript,
        "src/checkout.ts",
        src,
        &[
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "Stripe",
                text: "new Stripe('sk_test', { apiVersion: '2022-08-01' })",
                at: (2, 15),
                operation: None,
                arguments: &[("$.apiVersion", "apiVersion", (2, 39))],
                responses: &[],
            },
            Want {
                kind: UsageKind::VersionPin,
                sdk_path: "2022-08-01",
                text: "'2022-08-01'",
                at: (2, 51),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "paymentIntents.create",
                text: "stripe.paymentIntents.create({\n    amount: 2000,\n    currency: 'usd',\n    metadata: { orderId: '42' },\n    payment_method_types: ['card'],\n    shipping: { address: { line1: '1 Main St' }, name: 'A' },\n  })",
                at: (5, 23),
                operation: Some("POST /v1/payment_intents"),
                arguments: &[
                    ("$.amount", "amount", (6, 4)),
                    ("$.currency", "currency", (7, 4)),
                    ("$.metadata", "metadata", (8, 4)),
                    ("$.metadata.orderId", "orderId", (8, 16)),
                    ("$.payment_method_types", "payment_method_types", (9, 4)),
                    ("$.shipping", "shipping", (10, 4)),
                    ("$.shipping.address", "address", (10, 16)),
                    ("$.shipping.address.line1", "line1", (10, 27)),
                    ("$.shipping.name", "name", (10, 49)),
                ],
                responses: &[("$.id", "intent.id", (18, 13))],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "customers.retrieve",
                text: "stripe.customers.retrieve(customer, { expand: ['sources'] })",
                at: (12, 24),
                operation: Some("GET /v1/customers/{id}"),
                arguments: &[("$.expand", "expand", (12, 62))],
                // An expanded field is read from the response.
                responses: &[("$.sources", "'sources'", (12, 71))],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "checkout.sessions.create",
                text: "stripe.checkout.sessions.create({\n    line_items: [{ price: 'price_1', quantity: 1 }],\n    mode: 'payment',\n  })",
                at: (13, 24),
                operation: Some("POST /v1/checkout/sessions"),
                arguments: &[
                    ("$.line_items", "line_items", (14, 4)),
                    ("$.line_items[].price", "price", (14, 19)),
                    ("$.line_items[].quantity", "quantity", (14, 37)),
                    ("$.mode", "mode", (15, 4)),
                ],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "paymentIntents.confirm",
                text: "stripe.paymentIntents\n    .confirm(intent.id, { payment_method: 'pm_card_visa' })",
                at: (17, 2),
                operation: Some("POST /v1/payment_intents/{id}/confirm"),
                arguments: &[("$.payment_method", "payment_method", (18, 26))],
                responses: &[("$.status", "confirmed.status", (19, 37))],
            },
        ],
    );
    assert!(usages.iter().all(|u| u.vendor == "stripe"));
}

#[test]
fn ts_webhooks() {
    let src = include_str!("fixtures/ts/webhooks.ts");
    let usages = check(
        Language::TypeScript,
        "src/webhooks.ts",
        src,
        &[
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "Stripe",
                text: "new Stripe(process.env.KEY as string, { apiVersion: '2022-08-01' })",
                at: (2, 15),
                operation: None,
                arguments: &[("$.apiVersion", "apiVersion", (2, 55))],
                responses: &[],
            },
            Want {
                kind: UsageKind::VersionPin,
                sdk_path: "2022-08-01",
                text: "'2022-08-01'",
                at: (2, 67),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::WebhookHandler,
                sdk_path: "webhooks.constructEvent",
                text: "stripe.webhooks.constructEvent(body, signature, 'whsec_test')",
                at: (5, 16),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::WebhookHandler,
                sdk_path: "payment_intent.succeeded",
                text: "'payment_intent.succeeded'",
                at: (6, 21),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::WebhookHandler,
                sdk_path: "charge.refunded",
                text: "'charge.refunded'",
                at: (10, 9),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::WebhookHandler,
                sdk_path: "invoice.payment_failed",
                text: "'invoice.payment_failed'",
                at: (12, 9),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::WebhookHandler,
                sdk_path: "webhooks.constructEventAsync",
                text: "stripe.webhooks.constructEventAsync(raw, sig, 'whsec_test')",
                at: (20, 2),
                operation: None,
                arguments: &[],
                responses: &[],
            },
        ],
    );
    assert!(usages.iter().all(|u| u.vendor == "stripe"));
}

#[test]
fn ts_responses() {
    let src = include_str!("fixtures/ts/responses.ts");
    let usages = check(
        Language::TypeScript,
        "src/charges.ts",
        src,
        &[
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "Stripe",
                text: "new Stripe('sk_test', { apiVersion: '2022-08-01' })",
                at: (2, 15),
                operation: None,
                arguments: &[("$.apiVersion", "apiVersion", (2, 39))],
                responses: &[],
            },
            Want {
                kind: UsageKind::VersionPin,
                sdk_path: "2022-08-01",
                text: "'2022-08-01'",
                at: (2, 51),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "paymentIntents.retrieve",
                text: "stripe.paymentIntents.retrieve(id)",
                at: (5, 19),
                operation: Some("GET /v1/payment_intents/{id}"),
                arguments: &[],
                responses: &[("$.charges.data[].id", "pi.charges.data[0].id", (6, 19))],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "paymentIntents.retrieve",
                text: "stripe.paymentIntents.retrieve(id)",
                at: (7, 51),
                operation: Some("GET /v1/payment_intents/{id}"),
                arguments: &[],
                responses: &[
                    ("$.charges", "charges", (7, 10)),
                    ("$.latest_charge", "latest_charge", (7, 19)),
                    ("$.charges.total_count", "charges.total_count", (8, 14)),
                ],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "paymentIntents.retrieve",
                text: "stripe.paymentIntents.retrieve(id)",
                at: (9, 24),
                operation: Some("GET /v1/payment_intents/{id}"),
                arguments: &[],
                responses: &[(
                    "$.status",
                    "(await stripe.paymentIntents.retrieve(id)).status",
                    (9, 17),
                )],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "paymentIntents.list",
                text: "stripe.paymentIntents.list({ limit: 3 })",
                at: (10, 21),
                operation: Some("GET /v1/payment_intents"),
                arguments: &[("$.limit", "limit", (10, 50))],
                responses: &[
                    ("$.data", "list.data", (11, 21)),
                    ("$.data[].charges.url", "item.charges.url", (12, 16)),
                ],
            },
        ],
    );
    assert!(usages.iter().all(|u| u.vendor == "stripe"));
}

#[test]
fn tsx_server_action() {
    let src = include_str!("fixtures/ts/server_action.tsx");
    let usages = check(
        Language::Tsx,
        "app/receipt.tsx",
        src,
        &[
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "Stripe",
                text: "new Stripe(process.env.STRIPE_KEY!)",
                at: (2, 15),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "checkout.sessions.retrieve",
                text: "stripe.checkout.sessions.retrieve(id)",
                at: (5, 24),
                operation: Some("GET /v1/checkout/sessions/{id}"),
                arguments: &[],
                responses: &[(
                    "$.customer_details.email",
                    "session.customer_details?.email",
                    (6, 13),
                )],
            },
        ],
    );
    assert!(usages.iter().all(|u| u.vendor == "stripe"));
}

#[test]
fn py_module_calls() {
    let src = include_str!("fixtures/py/module_calls.py");
    let usages = check(
        Language::Python,
        "billing/intents.py",
        src,
        &[
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "api_key",
                text: "stripe.api_key = os.environ[\"STRIPE_SECRET_KEY\"]",
                at: (4, 0),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::VersionPin,
                sdk_path: "2022-08-01",
                text: "\"2022-08-01\"",
                at: (5, 21),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "PaymentIntent.create",
                text: "stripe.PaymentIntent.create(\n        amount=2000,\n        currency=\"usd\",\n        metadata={\"order_id\": order_id},\n        idempotency_key=\"key-1\",\n    )",
                at: (9, 11),
                operation: Some("POST /v1/payment_intents"),
                arguments: &[
                    ("$.amount", "amount", (10, 8)),
                    ("$.currency", "currency", (11, 8)),
                    ("$.metadata", "metadata", (12, 8)),
                    ("$.metadata.order_id", "\"order_id\"", (12, 18)),
                ],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "checkout.Session.list_line_items",
                text: "stripe.checkout.Session.list_line_items(session_id, limit=5)",
                at: (18, 11),
                operation: Some("GET /v1/checkout/sessions/{id}/line_items"),
                arguments: &[("$.limit", "limit", (18, 63))],
                responses: &[],
            },
        ],
    );
    assert!(usages.iter().all(|u| u.vendor == "stripe"));
}

#[test]
fn py_client() {
    let src = include_str!("fixtures/py/client.py");
    let usages = check(
        Language::Python,
        "billing/client.py",
        src,
        &[
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "StripeClient",
                text: "StripeClient(\"sk_test\", stripe_version=\"2022-08-01\")",
                at: (2, 9),
                operation: None,
                arguments: &[("$.stripe_version", "stripe_version", (2, 33))],
                responses: &[],
            },
            Want {
                kind: UsageKind::VersionPin,
                sdk_path: "2022-08-01",
                text: "\"2022-08-01\"",
                at: (2, 48),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "StripeClient",
                text: "StripeClient(\"sk_test\")",
                at: (7, 22),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "payment_intents.create",
                text: "self.client.payment_intents.create(\n            params={\"amount\": 500, \"currency\": \"usd\", \"metadata\": {\"plan\": \"pro\"}}\n        )",
                at: (10, 15),
                operation: Some("POST /v1/payment_intents"),
                arguments: &[
                    ("$.amount", "\"amount\"", (11, 20)),
                    ("$.currency", "\"currency\"", (11, 35)),
                    ("$.metadata", "\"metadata\"", (11, 54)),
                    ("$.metadata.plan", "\"plan\"", (11, 67)),
                ],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "v1.payment_intents.retrieve",
                text: "client.v1.payment_intents.retrieve(intent_id, params={\"expand\": [\"latest_charge\"]})",
                at: (16, 13),
                operation: Some("GET /v1/payment_intents/{id}"),
                arguments: &[("$.expand", "\"expand\"", (16, 67))],
                responses: &[("$.latest_charge", "intent.latest_charge", (17, 11))],
            },
        ],
    );
    assert!(usages.iter().all(|u| u.vendor == "stripe"));
}

#[test]
fn py_webhooks() {
    let src = include_str!("fixtures/py/webhooks.py");
    let usages = check(
        Language::Python,
        "hooks/stripe_hooks.py",
        src,
        &[
            Want {
                kind: UsageKind::WebhookHandler,
                sdk_path: "Webhook.construct_event",
                text: "stripe.Webhook.construct_event(payload, sig_header, \"whsec_test\")",
                at: (4, 12),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::WebhookHandler,
                sdk_path: "payment_intent.succeeded",
                text: "\"payment_intent.succeeded\"",
                at: (5, 21),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::WebhookHandler,
                sdk_path: "charge.refunded",
                text: "\"charge.refunded\"",
                at: (7, 25),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::WebhookHandler,
                sdk_path: "charge.dispute.created",
                text: "\"charge.dispute.created\"",
                at: (7, 44),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::WebhookHandler,
                sdk_path: "invoice.paid",
                text: "\"invoice.paid\"",
                at: (10, 13),
                operation: None,
                arguments: &[],
                responses: &[],
            },
        ],
    );
    assert!(usages.iter().all(|u| u.vendor == "stripe"));
}

#[test]
fn py_responses() {
    let src = include_str!("fixtures/py/responses.py");
    let usages = check(
        Language::Python,
        "billing/charges.py",
        src,
        &[Want {
            kind: UsageKind::Call,
            sdk_path: "PaymentIntent.retrieve",
            text: "stripe.PaymentIntent.retrieve(intent_id)",
            at: (4, 9),
            operation: Some("GET /v1/payment_intents/{id}"),
            arguments: &[],
            responses: &[
                ("$.charges.data[].id", "pi.charges.data[0].id", (5, 12)),
                ("$.charges.data", "pi[\"charges\"][\"data\"]", (6, 10)),
                ("$.charges.data", "pi.charges.data", (7, 18)),
                (
                    "$.charges.data[].amount_refunded",
                    "charge.amount_refunded",
                    (8, 14),
                ),
                ("$.latest_charge", "pi.get(\"latest_charge\")", (9, 23)),
            ],
        }],
    );
    assert!(usages.iter().all(|u| u.vendor == "stripe"));
}

#[test]
fn py_comprehension_responses() {
    let src = include_str!("fixtures/py/comprehension.py");
    let usages = check(
        Language::Python,
        "billing/invoices.py",
        src,
        &[Want {
            kind: UsageKind::Call,
            sdk_path: "Invoice.list",
            text: "stripe.Invoice.list(customer=customer)",
            at: (4, 15),
            operation: Some("GET /v1/invoices"),
            arguments: &[("$.customer", "customer", (4, 35))],
            responses: &[
                ("$.data[].subscription", "inv.subscription", (5, 11)),
                ("$.data", "invoices.data", (5, 39)),
                ("$.data[].id", "inv.id", (6, 12)),
                ("$.data[].total", "inv.total", (6, 20)),
                ("$.data", "invoices.data", (6, 41)),
                ("$.data[].paid", "inv.paid", (6, 58)),
            ],
        }],
    );
    assert!(usages.iter().all(|u| u.vendor == "stripe"));
}

#[test]
fn shopify_rest() {
    let src = include_str!("fixtures/shopify/rest.ts");
    let usages = check(
        Language::TypeScript,
        "src/products.ts",
        src,
        &[
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "shopifyApi",
                text: "shopifyApi({ apiKey: 'key', apiSecretKey: 'secret', apiVersion: ApiVersion.January24 })",
                at: (2, 16),
                operation: None,
                arguments: &[
                    ("$.apiKey", "apiKey", (2, 29)),
                    ("$.apiSecretKey", "apiSecretKey", (2, 44)),
                    ("$.apiVersion", "apiVersion", (2, 68)),
                ],
                responses: &[],
            },
            // The `ApiVersion` enum member, read as the version it names.
            Want {
                kind: UsageKind::VersionPin,
                sdk_path: "2024-01",
                text: "ApiVersion.January24",
                at: (2, 80),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "shopify.clients.Rest",
                text: "new shopify.clients.Rest({ session, apiVersion: '2024-01' })",
                at: (5, 17),
                operation: None,
                arguments: &[
                    ("$.session", "session", (5, 44)),
                    ("$.apiVersion", "apiVersion", (5, 53)),
                ],
                responses: &[],
            },
            Want {
                kind: UsageKind::VersionPin,
                sdk_path: "2024-01",
                text: "'2024-01'",
                at: (5, 65),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "get",
                text: "client.get({ path: 'products', query: { limit: 10 } })",
                at: (6, 21),
                operation: Some("GET /admin/api/{api_version}/products.json"),
                arguments: &[("$.limit", "limit", (6, 61))],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "put",
                text: "client.put({ path: `products/${id}`, data: { product: { title: 'New' } } })",
                at: (7, 8),
                operation: Some("PUT /admin/api/{api_version}/products/{id}.json"),
                arguments: &[
                    ("$.product", "product", (7, 53)),
                    ("$.product.title", "title", (7, 64)),
                ],
                responses: &[],
            },
        ],
    );
    assert!(usages.iter().all(|u| u.vendor == "shopify"));
}

#[test]
fn shopify_graphql() {
    let src = include_str!("fixtures/shopify/graphql.ts");
    let usages = check(
        Language::TypeScript,
        "src/shop.ts",
        src,
        &[
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "createAdminApiClient",
                text: "createAdminApiClient({ storeDomain: 'shop.myshopify.com', apiVersion: '2024-04', accessToken: 'token' })",
                at: (3, 15),
                operation: None,
                arguments: &[
                    ("$.storeDomain", "storeDomain", (3, 38)),
                    ("$.apiVersion", "apiVersion", (3, 73)),
                    ("$.accessToken", "accessToken", (3, 96)),
                ],
                responses: &[],
            },
            Want {
                kind: UsageKind::VersionPin,
                sdk_path: "2024-04",
                text: "'2024-04'",
                at: (3, 85),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "shopifyApi",
                text: "shopifyApi({ apiKey: 'key', apiSecretKey: 'secret' })",
                at: (4, 16),
                operation: None,
                arguments: &[
                    ("$.apiKey", "apiKey", (4, 29)),
                    ("$.apiSecretKey", "apiSecretKey", (4, 44)),
                ],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "request",
                text: "client.request(`query { shop { name } }`)",
                at: (7, 25),
                operation: None,
                arguments: &[],
                responses: &[
                    ("$<query>.shop", "shop", (7, 49)),
                    ("$<query>.shop.name", "name", (7, 56)),
                ],
            },
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "shopify.clients.Graphql",
                text: "new shopify.clients.Graphql({ session })",
                at: (12, 18),
                operation: None,
                arguments: &[("$.session", "session", (12, 48))],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "query",
                text: "graphql.query({ data: '{ shop { id } }' })",
                at: (13, 9),
                operation: None,
                arguments: &[],
                responses: &[
                    ("$<query>.shop", "shop", (13, 34)),
                    ("$<query>.shop.id", "id", (13, 41)),
                ],
            },
        ],
    );
    assert!(usages.iter().all(|u| u.vendor == "shopify"));
}

#[test]
fn shopify_python() {
    let src = include_str!("fixtures/shopify/products.py");
    let usages = check(
        Language::Python,
        "shop/products.py",
        src,
        &[
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "Session",
                text: "shopify.Session(\"shop.myshopify.com\", \"2024-01\", \"token\")",
                at: (2, 10),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::VersionPin,
                sdk_path: "2024-01",
                text: "\"2024-01\"",
                at: (2, 48),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::ClientInit,
                sdk_path: "ShopifyResource.activate_session",
                text: "shopify.ShopifyResource.activate_session(session)",
                at: (3, 0),
                operation: None,
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "Product.find",
                text: "shopify.Product.find()",
                at: (7, 11),
                operation: Some("GET /admin/api/{api_version}/products.json"),
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "Product.find",
                text: "shopify.Product.find(product_id)",
                at: (11, 11),
                operation: Some("GET /admin/api/{api_version}/products/{id}.json"),
                arguments: &[],
                responses: &[],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "Order.find",
                text: "shopify.Order.find(status=\"open\")",
                at: (15, 11),
                operation: Some("GET /admin/api/{api_version}/orders.json"),
                arguments: &[("$.status", "status", (15, 30))],
                responses: &[],
            },
        ],
    );
    assert!(usages.iter().all(|u| u.vendor == "shopify"));
}

#[test]
fn raw_fetch_to_the_stripe_api() {
    let src = "export async function get(id: string, key: string) {
  const r = await fetch(`https://api.stripe.com/v1/payment_intents/${id}?expand[]=charges`, { headers: { Authorization: `Bearer ${key}` } });
  const pi = await r.json();
  return [r.ok, pi.status];
}
export async function cancel(id: string) {
  const body = await (await fetch('https://api.stripe.com/v1/refunds', { method: 'post' })).json();
  await fetch('https://example.com/v1/charges');
  return body.id;
}
";
    check(
        Language::TypeScript,
        "web/raw.ts",
        src,
        &[
            Want {
                kind: UsageKind::Call,
                sdk_path: "fetch /v1/payment_intents/{id}",
                text: "fetch(`https://api.stripe.com/v1/payment_intents/${id}?expand[]=charges`, { headers: { Authorization: `Bearer ${key}` } })",
                at: (1, 18),
                operation: Some("GET /v1/payment_intents/{id}"),
                arguments: &[],
                responses: &[("$.status", "pi.status", (3, 16))],
            },
            Want {
                kind: UsageKind::Call,
                sdk_path: "fetch /v1/refunds",
                text: "fetch('https://api.stripe.com/v1/refunds', { method: 'post' })",
                at: (6, 28),
                operation: Some("POST /v1/refunds"),
                arguments: &[],
                responses: &[("$.id", "body.id", (8, 9))],
            },
        ],
    );
}
