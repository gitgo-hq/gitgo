//! Shopify Admin GraphQL API schemas, as `shopify.dev/admin-graphql-direct-proxy`
//! served them for 2026-01, 2026-04 and 2026-07 (introspection, gzipped).

use std::io::Read as _;
use std::sync::OnceLock;

use gitgo_core::{
    ApiUsage, ByteRange, FieldUse, Language, MatchConfidence, Point, Severity, Span, SpecDiff,
    UsageKind,
};
use gitgo_graphql::{
    Deprecated, DiffOptions, SHOPIFY_ADMIN_ENDPOINT, Schema, deprecations, diff_schemas,
    document_uses, flag_document, match_impacts, removed,
};

fn load(version: &str) -> Schema {
    let path = format!(
        "{}/tests/fixtures/shopify-admin-{version}.json.gz",
        env!("CARGO_MANIFEST_DIR")
    );
    let file = std::fs::File::open(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut text = String::new();
    flate2::read::GzDecoder::new(file)
        .read_to_string(&mut text)
        .unwrap();
    Schema::parse(&text).unwrap()
}

fn schemas() -> &'static [Schema; 3] {
    static SCHEMAS: OnceLock<[Schema; 3]> = OnceLock::new();
    SCHEMAS.get_or_init(|| [load("2026-01"), load("2026-04"), load("2026-07")])
}

fn shopify_diff(old: &Schema, new: &Schema, from: &str, to: &str) -> SpecDiff {
    diff_schemas(
        old,
        new,
        &DiffOptions {
            title: Some("Shopify Admin API".to_owned()),
            from_version: from.to_owned(),
            to_version: to.to_owned(),
            endpoint: SHOPIFY_ADMIN_ENDPOINT.to_owned(),
        },
    )
}

fn lines(diff: &SpecDiff) -> Vec<String> {
    diff.changes
        .iter()
        .map(|c| format!("{} {} {}", c.severity, c.rule_id(), c.message))
        .collect()
}

fn has(lines: &[String], want: &str) {
    assert!(
        lines.iter().any(|l| l == want),
        "missing `{want}` among:\n{}",
        lines.join("\n")
    );
}

#[test]
fn loads_the_whole_admin_schema() {
    let [jan, ..] = schemas();
    assert_eq!(jan.query_type(), Some("QueryRoot"));
    assert_eq!(jan.mutation_type(), Some("Mutation"));
    assert!(jan.types().len() > 2_900, "{}", jan.types().len());
    assert_eq!(
        jan.field("Shop", "shopPolicies").unwrap().ty.to_string(),
        "[ShopPolicy!]!"
    );
}

#[test]
fn printed_sdl_reads_back_as_the_same_schema() {
    for schema in schemas() {
        let sdl = schema.to_sdl();
        let back = Schema::parse(&sdl).unwrap();
        assert!(back == *schema, "the printed schema differs once read back");
        assert_eq!(back.to_sdl(), sdl);
    }
}

#[test]
fn a_version_compared_with_itself_has_no_changes() {
    let [_, apr, _] = schemas();
    assert_eq!(shopify_diff(apr, apr, "2026-04", "2026-04").changes, []);
}

#[test]
fn finds_the_breaking_changes_of_2026_04() {
    let [jan, apr, _] = schemas();
    let diff = shopify_diff(jan, apr, "2026-01", "2026-04");
    let lines = lines(&diff);
    has(
        &lines,
        "breaking operation-removed query field `deliverySettings` was removed",
    );
    has(
        &lines,
        "breaking operation-removed object `DeliverySetting` was removed",
    );
    has(
        &lines,
        "breaking response-property-removed field `DeliveryProfile.legacyMode` was removed \
         (it was deprecated: Legacy mode profiles are no longer supported. This will be removed in 2026-04.)",
    );
    has(
        &lines,
        "breaking response-type-changed field `ShopPolicy.createdAt` changed type from `Date!` to `DateTime!`",
    );
    has(
        &lines,
        "breaking response-type-changed field `FulfillmentOrderCancelPayload.userErrors` changed type \
         from `[UserError!]!` to `[FulfillmentOrderCancelError!]!`",
    );
    has(
        &lines,
        "breaking request-property-removed argument `permitsSkuSharing` of \
         `Mutation.fulfillmentServiceCreate` was removed",
    );
    has(
        &lines,
        "breaking request-property-removed input field `InventoryQuantityInput.compareQuantity` was removed",
    );
    // Loosening an input is safe for the code that sends it.
    has(
        &lines,
        "info request-property-became-optional input field \
         `MetaobjectDefinitionCreateInput.fieldDefinitions` is now optional \
         (`[MetaobjectFieldDefinitionCreateInput!]!` to `[MetaobjectFieldDefinitionCreateInput!]`)",
    );
    let summary = diff.summary();
    assert!(summary.breaking >= 15, "{summary:?}");
    assert!(
        diff.changes
            .iter()
            .filter(|c| c.severity == Severity::Breaking)
            .all(|c| c.location.surface.to_string()
                == "POST /admin/api/{api_version}/graphql.json")
    );
}

#[test]
fn finds_the_breaking_changes_of_2026_07() {
    let [_, apr, jul] = schemas();
    let lines = lines(&shopify_diff(apr, jul, "2026-04", "2026-07"));
    has(
        &lines,
        "breaking request-property-became-required input field \
         `RemoteStripePaymentMethodInput.paymentMethodId` is now required (`String` to `String!`)",
    );
    has(
        &lines,
        "info request-property-became-optional argument `input` of `Mutation.collectionCreate` \
         is now optional (`CollectionInput!` to `CollectionInput`)",
    );
    assert!(
        lines.iter().any(|l| l.starts_with(
            "breaking operation-removed mutation field `inventorySetScheduledChanges` was removed"
        )),
        "{}",
        lines.join("\n")
    );
    has(
        &lines,
        "breaking operation-removed input object `InventorySetScheduledChangesInput` was removed",
    );
}

/// A Remix app's query and mutation, as `admin.graphql(...)` would send them.
const APP_DOCUMENT: &str = r#"#graphql
  query ShopSettings {
    shop { name shopPolicies { title createdAt } }
    deliverySettings { legacyModeProfiles }
  }
  mutation SetQuantities {
    inventorySetQuantities(input: {
      name: "available", reason: "correction", ignoreCompareQuantity: true,
      quantities: [{ inventoryItemId: "gid://shopify/InventoryItem/1", locationId: "gid://shopify/Location/1", quantity: 5, compareQuantity: 4 }]
    }) { userErrors { field message } }
    fulfillmentServiceCreate(name: "Warehouse", permitsSkuSharing: true) { fulfillmentService { id } }
  }
"#;

#[test]
fn matches_a_document_to_the_changes_it_uses() {
    let [jan, apr, _] = schemas();
    let diff = shopify_diff(jan, apr, "2026-01", "2026-04");
    let span = |range: ByteRange| Span {
        file: "app/routes/app.settings.tsx".into(),
        bytes: range,
        start: Point::default(),
        end: Point::default(),
    };
    let uses = document_uses(APP_DOCUMENT).unwrap();
    let (mut response_fields, mut arguments) = (Vec::new(), Vec::new());
    for u in uses.uses {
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
    let usage = ApiUsage {
        vendor: "shopify".into(),
        kind: UsageKind::Call,
        language: Language::TypeScript,
        span: span(ByteRange {
            start: 0,
            end: APP_DOCUMENT.len(),
        }),
        sdk_path: "admin.graphql".into(),
        operation: None,
        method: None,
        arguments,
        response_fields,
    };
    let impacts = match_impacts(jan, &diff, &[usage]);
    let got: Vec<String> = impacts
        .iter()
        .filter(|i| i.change.severity == Severity::Breaking)
        .map(|i| {
            format!(
                "{} {:?}: {}",
                i.focus().bytes.slice(APP_DOCUMENT).unwrap(),
                i.confidence,
                i.change.message
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            "createdAt Exact: field `ShopPolicy.createdAt` changed type from `Date!` to `DateTime!`",
            "deliverySettings Exact: query field `deliverySettings` was removed",
            "ignoreCompareQuantity Exact: input field `InventorySetQuantitiesInput.ignoreCompareQuantity` was removed",
            "compareQuantity Exact: input field `InventoryQuantityInput.compareQuantity` was removed",
            "permitsSkuSharing Exact: argument `permitsSkuSharing` of `Mutation.fulfillmentServiceCreate` was removed",
        ]
    );
    assert!(
        impacts
            .iter()
            .all(|i| i.confidence >= MatchConfidence::Operation)
    );
}

#[test]
fn lists_what_new_code_should_not_use() {
    let [jan, apr, jul] = schemas();
    let deprecated: Vec<String> = deprecations(jul).iter().map(Deprecated::message).collect();
    for want in [
        "`Product.bodyHtml` is deprecated: Use `descriptionHtml` instead.",
        "`Customer.email` is deprecated: Use `defaultEmailAddress.emailAddress` instead.",
        "`Mutation.collectionAddProducts` is deprecated: Use `collectionUpdate` with inclusion.selectionsToAdd instead.",
    ] {
        has(&deprecated, want);
    }
    assert!(
        deprecated
            .iter()
            .any(|d| d.starts_with("`Collection.image(maxWidth:)` is deprecated"))
    );
    assert!(deprecated.len() > 300, "{}", deprecated.len());

    let gone: Vec<String> = removed(jan, apr).iter().map(Deprecated::message).collect();
    for want in [
        "`QueryRoot.deliverySettings` was removed",
        "`DeliverySetting` was removed",
        "`DeliveryProfile.legacyMode` was removed",
        "`Mutation.fulfillmentServiceCreate(permitsSkuSharing:)` was removed",
        "`InventoryQuantityInput.compareQuantity` was removed",
    ] {
        has(&gone, want);
    }

    // A document written for 2026-01, checked against 2026-04.
    let mut flagged = deprecations(apr);
    flagged.extend(removed(jan, apr));
    let doc = "query { shop { name } deliverySettings { legacyModeProfiles } \
               products(first: 1) { nodes { title bodyHtml } } }";
    let got: Vec<String> = flag_document(jan, &flagged, doc)
        .unwrap()
        .iter()
        .map(|f| {
            format!(
                "{} {}",
                &doc[f.range.start..f.range.end],
                f.flagged.coordinate
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            "deliverySettings QueryRoot.deliverySettings",
            "legacyModeProfiles DeliverySetting",
            "bodyHtml Product.bodyHtml",
        ]
    );
}
