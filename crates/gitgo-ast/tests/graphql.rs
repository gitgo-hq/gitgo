//! GraphQL documents at Shopify call sites: the fields, arguments and
//! variable values each call uses, and the schema changes that hit them.

mod common;

use std::fmt::Write as _;

use common::TempDir;
use gitgo_ast::{OperationIndex, ScanOptions, detect, scan_repo};
use gitgo_core::{ApiUsage, FieldUse, Language, NullSink};
use gitgo_graphql::{DiffOptions, Schema, diff_schemas, match_impacts};
use pretty_assertions::assert_eq;

const OLD: &str = r"
  schema { query: QueryRoot mutation: Mutation }
  type QueryRoot { shop: Shop! }
  type Mutation { inventorySetQuantities(input: InventorySetQuantitiesInput!): InventorySetQuantitiesPayload }
  type Shop { name: String! currencyCode: CurrencyCode! }
  enum CurrencyCode { USD EUR }
  input InventorySetQuantitiesInput { name: String! reason: String ignoreCompareQuantity: Boolean quantities: [InventoryQuantityInput!]! }
  input InventoryQuantityInput { inventoryItemId: ID! quantity: Int! compareQuantity: Int }
  type InventorySetQuantitiesPayload { userErrors: [UserError!]! }
  type UserError { field: [String!] message: String! }
";

const NEW: &str = r"
  schema { query: QueryRoot mutation: Mutation }
  type QueryRoot { shop: Shop! }
  type Mutation { inventorySetQuantities(input: InventorySetQuantitiesInput!): InventorySetQuantitiesPayload }
  type Shop { name: String currencyCode: CurrencyCode! }
  enum CurrencyCode { USD EUR GBP }
  input InventorySetQuantitiesInput { name: String! reason: String! quantities: [InventoryQuantityInput!]! }
  input InventoryQuantityInput { inventoryItemId: ID! quantity: Int! changeFromQuantity: Int! }
  type InventorySetQuantitiesPayload { userErrors: [UserError!]! }
  type UserError { field: [String!] message: String! }
";

type Uses = Vec<(String, String)>;

fn uses(src: &str, fields: &[FieldUse]) -> Uses {
    fields
        .iter()
        .map(|f| {
            (
                f.path.to_string(),
                src[f.span.bytes.start..f.span.bytes.end].to_owned(),
            )
        })
        .collect()
}

fn want(list: &[(&str, &str)]) -> Uses {
    list.iter()
        .map(|(p, t)| ((*p).to_owned(), (*t).to_owned()))
        .collect()
}

/// The GraphQL calls among `usages`: (response fields, arguments).
fn calls(src: &str, usages: &[ApiUsage], sdk_path: &str) -> Vec<(Uses, Uses)> {
    usages
        .iter()
        .filter(|u| u.sdk_path == sdk_path)
        .map(|u| (uses(src, &u.response_fields), uses(src, &u.arguments)))
        .collect()
}

/// Every impact of OLD -> NEW on `usages`: focus text, confidence, message.
fn impacts(src: &str, usages: &[ApiUsage]) -> Vec<String> {
    let old = Schema::parse(OLD).unwrap();
    let new = Schema::parse(NEW).unwrap();
    let diff = diff_schemas(&old, &new, &DiffOptions::default());
    match_impacts(&old, &diff, usages)
        .iter()
        .map(|i| {
            let focus = i.focus();
            format!(
                "{} {:?} {}",
                &src[focus.bytes.start..focus.bytes.end],
                i.confidence,
                i.change.message
            )
        })
        .collect()
}

#[test]
fn remix_admin_graphql() {
    let src = include_str!("fixtures/shopify/remix_graphql.ts");
    let usages = detect(
        Language::TypeScript,
        "app/routes/app.inventory.tsx",
        src,
        &OperationIndex::default(),
    );
    let got = calls(src, &usages, "admin.graphql");
    assert_eq!(got.len(), 2, "{usages:#?}");
    // A document bound to a constant; the alias is dropped.
    assert_eq!(
        got[0],
        (
            want(&[
                ("$<query>.shop", "shop"),
                ("$<query>.shop.name", "name"),
                ("$<query>.shop.currencyCode", "currencyCode"),
            ]),
            Vec::new(),
        )
    );
    // A written-in document, and the variable object the call passes.
    assert_eq!(
        got[1],
        (
            want(&[
                (
                    "$<mutation>.inventorySetQuantities",
                    "inventorySetQuantities"
                ),
                (
                    "$<mutation>.inventorySetQuantities.userErrors",
                    "userErrors"
                ),
                (
                    "$<mutation>.inventorySetQuantities.userErrors.message",
                    "message"
                ),
            ]),
            want(&[
                ("$<mutation>.inventorySetQuantities<@arg>.input", "input"),
                ("$<$InventorySetQuantitiesInput>", "input"),
                ("$<$InventorySetQuantitiesInput>.name", "name"),
                (
                    "$<$InventorySetQuantitiesInput>.ignoreCompareQuantity",
                    "ignoreCompareQuantity"
                ),
                ("$<$InventorySetQuantitiesInput>.quantities", "quantities"),
                (
                    "$<$InventorySetQuantitiesInput>.quantities[].inventoryItemId",
                    "inventoryItemId"
                ),
                (
                    "$<$InventorySetQuantitiesInput>.quantities[].quantity",
                    "quantity"
                ),
                (
                    "$<$InventorySetQuantitiesInput>.quantities[].compareQuantity",
                    "compareQuantity"
                ),
            ]),
        )
    );
    assert_eq!(
        impacts(src, &usages),
        [
            "name Exact field `Shop.name` may now return null (`String!` to `String`)",
            "currencyCode Operation enum `CurrencyCode` has a new value `GBP`",
            "input Operation input field `InventorySetQuantitiesInput.reason` is now required (`String` to `String!`)",
            "ignoreCompareQuantity Exact input field `InventorySetQuantitiesInput.ignoreCompareQuantity` was removed",
            "quantities Operation new required input field `InventoryQuantityInput.changeFromQuantity: Int!`",
            "compareQuantity Exact input field `InventoryQuantityInput.compareQuantity` was removed",
        ]
    );
}

#[test]
fn python_graphql_execute() {
    let src = include_str!("fixtures/shopify/graphql_execute.py");
    let usages = detect(
        Language::Python,
        "shop/inventory.py",
        src,
        &OperationIndex::default(),
    );
    let got = calls(src, &usages, "GraphQL.execute");
    assert_eq!(got.len(), 2, "{usages:#?}");
    assert_eq!(
        got[0],
        (
            want(&[("$<query>.shop", "shop"), ("$<query>.shop.name", "name")]),
            Vec::new(),
        )
    );
    // The document is a module constant defined after the function.
    assert_eq!(
        got[1],
        (
            want(&[
                (
                    "$<mutation>.inventorySetQuantities",
                    "inventorySetQuantities"
                ),
                (
                    "$<mutation>.inventorySetQuantities.userErrors",
                    "userErrors"
                ),
                (
                    "$<mutation>.inventorySetQuantities.userErrors.field",
                    "field"
                ),
                (
                    "$<mutation>.inventorySetQuantities.userErrors.message",
                    "message"
                ),
            ]),
            // Uses in source order: the document comes after the call.
            want(&[
                ("$<$InventorySetQuantitiesInput>", "\"input\""),
                ("$<$InventorySetQuantitiesInput>.name", "\"name\""),
                ("$<$InventorySetQuantitiesInput>.reason", "\"reason\""),
                (
                    "$<$InventorySetQuantitiesInput>.quantities",
                    "\"quantities\""
                ),
                (
                    "$<$InventorySetQuantitiesInput>.quantities[].inventoryItemId",
                    "\"inventoryItemId\""
                ),
                (
                    "$<$InventorySetQuantitiesInput>.quantities[].quantity",
                    "\"quantity\""
                ),
                ("$<mutation>.inventorySetQuantities<@arg>.input", "input"),
            ]),
        )
    );
    // `reason` is sent, so its becoming required is no break here.
    assert_eq!(
        impacts(src, &usages),
        [
            "name Exact field `Shop.name` may now return null (`String!` to `String`)",
            "\"quantities\" Operation new required input field `InventoryQuantityInput.changeFromQuantity: Int!`",
        ]
    );
}

/// The response field paths of each call.
fn response_paths(usages: &[ApiUsage], sdk_path: &str) -> Vec<Vec<String>> {
    usages
        .iter()
        .filter(|u| u.sdk_path == sdk_path)
        .map(|u| {
            u.response_fields
                .iter()
                .map(|f| f.path.to_string())
                .collect()
        })
        .collect()
}

/// The `<...>` markers among the calls' arguments, sorted.
fn open_markers(usages: &[ApiUsage]) -> Vec<String> {
    let mut markers: Vec<String> = usages
        .iter()
        .flat_map(|u| &u.arguments)
        .map(|f| f.path.to_string())
        .filter(|p| p.ends_with("<...>"))
        .collect();
    markers.sort();
    markers
}

const JS_EDGES: &str = r#"import { shopifyApp } from '@shopify/shopify-app-remix/server';

const shopify = shopifyApp({ apiKey: 'key' });

const SET = `#graphql
  mutation Set($input: InventorySetQuantitiesInput!) { inventorySetQuantities(input: $input) { userErrors { message } } }`;

export async function action({ request, extra, more, name }) {
  const { admin } = await shopify.authenticate.admin(request);
  await admin.graphql(SET, {
    variables: { input: { name: 'available', ...extra, quantities: [{ inventoryItemId: '1', quantity: 1, ...more }] } },
  });
  await admin.graphql(
    `mutation Set($items: [InventoryQuantityInput!]!) { inventorySetQuantities(input: { name: "available", reason: "x", quantities: $items }) { userErrors { message } } }`,
    { variables: { items: [{ inventoryItemId: '1', quantity: 1, changeFromQuantity: 0 }, { inventoryItemId: '2', quantity: 2 }] } },
  );
  await admin.graphql(
    `mutation { inventorySetQuantities(input: { name: ${name}, reason: "x", quantities: [] }) { userErrors { message } } }`,
  );
}
"#;

#[test]
fn js_spreads_list_variables_and_interpolated_values() {
    let usages = detect(
        Language::TypeScript,
        "app/routes/app.edges.tsx",
        JS_EDGES,
        &OperationIndex::default(),
    );
    let mutation = vec![
        "$<mutation>.inventorySetQuantities".to_owned(),
        "$<mutation>.inventorySetQuantities.userErrors".to_owned(),
        "$<mutation>.inventorySetQuantities.userErrors.message".to_owned(),
    ];
    // The third document reads although a value in it is interpolated.
    assert_eq!(
        response_paths(&usages, "admin.graphql"),
        [mutation.clone(), mutation.clone(), mutation],
        "{usages:#?}"
    );
    // Spreads of values the scan cannot see leave those objects open.
    assert_eq!(
        open_markers(&usages),
        [
            "$<$InventorySetQuantitiesInput>.quantities[]<...>",
            "$<$InventorySetQuantitiesInput><...>",
        ]
    );
    // Open objects are not reported missing `reason` or
    // `changeFromQuantity`; each item of a list variable is checked on its
    // own: only the second one leaves the new field out.
    assert_eq!(
        impacts(JS_EDGES, &usages),
        [
            "{ inventoryItemId: '2', quantity: 2 } Operation new required input field `InventoryQuantityInput.changeFromQuantity: Int!`",
        ]
    );
}

const PY_EDGES: &str = r#"import shopify

QUERY = "{ shop { name } }"


def shop_name():
    return shopify.GraphQL().execute(f"""
        query {{ shop {{ name currencyCode }} }}
    """)


def set_quantities(name):
    return shopify.GraphQL().execute(
        f'mutation {{ inventorySetQuantities(input: {{ name: {name}, reason: "x", quantities: [] }}) {{ userErrors {{ message }} }} }}'
    )


def set_more(extra):
    return shopify.GraphQL().execute(
        SET,
        variables={"input": {"name": "x", **extra, "quantities": [{"inventoryItemId": "1", "quantity": 1, **extra}]}},
    )


def shadowed():
    QUERY = build_query()
    return shopify.GraphQL().execute(QUERY)


class Client:
    QUERY = "{ shop { currencyCode } }"

    def run(self):
        return shopify.GraphQL().execute(QUERY)


SET = """
mutation Set($input: InventorySetQuantitiesInput!) {
  inventorySetQuantities(input: $input) { userErrors { message } }
}
"""
"#;

#[test]
fn python_f_strings_splats_and_shadowed_names() {
    let usages = detect(
        Language::Python,
        "shop/edges.py",
        PY_EDGES,
        &OperationIndex::default(),
    );
    let paths = |list: &[&str]| list.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>();
    let mutation = paths(&[
        "$<mutation>.inventorySetQuantities",
        "$<mutation>.inventorySetQuantities.userErrors",
        "$<mutation>.inventorySetQuantities.userErrors.message",
    ]);
    assert_eq!(
        response_paths(&usages, "GraphQL.execute"),
        [
            // `{{` and `}}` in an f-string are braces.
            paths(&[
                "$<query>.shop",
                "$<query>.shop.name",
                "$<query>.shop.currencyCode"
            ]),
            // An interpolated value.
            mutation.clone(),
            mutation,
            // A local `QUERY` that is not a string hides the module one.
            Vec::new(),
            // A class attribute does not reach the methods: the module
            // constant does.
            paths(&["$<query>.shop", "$<query>.shop.name"]),
        ],
        "{usages:#?}"
    );
    assert_eq!(
        open_markers(&usages),
        [
            "$<$InventorySetQuantitiesInput>.quantities[]<...>",
            "$<$InventorySetQuantitiesInput><...>",
        ]
    );
    // By position: the module constant `Client.run` reads comes first.
    assert_eq!(
        impacts(PY_EDGES, &usages),
        [
            "name Exact field `Shop.name` may now return null (`String!` to `String`)",
            "name Exact field `Shop.name` may now return null (`String!` to `String`)",
            "currencyCode Operation enum `CurrencyCode` has a new value `GBP`",
        ]
    );
}

/// A file of `calls` Remix `admin.graphql` calls, each sending a small
/// document whose one fragment is spread under 50 fields: 100 fields become
/// about 5,000 uses per call.
fn fanned_out_calls(calls: usize) -> String {
    let mut src = "import { shopifyApp } from '@shopify/shopify-app-remix/server';\n\
                   const shopify = shopifyApp({ apiKey: 'key', apiSecretKey: 'secret' });\n\
                   export async function loader({ request }) {\n  \
                   const { admin } = await shopify.authenticate.admin(request);\n"
        .to_owned();
    let mut spreads = String::new();
    for i in 0..50 {
        let _ = write!(spreads, "a{i} {{ ...F }} ");
    }
    let mut fields = String::new();
    for i in 0..100 {
        let _ = write!(fields, "f{i} ");
    }
    for call in 0..calls {
        let _ = write!(
            src,
            "  await admin.graphql(`#graphql\n    query Q{call} {{ {spreads}}}\n    \
             fragment F on T {{ {fields}}}`);\n"
        );
    }
    src.push_str("}\n");
    src
}

fn graphql_uses(src: &str) -> usize {
    sum_graphql_uses(&detect(
        Language::TypeScript,
        "app/routes/app.fanout.tsx",
        src,
        &OperationIndex::default(),
    ))
}

fn sum_graphql_uses(usages: &[ApiUsage]) -> usize {
    usages
        .iter()
        .filter(|u| u.sdk_path == "admin.graphql")
        .map(|u| u.response_fields.len() + u.arguments.len())
        .sum()
}

/// `MAX_USES` bounds one document; a file of many calls, each just under
/// it, used to keep every use (tens of GB for a 1 MiB file). A file now
/// keeps at most 100,000 (`graphql::MAX_FILE_USES`), whole documents only.
#[test]
fn graphql_uses_are_capped_per_file() {
    let per_call = graphql_uses(&fanned_out_calls(1));
    assert!(per_call > 5_000, "{per_call}");
    let kept = graphql_uses(&fanned_out_calls(30));
    let whole_documents = 100_000 / per_call;
    assert!(whole_documents < 30);
    assert_eq!(kept, whole_documents * per_call);
}

/// Files at the per-file cap still add up across a repository: a scan keeps
/// at most 500,000 uses in all (`graphql::MAX_SCAN_USES`), whole documents
/// only.
#[test]
fn graphql_uses_are_capped_per_scan() {
    let per_call = graphql_uses(&fanned_out_calls(1));
    let file = fanned_out_calls(30);
    let per_file = graphql_uses(&file);
    assert!(7 * per_file > 500_000, "{per_file}");
    let dir = TempDir::new("graphql-scan-cap");
    for n in 0..7 {
        dir.write(&format!("app/routes/app.fanout{n}.tsx"), &file);
    }
    let report = scan_repo(dir.path(), &ScanOptions::default(), &NullSink);
    assert_eq!(
        sum_graphql_uses(&report.usages),
        500_000 / per_call * per_call
    );
}
