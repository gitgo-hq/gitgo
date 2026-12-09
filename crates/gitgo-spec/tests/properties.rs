//! Properties every diff must hold, checked over hand-built cases and the
//! Stripe fixtures: a document diffed with itself has no changes, and
//! rewriting a document into an equivalent form (3.0 → 3.1 dialect,
//! reordered union branches) reports nothing breaking.

use gitgo_spec::gitgo_core::SpecDiff;
use gitgo_spec::{DiffOptions, Document, diff_documents};
use serde_json::{Map, Value, json};

const STRIPE_OLD: &str = include_str!("fixtures/stripe-2022-08-01.json");
const STRIPE_NEW: &str = include_str!("fixtures/stripe-2022-11-15.json");

fn diff_with(old: &Value, new: &Value, options: &DiffOptions) -> SpecDiff {
    diff_documents(
        &Document::from_value(old.clone()).expect("old document"),
        &Document::from_value(new.clone()).expect("new document"),
        options,
    )
    .expect("diff succeeds")
}

fn dump(diff: &SpecDiff) -> String {
    diff.changes
        .iter()
        .map(|c| format!("  {:<8} {:<40} {}", c.severity, c.rule_id(), c.location))
        .collect::<Vec<_>>()
        .join("\n")
}

fn option_sets() -> [DiffOptions; 3] {
    [
        DiffOptions::default(),
        DiffOptions {
            follow_expansions: true,
            ..DiffOptions::default()
        },
        DiffOptions {
            include_info: false,
            max_component_depth: Some(2),
            ..DiffOptions::default()
        },
    ]
}

/// A small API that uses every schema in `schemas` as a request parameter,
/// request body, response body and webhook payload.
fn api(openapi: &str, schemas: &[Value]) -> Value {
    let mut paths = Map::new();
    let mut hooks = Map::new();
    for (i, schema) in schemas.iter().enumerate() {
        let content = json!({"application/json": {"schema": schema}});
        paths.insert(
            format!("/things/{i}/{{id}}"),
            json!({"post": {
                "parameters": [
                    {"name": "id", "in": "path", "required": true, "schema": {"type": "string"}},
                    {"name": "filter", "in": "query", "schema": schema}
                ],
                "requestBody": {"required": true, "content": content},
                "responses": {"200": {"description": "ok", "content": content}}
            }}),
        );
        hooks.insert(
            format!("thing.{i}"),
            json!({"post": {"requestBody": {"content": content},
                "responses": {"200": {"description": "ok"}}}}),
        );
    }
    json!({
        "openapi": openapi,
        "info": {"title": "Properties", "version": "1"},
        "paths": paths,
        "webhooks": hooks,
        "components": {"schemas": components()}
    })
}

fn components() -> Value {
    json!({
        "card": {"type": "object", "required": ["type", "number"], "properties": {
            "type": {"type": "string"}, "number": {"type": "string", "maxLength": 19}}},
        "bank": {"type": "object", "required": ["type", "iban"], "properties": {
            "type": {"type": "string"}, "iban": {"type": "string"}}},
        "node": {"type": "object", "properties": {
            "id": {"type": "string"},
            "parent": {"$ref": "#/components/schemas/node"},
            "children": {"type": "array", "items": {"$ref": "#/components/schemas/node"}}}},
        "base": {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}},
        "child": {"allOf": [
            {"$ref": "#/components/schemas/base"},
            {"type": "object", "properties": {"name": {"type": "string", "nullable": true}}}
        ]}
    })
}

fn component(name: &str) -> Value {
    json!({"$ref": format!("#/components/schemas/{name}")})
}

fn object(required: &str, extra: &str) -> Value {
    json!({"type": "object", "required": [required],
        "properties": {required: {"type": "string"}, extra: {"type": "integer"}}})
}

/// Union branches whose order carries no meaning.
fn branch_sets() -> Vec<Vec<Value>> {
    vec![
        vec![
            component("card"),
            component("bank"),
            json!({"type": "string"}),
        ],
        vec![
            object("card", "cvc"),
            object("bank", "iban"),
            object("wallet", "token"),
        ],
        vec![
            json!({"type": "string", "enum": ["a", "b"]}),
            json!({"type": "string", "enum": ["c"]}),
            json!({"type": "integer", "minimum": 0}),
            component("node"),
        ],
        vec![
            json!({"type": "array", "items": {"type": "string"}}),
            json!({"type": "array", "items": component("card")}),
            json!({"type": "object", "additionalProperties": {"type": "integer"}}),
        ],
    ]
}

/// Every ordering of `items` (Heap's algorithm).
fn permutations(items: &[Value]) -> Vec<Vec<Value>> {
    fn heap(k: usize, items: &mut Vec<Value>, out: &mut Vec<Vec<Value>>) {
        if k <= 1 {
            out.push(items.clone());
            return;
        }
        for i in 0..k {
            heap(k - 1, items, out);
            let j = if k.is_multiple_of(2) { i } else { 0 };
            items.swap(j, k - 1);
        }
    }
    let mut out = Vec::new();
    heap(items.len(), &mut items.to_vec(), &mut out);
    out
}

/// Pairs of equivalent schemas: the 3.0 form and its 3.1 rewrite.
fn dialect_pairs() -> Vec<(Value, Value)> {
    vec![
        (
            json!({"type": "string", "nullable": true}),
            json!({"type": ["string", "null"]}),
        ),
        (
            json!({"oneOf": [{"type": "string"}, {"type": "integer"}]}),
            json!({"type": ["string", "integer"]}),
        ),
        (
            json!({"anyOf": [{"type": "string", "format": "date-time"}, {"type": "integer"}], "nullable": true}),
            json!({"type": ["string", "integer", "null"], "format": "date-time"}),
        ),
        (
            json!({"oneOf": [{"type": "object", "properties": {"a": {"type": "string"}}}, {"type": "array", "items": {"type": "string"}}]}),
            json!({"type": ["object", "array"], "properties": {"a": {"type": "string"}}, "items": {"type": "string"}}),
        ),
        (
            json!({"type": "number", "minimum": 0, "exclusiveMinimum": true}),
            json!({"type": "number", "exclusiveMinimum": 0}),
        ),
        (
            json!({"type": "integer", "maximum": 100, "exclusiveMaximum": true, "minimum": 1}),
            json!({"type": "integer", "exclusiveMaximum": 100, "minimum": 1}),
        ),
        (
            json!({"type": "string", "enum": ["only"]}),
            json!({"type": "string", "const": "only"}),
        ),
        (
            json!({"anyOf": [component("card")], "nullable": true}),
            json!({"anyOf": [component("card"), {"type": "null"}]}),
        ),
    ]
}

fn every_hand_built_document() -> Vec<Value> {
    let mut docs = Vec::new();
    for set in branch_sets() {
        docs.push(api(
            "3.0.3",
            &[json!({"oneOf": set.clone()}), json!({"anyOf": set})],
        ));
    }
    let (v30, v31): (Vec<_>, Vec<_>) = dialect_pairs().into_iter().unzip();
    docs.push(api("3.0.3", &v30));
    docs.push(api("3.1.0", &v31));
    docs.push(api(
        "3.0.3",
        &[json!({
            "oneOf": [component("card"), component("bank")],
            "discriminator": {"propertyName": "type",
                "mapping": {"card": "#/components/schemas/card"}}
        })],
    ));
    docs.push(api("3.0.3", &[component("child"), component("node")]));
    let mut slashes = api("3.0.3", &[component("card")]);
    slashes["paths"]["/pets"] = json!({"get": {"responses": {"200": {"description": "ok"}}}});
    slashes["paths"]["/pets/"] = json!({"get": {"responses": {"204": {"description": "ok"}}}});
    docs.push(slashes);
    docs
}

#[test]
fn every_document_diffed_with_itself_has_no_changes() {
    let mut docs = every_hand_built_document();
    for fixture in [STRIPE_OLD, STRIPE_NEW] {
        docs.push(serde_json::from_str(fixture).expect("fixture parses"));
    }
    for doc in &docs {
        for options in &option_sets() {
            let d = diff_with(doc, doc, options);
            assert!(d.changes.is_empty(), "{options:?}\n{}", dump(&d));
        }
    }
    // Parsed from bytes, as the monitor does, in both formats.
    for fixture in [STRIPE_OLD, STRIPE_NEW] {
        let d = gitgo_spec::diff(fixture.as_bytes(), fixture.as_bytes()).expect("diff");
        assert!(d.changes.is_empty(), "{}", dump(&d));
        let value: Value = serde_json::from_str(fixture).expect("fixture parses");
        let yaml = gitgo_spec::to_yaml_string(&value);
        let d = gitgo_spec::diff(fixture.as_bytes(), yaml.as_bytes()).expect("diff");
        assert!(d.changes.is_empty(), "{}", dump(&d));
    }
}

#[test]
fn reordered_union_branches_are_not_changes() {
    for set in branch_sets() {
        for keyword in ["oneOf", "anyOf"] {
            let old = api("3.0.3", &[json!({keyword: set.clone()})]);
            for order in permutations(&set) {
                let new = api("3.0.3", &[json!({keyword: order})]);
                for options in &option_sets() {
                    let d = diff_with(&old, &new, options);
                    assert!(d.changes.is_empty(), "{keyword} {set:?}\n{}", dump(&d));
                }
            }
        }
    }
}

#[test]
fn dialect_rewrites_are_not_changes_in_either_direction() {
    for (v30, v31) in dialect_pairs() {
        let old = api("3.0.3", std::slice::from_ref(&v30));
        let new = api("3.1.0", std::slice::from_ref(&v31));
        for options in &option_sets() {
            for (from, to) in [(&old, &new), (&new, &old)] {
                let d = diff_with(from, to, options);
                assert!(d.changes.is_empty(), "{v30} / {v31}\n{}", dump(&d));
            }
        }
    }
}

/// Rewrite a 3.0 document into 3.1 forms and reverse every union.
fn rewrite(value: &mut Value) {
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
            for (inclusive, exclusive) in [
                ("minimum", "exclusiveMinimum"),
                ("maximum", "exclusiveMaximum"),
            ] {
                if map.get(exclusive) == Some(&Value::Bool(true))
                    && let Some(bound) = map.remove(inclusive)
                {
                    map.insert(exclusive.into(), bound);
                }
            }
            for key in ["anyOf", "oneOf"] {
                if let Some(Value::Array(branches)) = map.get_mut(key) {
                    branches.reverse();
                }
            }
            map.values_mut().for_each(rewrite);
        }
        Value::Array(items) => items.iter_mut().for_each(rewrite),
        _ => {}
    }
}

#[test]
fn stripe_fixtures_rewritten_to_3_1_with_reversed_unions_are_unchanged() {
    for fixture in [STRIPE_OLD, STRIPE_NEW] {
        let original: Value = serde_json::from_str(fixture).expect("fixture parses");
        let mut rewritten = original.clone();
        rewrite(&mut rewritten);
        rewritten["openapi"] = json!("3.1.0");
        assert_ne!(original, rewritten);
        for options in &option_sets() {
            for (from, to) in [(&original, &rewritten), (&rewritten, &original)] {
                let d = diff_with(from, to, options);
                assert!(d.changes.is_empty(), "{options:?}\n{}", dump(&d));
            }
        }
    }
    // The real upgrade reports the same breaking changes either way.
    let upgrade = |old: &Value, new: &Value| {
        let d = diff_with(old, new, &DiffOptions::default());
        // Variant labels can renumber (`object#1`) when branches move.
        let mut breaking: Vec<String> = d
            .breaking()
            .map(|c| {
                let chain: Vec<&str> = c.location.field_path.property_chain().collect();
                format!("{} {} {}", c.rule_id(), c.location.surface, chain.join("."))
            })
            .collect();
        breaking.sort();
        breaking
    };
    let old: Value = serde_json::from_str(STRIPE_OLD).expect("fixture parses");
    let new: Value = serde_json::from_str(STRIPE_NEW).expect("fixture parses");
    let (mut old_31, mut new_31) = (old.clone(), new.clone());
    rewrite(&mut old_31);
    rewrite(&mut new_31);
    assert_eq!(upgrade(&old, &new), upgrade(&old_31, &new_31));
}
