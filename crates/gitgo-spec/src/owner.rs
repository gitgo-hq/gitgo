//! Which named schema component a changed field belongs to.

use std::collections::HashMap;

use gitgo_core::{ApiLocation, ContractPart, FieldSegment, Surface};
use serde_json::Value;

use crate::document::Document;
use crate::surface::{normalize_media_type, normalize_path};

/// How deep `allOf` / `anyOf` / `oneOf` members are searched for a property.
const MAX_COMPOSITION_DEPTH: usize = 8;

/// The named component that holds the changed field at `location`, and how
/// many leading segments of the field path lead into it.
///
/// On an invoice response, `$.paid` gives `("invoice", 0)` and
/// `$.lines.data[].plan` gives `("line_item", 3)`: `plan` is a field of
/// `line_item`, reached through `lines.data[]`. `None` when the field sits
/// in an unnamed schema or the path does not resolve in `doc`, as for a
/// removed field looked up in the new description.
pub fn field_owner<'a>(doc: &'a Document, location: &ApiLocation) -> Option<(&'a str, usize)> {
    let segments = location.field_path.segments();
    if segments.is_empty() {
        return None;
    }
    let mut node = part_schema(doc, location)?;
    let mut owner = None;
    let mut searched = HashMap::new();
    // The last segment is the changed field itself: what it refers to is
    // its type, not its owner.
    for (i, segment) in segments.iter().enumerate() {
        let (resolved, name) = doc.resolve(node).ok()?;
        if let Some(name) = name {
            owner = Some((name, i));
        }
        node = match segment {
            FieldSegment::Property(name) => {
                searched.clear();
                property(doc, resolved, name, 0, &mut searched)?
            }
            FieldSegment::Items => resolved.get("items")?,
            FieldSegment::AdditionalProperties => resolved.get("additionalProperties")?,
            FieldSegment::Variant(label) => variant(doc, resolved, label)?,
        };
    }
    owner
}

/// The schema of the request body or response `location` names.
fn part_schema<'a>(doc: &'a Document, location: &ApiLocation) -> Option<&'a Value> {
    let Surface::Operation { method, path, .. } = &location.surface else {
        return None;
    };
    let paths = doc.root().get("paths")?.as_object()?;
    let item = if let Some(item) = paths.get(path) {
        item
    } else {
        let wanted = normalize_path(path);
        paths.iter().find(|(p, _)| normalize_path(p) == wanted)?.1
    };
    let (item, _) = doc.resolve(item).ok()?;
    let operation = item.get(method.as_str().to_ascii_lowercase())?;
    let (holder, media_type) = match &location.part {
        ContractPart::Response { status, media_type } => {
            (operation.get("responses")?.get(status)?, media_type)
        }
        ContractPart::RequestBody { media_type } => (operation.get("requestBody")?, media_type),
        _ => return None,
    };
    let (holder, _) = doc.resolve(holder).ok()?;
    let content = holder.get("content")?.as_object()?;
    let media = match media_type {
        Some(wanted) => {
            content
                .iter()
                .find(|(m, _)| normalize_media_type(m) == *wanted)?
                .1
        }
        None => content.values().next()?,
    };
    media.get("schema")
}

/// The schema of property `name` of `node`, looking into composed members.
///
/// `searched` maps each node already searched for `name` to the shallowest
/// depth it was searched from. A node searched again from no shallower can
/// only fail again, so it is skipped: members that refer to the same schema
/// (`allOf: [$ref B, $ref B]` at every level) made the search exponential.
fn property<'a>(
    doc: &'a Document,
    node: &'a Value,
    name: &str,
    depth: usize,
    searched: &mut HashMap<*const Value, usize>,
) -> Option<&'a Value> {
    let key = std::ptr::from_ref(node);
    if searched.get(&key).is_some_and(|&from| from <= depth) {
        return None;
    }
    searched.insert(key, depth);
    if let Some(found) = node.get("properties").and_then(|p| p.get(name)) {
        return Some(found);
    }
    if depth >= MAX_COMPOSITION_DEPTH {
        return None;
    }
    ["allOf", "anyOf", "oneOf"]
        .iter()
        .filter_map(|key| node.get(key)?.as_array())
        .flatten()
        .find_map(|member| {
            let (member, _) = doc.resolve(member).ok()?;
            property(doc, member, name, depth + 1, searched)
        })
}

/// The `anyOf` / `oneOf` member a variant label names: a component name for
/// references, a type otherwise.
fn variant<'a>(doc: &'a Document, node: &'a Value, label: &str) -> Option<&'a Value> {
    let members = || {
        ["anyOf", "oneOf"]
            .iter()
            .filter_map(|key| node.get(key)?.as_array())
            .flatten()
    };
    members()
        .find(|member| {
            member
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|r| r.rsplit('/').next())
                == Some(label)
        })
        .or_else(|| {
            members().find(|member| {
                doc.resolve(member)
                    .ok()
                    .and_then(|(m, _)| m.get("type")?.as_str())
                    == Some(label)
            })
        })
}

#[cfg(test)]
mod tests {
    use gitgo_core::{FieldPath, HttpMethod};
    use serde_json::json;

    use super::*;

    fn doc() -> Document {
        Document::from_value(json!({
            "openapi": "3.0.0",
            "info": {"title": "t", "version": "2025-03-31.basil"},
            "paths": {
                "/v1/invoices/{invoice}": {"get": {"responses": {"200": {"content": {
                    "application/json": {"schema": {"$ref": "#/components/schemas/invoice"}}
                }}}}},
                "/v1/subscriptions": {"get": {"responses": {"200": {"content": {
                    "application/json": {"schema": {"type": "object", "properties": {
                        "data": {"type": "array", "items": {"$ref": "#/components/schemas/subscription"}}
                    }}}
                }}}}}
            },
            "components": {"schemas": {
                "invoice": {"type": "object", "properties": {
                    "paid": {"type": "boolean"},
                    "customer": {"anyOf": [{"type": "string"}, {"$ref": "#/components/schemas/customer"}]},
                    "lines": {"type": "object", "properties": {
                        "data": {"type": "array", "items": {"$ref": "#/components/schemas/line_item"}}
                    }},
                    "status_transitions": {"$ref": "#/components/schemas/invoices_resource_status_transitions"}
                }},
                "line_item": {"type": "object", "properties": {"plan": {"$ref": "#/components/schemas/plan"}}},
                "plan": {"type": "object", "properties": {"id": {"type": "string"}}},
                "customer": {"type": "object", "properties": {"email": {"type": "string"}}},
                "invoices_resource_status_transitions": {"type": "object", "properties": {"paid_at": {"type": "integer"}}},
                "subscription": {"type": "object", "properties": {"current_period_end": {"type": "integer"}}}
            }}
        }))
        .unwrap()
    }

    fn at(path: &str, segments: Vec<FieldSegment>) -> ApiLocation {
        let mut field_path = FieldPath::root();
        for segment in segments {
            field_path = field_path.child(segment);
        }
        ApiLocation {
            surface: Surface::Operation {
                method: HttpMethod::Get,
                path: path.to_owned(),
                operation_id: None,
            },
            part: ContractPart::Response {
                status: "200".to_owned(),
                media_type: Some("application/json".to_owned()),
            },
            field_path,
            schema: None,
        }
    }

    fn prop(name: &str) -> FieldSegment {
        FieldSegment::Property(name.to_owned())
    }

    #[test]
    fn finds_the_component_that_holds_the_field() {
        let doc = doc();
        let invoice = "/v1/invoices/{id}";
        assert_eq!(
            field_owner(&doc, &at(invoice, vec![prop("paid")])),
            Some(("invoice", 0))
        );
        // The changed field's own type is not its owner.
        assert_eq!(
            field_owner(
                &doc,
                &at(
                    invoice,
                    vec![
                        prop("lines"),
                        prop("data"),
                        FieldSegment::Items,
                        prop("plan")
                    ]
                )
            ),
            Some(("line_item", 3))
        );
        assert_eq!(
            field_owner(
                &doc,
                &at(invoice, vec![prop("status_transitions"), prop("paid_at")])
            ),
            Some(("invoices_resource_status_transitions", 1))
        );
        assert_eq!(
            field_owner(
                &doc,
                &at(
                    invoice,
                    vec![
                        prop("customer"),
                        FieldSegment::Variant("customer".into()),
                        prop("email")
                    ]
                )
            ),
            Some(("customer", 2))
        );
        assert_eq!(
            field_owner(
                &doc,
                &at(
                    "/v1/subscriptions",
                    vec![
                        prop("data"),
                        FieldSegment::Items,
                        prop("current_period_end")
                    ]
                )
            ),
            Some(("subscription", 2))
        );
    }

    #[test]
    fn unknown_paths_have_no_owner() {
        let doc = doc();
        assert_eq!(
            field_owner(
                &doc,
                &at("/v1/invoices/{invoice}", vec![prop("gone"), prop("x")])
            ),
            None
        );
        assert_eq!(
            field_owner(&doc, &at("/v1/charges", vec![prop("paid")])),
            None
        );
        assert_eq!(
            field_owner(&doc, &at("/v1/invoices/{invoice}", vec![])),
            None
        );
    }

    #[test]
    fn repeated_composition_members_are_searched_once() {
        // `L0` lists six refs to `L1` in `allOf`, `L1` six refs to `L2`, and
        // so on. Searching every member again at every level took 6^8
        // lookups for a property no level has.
        let mut schemas = serde_json::Map::new();
        for i in 0..10 {
            let next = json!({"$ref": format!("#/components/schemas/L{}", i + 1)});
            schemas.insert(format!("L{i}"), json!({"allOf": vec![next; 6]}));
        }
        schemas["L8"]["properties"] = json!({"deep": {"type": "string"}});
        schemas["L9"]["properties"] = json!({"too_deep": {"type": "string"}});
        let doc = Document::from_value(json!({
            "openapi": "3.0.0",
            "info": {"title": "t", "version": "1"},
            "paths": {"/x": {"get": {"responses": {"200": {"content": {
                "application/json": {"schema": {"$ref": "#/components/schemas/L0"}}
            }}}}}},
            "components": {"schemas": schemas}
        }))
        .unwrap();
        let started = std::time::Instant::now();
        assert_eq!(field_owner(&doc, &at("/x", vec![prop("missing")])), None);
        // Eight levels of composition are still searched, and no more.
        assert_eq!(
            field_owner(&doc, &at("/x", vec![prop("deep")])),
            Some(("L0", 0))
        );
        assert_eq!(field_owner(&doc, &at("/x", vec![prop("too_deep")])), None);
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "took {elapsed:?}"
        );
    }
}
