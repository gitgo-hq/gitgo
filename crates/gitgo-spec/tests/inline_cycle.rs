//! A schema that reaches itself through a multi-member `allOf` property is
//! merged inline (not a `$ref` edge), so the differ must not recurse into it
//! forever. Runs on a 2 MiB stack, like tokio's `spawn_blocking` threads.

use gitgo_spec::{DiffOptions, Document, diff_documents};
use serde_json::json;

fn doc(version: &str, with_name: bool) -> Document {
    let mut props = json!({
        "id": {"type": "string"},
        "parent": {"allOf": [{"$ref": "#/components/schemas/Node"}, {"description": "the parent"}]}
    });
    if with_name {
        props["name"] = json!({"type": "string"});
    }
    Document::from_value(json!({
        "openapi": "3.0.3",
        "info": {"title": "Tree", "version": version},
        "paths": {"/nodes/{id}": {"get": {
            "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
            "responses": {"200": {"description": "ok", "content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/Node"}}}}}
        }}},
        "components": {"schemas": {"Node": {"type": "object", "required": ["id"], "properties": props}}}
    }))
    .expect("valid document")
}

#[test]
fn self_referencing_allof_property_terminates() {
    let handle = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(|| {
            let old = doc("1", true);
            let new = doc("2", false);
            diff_documents(&old, &new, &DiffOptions::default()).map(|d| {
                d.changes
                    .iter()
                    .map(|c| format!("{:?} {}", c.severity, c.location))
                    .collect::<Vec<_>>()
            })
        })
        .unwrap();
    let result = handle.join().expect("diff thread");
    let changes = result.expect("diff succeeds");
    assert!(
        changes.iter().any(|c| c.contains("name")),
        "removing `name` is reported: {changes:?}"
    );
}
