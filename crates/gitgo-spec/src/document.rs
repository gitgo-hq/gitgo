use std::fmt;

use serde_json::{Map, Number, Value};

use crate::error::SpecError;
use crate::yaml::{YamlValue, parse_yaml};

pub(crate) mod nesting;

const MAX_REF_HOPS: usize = 64;

/// `OpenAPI` major/minor line of a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenApiVersion {
    V3_0,
    V3_1,
}

/// A parsed, version-checked `OpenAPI` document.
///
/// Holds the raw JSON tree; every view the engine builds borrows from it, so a
/// multi-megabyte vendor spec (Stripe's is ~7 MB) is parsed once and never copied.
#[derive(Debug, Clone)]
pub struct Document {
    root: Value,
    version: OpenApiVersion,
    /// JSON values in `root`; sizes the diff work budget.
    nodes: usize,
}

impl Document {
    /// Parse JSON or YAML bytes. JSON is detected by a leading `{`.
    pub fn parse(input: &[u8]) -> Result<Self, SpecError> {
        let text = std::str::from_utf8(input).map_err(|e| SpecError::Parse {
            format: "UTF-8",
            reason: e.to_string(),
        })?;
        let text = text.trim_start_matches('\u{feff}').trim_start();
        let root = if text.starts_with('{') {
            serde_json::from_str(text).map_err(|e| SpecError::Parse {
                format: "JSON",
                reason: e.to_string(),
            })?
        } else {
            let yaml = parse_yaml(text)?;
            yaml_to_json(yaml, &At::Root)?
        };
        Self::from_value(root)
    }

    /// Wrap an already-parsed JSON tree.
    pub fn from_value(root: Value) -> Result<Self, SpecError> {
        let Some(object) = root.as_object() else {
            return Err(SpecError::NotOpenApi);
        };
        let version = match object.get("openapi") {
            Some(Value::String(v)) if v.starts_with("3.0") => OpenApiVersion::V3_0,
            Some(Value::String(v)) if v.starts_with("3.1") => OpenApiVersion::V3_1,
            Some(other) => {
                let text = other
                    .as_str()
                    .map_or_else(|| other.to_string(), str::to_owned);
                return Err(SpecError::UnsupportedVersion(text));
            }
            None => {
                return Err(match object.get("swagger") {
                    Some(v) => SpecError::UnsupportedVersion(format!(
                        "swagger {}",
                        v.as_str().unwrap_or("2.0")
                    )),
                    None => SpecError::NotOpenApi,
                });
            }
        };
        let nodes = count_nodes(&root);
        Ok(Self {
            root,
            version,
            nodes,
        })
    }

    pub fn version(&self) -> OpenApiVersion {
        self.version
    }

    pub fn root(&self) -> &Value {
        &self.root
    }

    /// Number of JSON values in the document.
    pub(crate) fn node_count(&self) -> usize {
        self.nodes
    }

    /// `info.title`.
    pub fn title(&self) -> Option<&str> {
        self.root.pointer("/info/title").and_then(Value::as_str)
    }

    /// `info.version` — for Stripe this is the dated API version (`2022-11-15`).
    pub fn api_version(&self) -> &str {
        self.root
            .pointer("/info/version")
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    /// Follow a `$ref` chain to the first non-reference node.
    ///
    /// Returns the node and the last path segment of the final reference
    /// (the component name, e.g. `payment_intent`), or `None` if `value` was
    /// not a reference.
    pub(crate) fn resolve<'a>(
        &'a self,
        value: &'a Value,
    ) -> Result<(&'a Value, Option<&'a str>), SpecError> {
        let mut current = value;
        let mut name = None;
        for _ in 0..MAX_REF_HOPS {
            let Some(reference) = current.get("$ref").and_then(Value::as_str) else {
                return Ok((current, name));
            };
            current = self.lookup(reference)?;
            name = reference.rsplit('/').next();
        }
        let start = value.get("$ref").and_then(Value::as_str).unwrap_or("#");
        Err(SpecError::RefCycle(start.to_owned()))
    }

    fn lookup(&self, reference: &str) -> Result<&Value, SpecError> {
        let Some(fragment) = reference.strip_prefix('#') else {
            return Err(SpecError::ExternalRef(reference.to_owned()));
        };
        let pointer = percent_decode(fragment);
        self.root
            .pointer(&pointer)
            .ok_or_else(|| SpecError::UnresolvedRef(reference.to_owned()))
    }
}

fn count_nodes(root: &Value) -> usize {
    let mut count = 0;
    let mut stack = vec![root];
    while let Some(value) = stack.pop() {
        count += 1;
        match value {
            Value::Object(map) => stack.extend(map.values()),
            Value::Array(items) => stack.extend(items),
            _ => {}
        }
    }
    count
}

/// Decode `%XX` escapes in a URI fragment. JSON-pointer `~0`/`~1` escapes are
/// left for `Value::pointer`.
fn percent_decode(fragment: &str) -> String {
    if !fragment.contains('%') {
        return fragment.to_owned();
    }
    let bytes = fragment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| char::from(b).to_digit(16);
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(u8::try_from(hi * 16 + lo).unwrap_or(b'?'));
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Where [`yaml_to_json`] is in the tree, as links to the parent node.
///
/// Written out as a JSON pointer only when a node is rejected: building one
/// for every node costs the node count times the key length, and an explicit
/// YAML key (`? key`) can be megabytes long.
enum At<'a> {
    Root,
    Index(&'a At<'a>, usize),
    Key(&'a At<'a>, &'a str),
}

impl fmt::Display for At<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            At::Root => f.write_str("#"),
            At::Index(parent, i) => write!(f, "{parent}/{i}"),
            At::Key(parent, key) => write!(f, "{parent}/{key}"),
        }
    }
}

/// Lower a YAML tree into JSON, stringifying scalar map keys (`200:` → `"200"`).
fn yaml_to_json(value: YamlValue, at: &At<'_>) -> Result<Value, SpecError> {
    use YamlValue as Y;
    Ok(match value {
        Y::Null => Value::Null,
        Y::Bool(b) => Value::Bool(b),
        Y::Int(i) => Value::Number(i.into()),
        Y::UInt(u) => Value::Number(u.into()),
        Y::Float(f) => Value::Number(Number::from_f64(f).ok_or_else(|| SpecError::Invalid {
            pointer: at.to_string(),
            reason: format!("non-finite number {f}"),
        })?),
        Y::String(s) => Value::String(s),
        Y::Sequence(items) => Value::Array(
            items
                .into_iter()
                .enumerate()
                .map(|(i, v)| yaml_to_json(v, &At::Index(at, i)))
                .collect::<Result<_, _>>()?,
        ),
        Y::Mapping(mapping) => {
            let mut object = Map::with_capacity(mapping.len());
            for (key, v) in mapping {
                let key = match key {
                    Y::String(s) => s,
                    Y::Int(i) => i.to_string(),
                    Y::UInt(u) => u.to_string(),
                    Y::Float(f) => f.to_string(),
                    Y::Bool(b) => b.to_string(),
                    Y::Null => "null".to_owned(),
                    other => {
                        return Err(SpecError::Invalid {
                            pointer: at.to_string(),
                            reason: format!("unsupported mapping key {other:?}"),
                        });
                    }
                };
                let child = yaml_to_json(v, &At::Key(at, &key))?;
                object.insert(key, child);
            }
            Value::Object(object)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yaml::{MAX_ESCAPED_NUMBER, parse_yaml_with_charge};
    use serde_json::json;

    #[test]
    fn detects_versions_and_rejects_swagger() {
        let v30 = Document::from_value(json!({"openapi": "3.0.0", "paths": {}})).unwrap();
        assert_eq!(v30.version(), OpenApiVersion::V3_0);
        let v31 = Document::from_value(json!({"openapi": "3.1.0", "paths": {}})).unwrap();
        assert_eq!(v31.version(), OpenApiVersion::V3_1);
        assert_eq!(
            Document::from_value(json!({"swagger": "2.0"})).unwrap_err(),
            SpecError::UnsupportedVersion("swagger 2.0".into())
        );
        assert_eq!(
            Document::from_value(json!({"openapi": "4.0.0"})).unwrap_err(),
            SpecError::UnsupportedVersion("4.0.0".into())
        );
        assert_eq!(
            Document::from_value(json!([])).unwrap_err(),
            SpecError::NotOpenApi
        );
    }

    #[test]
    fn yaml_numeric_status_keys_become_strings() {
        let doc = Document::parse(
            b"openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths:\n  /x:\n    get:\n      responses:\n        200:\n          description: ok\n",
        )
        .unwrap();
        assert!(doc.root().pointer("/paths/~1x/get/responses/200").is_some());
    }

    #[test]
    fn yaml_conversion_errors_point_at_the_node() {
        let error =
            Document::parse(b"openapi: 3.0.0\npaths: {}\nx-a: [0, {b: .inf}]\n").unwrap_err();
        assert_eq!(
            error,
            SpecError::Invalid {
                pointer: "#/x-a/1/b".into(),
                reason: "non-finite number inf".into(),
            }
        );
        let error =
            Document::parse(b"openapi: 3.0.0\npaths: {}\nx-k:\n  ? [1]\n  : v\n").unwrap_err();
        assert!(
            matches!(&error, SpecError::Invalid { pointer, reason }
                if pointer == "#/x-k" && reason.starts_with("unsupported mapping key")),
            "{error:?}"
        );
    }

    #[test]
    fn escaped_unicode_line_breaks_in_numbers_cost_like_newlines() {
        let wrapped = |line_break: &str| {
            let digits = vec!["1".repeat(40); 20].join(&format!("\\{line_break}    "));
            format!("x-value: &v !!float \"0.{digits}\"\nx-refs: [*v, *v, *v]\n")
        };
        let plain = wrapped("\n");
        let (expected, charge) = parse_yaml_with_charge(&plain).unwrap();
        // Four copies of an 802-byte literal at one value per 8 bytes.
        assert!(charge > 4 * 100, "{charge}");
        for line_break in ["\r\n", "\r", "\u{85}", "\u{2028}", "\u{2029}"] {
            let text = wrapped(line_break);
            let (value, got_charge) = parse_yaml_with_charge(&text).unwrap();
            assert_eq!(value, expected, "{line_break:?}");
            assert_eq!(got_charge, charge, "{line_break:?}");
        }
    }

    #[test]
    fn escaped_number_literals_are_capped() {
        // Just under the cap is read; one byte more is refused before parsing.
        let under = format!("0.{}", "1".repeat(MAX_ESCAPED_NUMBER - 2));
        let over = format!("{under}1");
        let doc = |digits: &str| {
            let wrapped = digits
                .as_bytes()
                .chunks(40)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect::<Vec<_>>()
                .join("\\\u{2028}  ");
            format!(
                "openapi: 3.0.0\npaths: {{}}\nx-value: &v !!float \"{wrapped}\"\nx-refs: [*v]\n"
            )
        };
        assert!(Document::parse(doc(&under).as_bytes()).is_ok());
        let error = Document::parse(doc(&over).as_bytes()).unwrap_err();
        assert_eq!(
            error,
            SpecError::Parse {
                format: "YAML",
                reason: format!(
                    "a number written with escapes is {} bytes long once decoded; the limit is {MAX_ESCAPED_NUMBER}",
                    MAX_ESCAPED_NUMBER + 1
                ),
            }
        );
    }

    #[test]
    fn resolves_ref_chains_and_reports_names() {
        let doc = Document::from_value(json!({
            "openapi": "3.0.0",
            "components": {"schemas": {
                "alias": {"$ref": "#/components/schemas/payment_intent"},
                "payment_intent": {"type": "object"},
                "loop_a": {"$ref": "#/components/schemas/loop_b"},
                "loop_b": {"$ref": "#/components/schemas/loop_a"},
                "a/b": {"type": "string"}
            }}
        }))
        .unwrap();
        let r = json!({"$ref": "#/components/schemas/alias"});
        let (target, name) = doc.resolve(&r).unwrap();
        assert_eq!(target, &json!({"type": "object"}));
        assert_eq!(name, Some("payment_intent"));

        let escaped = json!({"$ref": "#/components/schemas/a~1b"});
        assert_eq!(doc.resolve(&escaped).unwrap().0, &json!({"type": "string"}));
        let percent = json!({"$ref": "#/components/schemas/a%7E1b"});
        assert_eq!(doc.resolve(&percent).unwrap().0, &json!({"type": "string"}));

        let cyclic = json!({"$ref": "#/components/schemas/loop_a"});
        assert!(matches!(doc.resolve(&cyclic), Err(SpecError::RefCycle(_))));
        let missing = json!({"$ref": "#/components/schemas/nope"});
        assert!(matches!(
            doc.resolve(&missing),
            Err(SpecError::UnresolvedRef(_))
        ));
        let external = json!({"$ref": "other.yaml#/x"});
        assert!(matches!(
            doc.resolve(&external),
            Err(SpecError::ExternalRef(_))
        ));
    }
}
