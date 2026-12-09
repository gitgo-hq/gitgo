//! A content hash of an API description that ignores formatting.
//!
//! The hosted pipeline names the two spec versions of a change by this hash
//! (`old_spec_hash`, `new_spec_hash`), and the replay evidence a customer's CI
//! posts must carry the same pair. Both sides compute it here, so the same
//! document hashes the same whether it arrives as JSON or YAML, with keys in
//! any order, or with different whitespace.

use serde_json::Value;

use crate::Document;

/// Domain separator, so this hash never equals a hash of something else.
const DOMAIN: &[u8] = b"gitgo-openapi-canonical-v1\0";

/// BLAKE3 (lower-case hex) of the canonical form of a parsed tree: object
/// keys sorted, and every string, number, key and container length-prefixed.
///
/// The hosted service uses the same scheme for snapshot hashes.
pub fn canonical_hash(root: &Value) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN);
    feed(&mut hasher, root);
    hasher.finalize().to_hex().to_string()
}

impl Document {
    /// [`canonical_hash`] of this document.
    pub fn content_hash(&self) -> String {
        canonical_hash(self.root())
    }
}

fn len(hasher: &mut blake3::Hasher, n: usize) {
    hasher.update(&u64::try_from(n).unwrap_or(u64::MAX).to_le_bytes());
}

/// Small stack buffer for formatting JSON numbers without heap allocation.
struct StackNum {
    buf: [u8; 64],
    len: usize,
}

impl std::fmt::Write for StackNum {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        let end = self.len.checked_add(bytes.len()).ok_or(std::fmt::Error)?;
        if end > self.buf.len() {
            return Err(std::fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

/// The parsers bound the depth of `value`, which bounds this recursion.
fn feed(hasher: &mut blake3::Hasher, value: &Value) {
    use std::fmt::Write as _;

    match value {
        Value::Null => {
            hasher.update(b"n");
        }
        Value::Bool(b) => {
            hasher.update(if *b { b"t" } else { b"f" });
        }
        Value::Number(n) => {
            hasher.update(b"#");
            let mut stack = StackNum {
                buf: [0; 64],
                len: 0,
            };
            if write!(stack, "{n}").is_ok() {
                let bytes = &stack.buf[..stack.len];
                len(hasher, bytes.len());
                hasher.update(bytes);
            } else {
                let text = n.to_string();
                len(hasher, text.len());
                hasher.update(text.as_bytes());
            }
        }
        Value::String(text) => {
            hasher.update(b"s");
            len(hasher, text.len());
            hasher.update(text.as_bytes());
        }
        Value::Array(items) => {
            hasher.update(b"[");
            len(hasher, items.len());
            for item in items {
                feed(hasher, item);
            }
        }
        Value::Object(map) => {
            hasher.update(b"{");
            len(hasher, map.len());
            // `serde_json::Map` is backed by a sorted `BTreeMap` unless a
            // downstream crate enables `serde_json/preserve_order`. Check
            // sortedness with zero allocation on the common path.
            if map.keys().is_sorted() {
                for (key, item) in map {
                    len(hasher, key.len());
                    hasher.update(key.as_bytes());
                    feed(hasher, item);
                }
            } else {
                let mut entries: Vec<(&String, &Value)> = map.iter().collect();
                entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
                for (key, item) in entries {
                    len(hasher, key.len());
                    hasher.update(key.as_bytes());
                    feed(hasher, item);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON: &str = r#"{"openapi":"3.0.0","info":{"title":"T","version":"1"},"paths":{"/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}"#;
    const YAML: &str = "info:\n  version: '1'\n  title: T\npaths:\n  /a:\n    get:\n      responses:\n        '200':\n          description: ok\nopenapi: 3.0.0\n";

    #[test]
    fn formatting_does_not_change_the_hash() {
        let json = Document::parse(JSON.as_bytes()).unwrap();
        let yaml = Document::parse(YAML.as_bytes()).unwrap();
        assert_eq!(json.content_hash(), yaml.content_hash());
        assert_eq!(json.content_hash().len(), 64);
    }

    #[test]
    fn content_changes_change_the_hash() {
        let a = Document::parse(JSON.as_bytes()).unwrap();
        let b = Document::parse(JSON.replace("\"ok\"", "\"OK\"").as_bytes()).unwrap();
        assert_ne!(a.content_hash(), b.content_hash());
    }

    #[test]
    fn key_order_is_ignored_and_types_are_distinguished() {
        let tree: Value = serde_json::json!({"b": [1, "x", null], "a": {"t": true}});
        assert_eq!(canonical_hash(&tree), canonical_hash(&tree.clone()));
        assert_eq!(
            canonical_hash(&tree),
            canonical_hash(&serde_json::json!({"a": {"t": true}, "b": [1, "x", null]}))
        );
        assert_ne!(
            canonical_hash(&serde_json::json!("ab")),
            canonical_hash(&serde_json::json!(["a", "b"]))
        );
    }
}
