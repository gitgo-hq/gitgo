//! `gitgo-spec`: the `OpenAPI` 3.0/3.1 breaking-change engine.
//!
//! Compares two versions of a vendor API description (Stripe, Shopify, any
//! `OpenAPI` document) and lowers every contract change into the
//! [`gitgo_core::SpecDiff`] IR with a direction-aware severity:
//!
//! * **Outbound** data (request parameters and bodies) breaks when the vendor
//!   *narrows* what it accepts: removed or newly required parameters, removed enum
//!   values, tightened constraints, dropped union variants, removed media types.
//! * **Inbound** data (responses, webhook payloads) breaks when the vendor *widens*
//!   what it emits: removed or optional fields, newly nullable fields, type changes;
//!   new enum values and union variants are flagged as risky.
//!
//! ```
//! let old = br#"{"openapi":"3.0.0","info":{"title":"Stripe","version":"2022-08-01"},
//!   "paths":{"/v1/payment_intents/{intent}":{"get":{"responses":{"200":{"description":"ok",
//!   "content":{"application/json":{"schema":{"type":"object","required":["charges"],
//!   "properties":{"charges":{"type":"object"}}}}}}}}}}}"#;
//! let new = br#"{"openapi":"3.0.0","info":{"title":"Stripe","version":"2022-11-15"},
//!   "paths":{"/v1/payment_intents/{intent}":{"get":{"responses":{"200":{"description":"ok",
//!   "content":{"application/json":{"schema":{"type":"object","properties":{}}}}}}}}}}"#;
//! let diff = gitgo_spec::diff(old, new).unwrap();
//! assert!(diff.has_breaking());
//! assert_eq!(diff.changes[0].rule_id(), "response-property-removed");
//! ```

mod budget;
mod differ;
mod document;
mod error;
mod hash;
mod message;
mod owner;
mod schema;
mod surface;
pub mod yaml;

pub use differ::{DiffOptions, diff_documents};
pub use document::{Document, OpenApiVersion};
pub use error::SpecError;
pub use gitgo_core;
pub use hash::canonical_hash;
pub use owner::field_owner;
pub use yaml::{YamlValue, parse_yaml, to_yaml_string};

/// Parse two JSON/YAML documents and diff them with default options.
pub fn diff(old: &[u8], new: &[u8]) -> Result<gitgo_core::SpecDiff, SpecError> {
    let old = Document::parse(old)?;
    let new = Document::parse(new)?;
    diff_documents(&old, &new, &DiffOptions::default())
}
