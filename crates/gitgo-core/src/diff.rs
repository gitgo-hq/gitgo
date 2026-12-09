//! The unified semantic diff IR.
//!
//! Every vendor-spec comparison is lowered into a flat list of [`SemanticChange`]s.
//! Each change says *what* moved ([`ChangeKind`]), *where* it lives in the contract
//! ([`ApiLocation`]), *which way data flows* there ([`Direction`]) and how dangerous
//! it is for an integrating codebase ([`Severity`]).

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::http::{HttpMethod, ParamLocation};

/// How dangerous a change is for code that integrates with the API.
///
/// Ordered so that `Breaking > Risky > Info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Additive or relaxing change; existing integrations keep working.
    Info,
    /// Compatible by contract, but commonly breaks real code
    /// (new enum values, deprecations, new union variants).
    Risky,
    /// Existing integrations will fail or misbehave.
    Breaking,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Risky => "risky",
            Self::Breaking => "breaking",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Data flow relative to the integrating codebase.
///
/// Severity is directional: narrowing what the vendor *accepts* breaks
/// [`Outbound`](Direction::Outbound) data, widening what the vendor *emits*
/// breaks [`Inbound`](Direction::Inbound) data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// Data your code sends: request parameters and bodies, webhook acknowledgements.
    Outbound,
    /// Data your code receives: responses, webhook payloads.
    Inbound,
}

impl Direction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Outbound => "outbound",
            Self::Inbound => "inbound",
        }
    }
}

/// The API entry point a change belongs to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Surface {
    /// A request your code makes to the vendor.
    Operation {
        method: HttpMethod,
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<String>,
    },
    /// A request the vendor makes to your code (`OpenAPI` 3.1 `webhooks`).
    Webhook {
        name: String,
        method: HttpMethod,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<String>,
    },
}

impl Surface {
    pub fn method(&self) -> HttpMethod {
        match self {
            Self::Operation { method, .. } | Self::Webhook { method, .. } => *method,
        }
    }

    pub fn operation_id(&self) -> Option<&str> {
        match self {
            Self::Operation { operation_id, .. } | Self::Webhook { operation_id, .. } => {
                operation_id.as_deref()
            }
        }
    }

    pub const fn is_webhook(&self) -> bool {
        matches!(self, Self::Webhook { .. })
    }
}

impl fmt::Display for Surface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Operation { method, path, .. } => write!(f, "{method} {path}"),
            Self::Webhook { name, method, .. } => write!(f, "webhook {name} ({method})"),
        }
    }
}

/// The section of an operation contract a change sits in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "part", rename_all = "snake_case")]
pub enum ContractPart {
    Operation,
    Security,
    Parameter {
        location: ParamLocation,
        name: String,
    },
    RequestBody {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
    },
    Response {
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
    },
    ResponseHeader {
        status: String,
        name: String,
    },
}

impl fmt::Display for ContractPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Operation => f.write_str("operation"),
            Self::Security => f.write_str("security"),
            Self::Parameter { location, name } => write!(f, "{location} parameter `{name}`"),
            Self::RequestBody { media_type: None } => f.write_str("request body"),
            Self::RequestBody {
                media_type: Some(m),
            } => write!(f, "request body ({m})"),
            Self::Response {
                status,
                media_type: None,
            } => write!(f, "response {status}"),
            Self::Response {
                status,
                media_type: Some(m),
            } => write!(f, "response {status} ({m})"),
            Self::ResponseHeader { status, name } => {
                write!(f, "response {status} header `{name}`")
            }
        }
    }
}

/// One step into a schema.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "segment", content = "name", rename_all = "snake_case")]
pub enum FieldSegment {
    /// A named object property.
    Property(String),
    /// Any element of an array.
    Items,
    /// Any value of a map-like object (`additionalProperties`).
    AdditionalProperties,
    /// One branch of an `anyOf` / `oneOf` union, named by component or type.
    Variant(String),
}

/// A path from a body/parameter root into a nested schema location.
///
/// Rendered JSONPath-style: `$.charges.data[].id`, `$.metadata.*`,
/// `$.customer<customer>.email`.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FieldPath(Vec<FieldSegment>);

impl FieldPath {
    /// The schema root (`$`).
    pub const fn root() -> Self {
        Self(Vec::new())
    }

    pub fn segments(&self) -> &[FieldSegment] {
        &self.0
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// A new path with `segment` appended.
    #[must_use]
    pub fn child(&self, segment: FieldSegment) -> Self {
        let mut segments = Vec::with_capacity(self.0.len() + 1);
        segments.extend_from_slice(&self.0);
        segments.push(segment);
        Self(segments)
    }

    /// A new path made of `self` followed by `suffix`.
    #[must_use]
    pub fn join(&self, suffix: &Self) -> Self {
        let mut segments = Vec::with_capacity(self.0.len() + suffix.0.len());
        segments.extend_from_slice(&self.0);
        segments.extend_from_slice(&suffix.0);
        Self(segments)
    }

    /// Property names along the path, skipping array, map and union steps.
    ///
    /// This is the accessor chain source code uses (`intent.charges.data`).
    pub fn property_chain(&self) -> impl Iterator<Item = &str> {
        self.0.iter().filter_map(|s| match s {
            FieldSegment::Property(p) => Some(p.as_str()),
            _ => None,
        })
    }

    /// The last property name on the path, if any.
    pub fn leaf_property(&self) -> Option<&str> {
        self.property_chain().last()
    }
}

impl FromIterator<FieldSegment> for FieldPath {
    fn from_iter<T: IntoIterator<Item = FieldSegment>>(iter: T) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl fmt::Display for FieldPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("$")?;
        for segment in &self.0 {
            match segment {
                FieldSegment::Property(p) => write!(f, ".{p}")?,
                FieldSegment::Items => f.write_str("[]")?,
                FieldSegment::AdditionalProperties => f.write_str(".*")?,
                FieldSegment::Variant(v) => write!(f, "<{v}>")?,
            }
        }
        Ok(())
    }
}

/// Exact address of a change inside an API contract.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ApiLocation {
    pub surface: Surface,
    pub part: ContractPart,
    pub field_path: FieldPath,
    /// Innermost named schema component that owns the changed node
    /// (`payment_intent`, `charge`), when the change sits inside one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
}

impl fmt::Display for ApiLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} · {}", self.surface, self.part)?;
        if !self.field_path.is_root() {
            write!(f, " · {}", self.field_path)?;
        }
        Ok(())
    }
}

/// What changed. Payloads carry the before/after facts needed to explain and patch it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ChangeKind {
    OperationRemoved,
    OperationAdded,
    OperationDeprecated,
    /// The operation's `operationId` changed. Requests are unaffected, but
    /// clients and server stubs generated from the description name their
    /// methods after it, so code calling the old method no longer builds.
    OperationIdChanged {
        from: String,
        to: String,
    },
    /// An accepted authentication alternative disappeared.
    SecurityRequirementRemoved {
        schemes: Vec<String>,
    },
    SecurityRequirementAdded {
        schemes: Vec<String>,
    },
    ParameterRemoved,
    ParameterAdded {
        required: bool,
    },
    ParameterBecameRequired,
    ParameterBecameOptional,
    ParameterDeprecated,
    RequestBodyAdded {
        required: bool,
    },
    RequestBodyRemoved,
    RequestBodyBecameRequired,
    RequestBodyBecameOptional,
    MediaTypeRemoved,
    MediaTypeAdded,
    ResponseStatusRemoved,
    ResponseStatusAdded,
    ResponseHeaderRemoved {
        required: bool,
    },
    ResponseHeaderAdded {
        required: bool,
    },
    ResponseHeaderBecameRequired,
    ResponseHeaderBecameOptional,
    PropertyRemoved,
    PropertyAdded {
        required: bool,
    },
    PropertyBecameRequired,
    PropertyBecameOptional,
    PropertyDeprecated,
    BecameReadOnly,
    BecameWriteOnly,
    TypeChanged {
        from: Vec<String>,
        to: Vec<String>,
    },
    NullabilityChanged {
        nullable: bool,
    },
    FormatChanged {
        from: Option<String>,
        to: Option<String>,
    },
    EnumValueRemoved {
        value: Value,
    },
    EnumValueAdded {
        value: Value,
    },
    /// A previously free-form value is now restricted to a closed set.
    EnumConstraintAdded {
        values: Vec<Value>,
    },
    /// A previously closed set of values is now free-form.
    EnumConstraintRemoved,
    ConstraintTightened {
        constraint: String,
        from: Option<Value>,
        to: Option<Value>,
    },
    ConstraintRelaxed {
        constraint: String,
        from: Option<Value>,
        to: Option<Value>,
    },
    VariantRemoved {
        variant: String,
    },
    VariantAdded {
        variant: String,
    },
    /// The property whose value picks a `oneOf`/`anyOf` variant changed,
    /// appeared or went away.
    DiscriminatorChanged {
        from: Option<String>,
        to: Option<String>,
    },
    /// A discriminator value no longer selects a variant.
    DiscriminatorValueRemoved {
        value: String,
    },
    /// A new discriminator value selects a variant.
    DiscriminatorValueAdded {
        value: String,
    },
    /// The operation could not be read on one side, so its changes are not
    /// reported.
    OperationNotCompared {
        reason: String,
    },
    AdditionalPropertiesRestricted,
    AdditionalPropertiesAllowed,
}

impl ChangeKind {
    /// Stable kebab-case identifier, used in rule ids, docs URLs and suppressions.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::OperationRemoved => "operation-removed",
            Self::OperationAdded => "operation-added",
            Self::OperationDeprecated => "operation-deprecated",
            Self::OperationIdChanged { .. } => "operation-id-changed",
            Self::SecurityRequirementRemoved { .. } => "security-requirement-removed",
            Self::SecurityRequirementAdded { .. } => "security-requirement-added",
            Self::ParameterRemoved => "parameter-removed",
            Self::ParameterAdded { required: true } => "required-parameter-added",
            Self::ParameterAdded { required: false } => "optional-parameter-added",
            Self::ParameterBecameRequired => "parameter-became-required",
            Self::ParameterBecameOptional => "parameter-became-optional",
            Self::ParameterDeprecated => "parameter-deprecated",
            Self::RequestBodyAdded { required: true } => "required-body-added",
            Self::RequestBodyAdded { required: false } => "optional-body-added",
            Self::RequestBodyRemoved => "body-removed",
            Self::RequestBodyBecameRequired => "body-became-required",
            Self::RequestBodyBecameOptional => "body-became-optional",
            Self::MediaTypeRemoved => "media-type-removed",
            Self::MediaTypeAdded => "media-type-added",
            Self::ResponseStatusRemoved => "status-removed",
            Self::ResponseStatusAdded => "status-added",
            Self::ResponseHeaderRemoved { .. } => "header-removed",
            Self::ResponseHeaderAdded { .. } => "header-added",
            Self::ResponseHeaderBecameRequired => "header-became-required",
            Self::ResponseHeaderBecameOptional => "header-became-optional",
            Self::PropertyRemoved => "property-removed",
            Self::PropertyAdded { required: true } => "required-property-added",
            Self::PropertyAdded { required: false } => "optional-property-added",
            Self::PropertyBecameRequired => "property-became-required",
            Self::PropertyBecameOptional => "property-became-optional",
            Self::PropertyDeprecated => "property-deprecated",
            Self::BecameReadOnly => "became-read-only",
            Self::BecameWriteOnly => "became-write-only",
            Self::TypeChanged { .. } => "type-changed",
            Self::NullabilityChanged { nullable: true } => "became-nullable",
            Self::NullabilityChanged { nullable: false } => "became-non-nullable",
            Self::FormatChanged { .. } => "format-changed",
            Self::EnumValueRemoved { .. } => "enum-value-removed",
            Self::EnumValueAdded { .. } => "enum-value-added",
            Self::EnumConstraintAdded { .. } => "enum-constraint-added",
            Self::EnumConstraintRemoved => "enum-constraint-removed",
            Self::ConstraintTightened { .. } => "constraint-tightened",
            Self::ConstraintRelaxed { .. } => "constraint-relaxed",
            Self::VariantRemoved { .. } => "variant-removed",
            Self::VariantAdded { .. } => "variant-added",
            Self::DiscriminatorChanged { .. } => "discriminator-changed",
            Self::DiscriminatorValueRemoved { .. } => "discriminator-value-removed",
            Self::DiscriminatorValueAdded { .. } => "discriminator-value-added",
            Self::OperationNotCompared { .. } => "operation-not-compared",
            Self::AdditionalPropertiesRestricted => "additional-properties-restricted",
            Self::AdditionalPropertiesAllowed => "additional-properties-allowed",
        }
    }
}

/// One classified change in an API contract.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemanticChange {
    pub severity: Severity,
    /// `None` for operation-level changes that are not tied to a data direction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<Direction>,
    pub kind: ChangeKind,
    pub location: ApiLocation,
    pub message: String,
}

impl SemanticChange {
    /// Stable rule identifier such as `response-property-removed` or
    /// `webhook-request-enum-value-added`.
    pub fn rule_id(&self) -> String {
        let scope = match self.location.part {
            ContractPart::Operation | ContractPart::Security => "",
            ContractPart::Parameter { .. } | ContractPart::RequestBody { .. } => "request-",
            ContractPart::Response { .. } | ContractPart::ResponseHeader { .. } => "response-",
        };
        let surface = if self.location.surface.is_webhook() {
            "webhook-"
        } else {
            ""
        };
        format!("{surface}{scope}{}", self.kind.code())
    }
}

/// Counts per severity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub breaking: usize,
    pub risky: usize,
    pub info: usize,
    /// Distinct operations/webhooks with at least one breaking change.
    pub operations_broken: usize,
}

/// The full semantic diff between two versions of one vendor API.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpecDiff {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub from_version: String,
    pub to_version: String,
    pub changes: Vec<SemanticChange>,
}

impl SpecDiff {
    pub fn summary(&self) -> Summary {
        let mut summary = Summary::default();
        let mut broken = BTreeSet::new();
        for change in &self.changes {
            match change.severity {
                Severity::Breaking => {
                    summary.breaking += 1;
                    broken.insert(&change.location.surface);
                }
                Severity::Risky => summary.risky += 1,
                Severity::Info => summary.info += 1,
            }
        }
        summary.operations_broken = broken.len();
        summary
    }

    pub fn has_breaking(&self) -> bool {
        self.changes
            .iter()
            .any(|c| c.severity == Severity::Breaking)
    }

    /// Changes at or above `min` severity.
    pub fn at_least(&self, min: Severity) -> impl Iterator<Item = &SemanticChange> {
        self.changes.iter().filter(move |c| c.severity >= min)
    }

    pub fn breaking(&self) -> impl Iterator<Item = &SemanticChange> {
        self.at_least(Severity::Breaking)
    }

    /// Highest severity present, if there are any changes.
    pub fn max_severity(&self) -> Option<Severity> {
        self.changes.iter().map(|c| c.severity).max()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(severity: Severity, path: &str) -> SemanticChange {
        SemanticChange {
            severity,
            direction: Some(Direction::Inbound),
            kind: ChangeKind::PropertyRemoved,
            location: ApiLocation {
                surface: Surface::Operation {
                    method: HttpMethod::Get,
                    path: path.to_owned(),
                    operation_id: None,
                },
                part: ContractPart::Response {
                    status: "200".into(),
                    media_type: Some("application/json".into()),
                },
                field_path: FieldPath::root().child(FieldSegment::Property("charges".into())),
                schema: Some("payment_intent".into()),
            },
            message: String::new(),
        }
    }

    #[test]
    fn field_path_renders_jsonpath_style() {
        let path: FieldPath = [
            FieldSegment::Property("customer".into()),
            FieldSegment::Variant("customer".into()),
            FieldSegment::Property("sources".into()),
            FieldSegment::Items,
            FieldSegment::Property("metadata".into()),
            FieldSegment::AdditionalProperties,
        ]
        .into_iter()
        .collect();
        assert_eq!(
            path.to_string(),
            "$.customer<customer>.sources[].metadata.*"
        );
        assert_eq!(
            path.property_chain().collect::<Vec<_>>(),
            ["customer", "sources", "metadata"]
        );
        assert_eq!(FieldPath::root().to_string(), "$");
    }

    #[test]
    fn summary_counts_and_deduplicates_broken_operations() {
        let diff = SpecDiff {
            title: None,
            from_version: "2022-08-01".into(),
            to_version: "2022-11-15".into(),
            changes: vec![
                change(Severity::Breaking, "/v1/payment_intents"),
                change(Severity::Breaking, "/v1/payment_intents"),
                change(Severity::Breaking, "/v1/charges"),
                change(Severity::Risky, "/v1/charges"),
                change(Severity::Info, "/v1/charges"),
            ],
        };
        let s = diff.summary();
        assert_eq!(
            (s.breaking, s.risky, s.info, s.operations_broken),
            (3, 1, 1, 2)
        );
        assert_eq!(diff.max_severity(), Some(Severity::Breaking));
        assert_eq!(diff.at_least(Severity::Risky).count(), 4);
    }

    #[test]
    fn rule_ids_are_scoped_by_part_and_surface() {
        let mut c = change(Severity::Breaking, "/v1/payment_intents");
        assert_eq!(c.rule_id(), "response-property-removed");
        c.location.surface = Surface::Webhook {
            name: "payment_intent.succeeded".into(),
            method: HttpMethod::Post,
            operation_id: None,
        };
        c.location.part = ContractPart::RequestBody { media_type: None };
        assert_eq!(c.rule_id(), "webhook-request-property-removed");
    }

    #[test]
    fn spec_diff_serializes_to_stable_json() {
        let diff = SpecDiff {
            title: Some("Stripe API".into()),
            from_version: "2022-08-01".into(),
            to_version: "2022-11-15".into(),
            changes: vec![change(Severity::Breaking, "/v1/payment_intents/{intent}")],
        };
        let json = serde_json::to_value(&diff).unwrap();
        assert_eq!(json["changes"][0]["severity"], "breaking");
        assert_eq!(json["changes"][0]["kind"]["type"], "property_removed");
        assert_eq!(
            json["changes"][0]["location"]["surface"]["kind"],
            "operation"
        );
        assert_eq!(
            json["changes"][0]["location"]["field_path"][0],
            serde_json::json!({"segment": "property", "name": "charges"})
        );
        let back: SpecDiff = serde_json::from_value(json).unwrap();
        assert_eq!(back, diff);
    }
}
