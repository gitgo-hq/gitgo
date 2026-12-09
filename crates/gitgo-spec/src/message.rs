//! Human-readable one-line explanations for each change.

use gitgo_core::{ApiLocation, ChangeKind};
use serde_json::Value;

/// A character that must not reach a report as itself: a line break or
/// other control character, which starts a line (or a CI command) of its
/// own, or a bidirectional formatting character, which reorders or hides
/// the text around it where it is shown.
pub(crate) fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

/// `text` with each [`is_hidden`] character written as its escape (`\u{202e}`).
pub(crate) fn escape_hidden(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_hidden(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// One line explaining `kind` at `location`. Names and values come from the
/// documents, so a hidden character in one is escaped.
pub(crate) fn describe(kind: &ChangeKind, location: &ApiLocation) -> String {
    let message = explain(kind, location);
    if message.chars().any(is_hidden) {
        escape_hidden(&message)
    } else {
        message
    }
}

#[allow(clippy::too_many_lines, reason = "one arm per ChangeKind variant")]
fn explain(kind: &ChangeKind, location: &ApiLocation) -> String {
    let surface = &location.surface;
    let part = &location.part;
    let at = if location.field_path.is_root() {
        part.to_string()
    } else {
        format!("{} in {part}", location.field_path)
    };
    match kind {
        ChangeKind::OperationRemoved => format!("{surface} was removed"),
        ChangeKind::OperationAdded => format!("{surface} was added"),
        ChangeKind::OperationDeprecated => format!("{surface} is now deprecated"),
        ChangeKind::OperationIdChanged { from, to } => format!(
            "operationId {from} was renamed to {to}; clients generated from this description \
             no longer have a {from} method"
        ),
        ChangeKind::SecurityRequirementRemoved { schemes } if schemes.is_empty() => {
            "anonymous access was removed; authentication is now required".to_owned()
        }
        ChangeKind::SecurityRequirementRemoved { schemes } => {
            format!(
                "authentication via {} is no longer accepted",
                schemes.join(" + ")
            )
        }
        ChangeKind::SecurityRequirementAdded { schemes } if schemes.is_empty() => {
            "anonymous access is now allowed".to_owned()
        }
        ChangeKind::SecurityRequirementAdded { schemes } => {
            format!("authentication via {} is now accepted", schemes.join(" + "))
        }
        ChangeKind::ParameterRemoved => format!("{part} was removed"),
        ChangeKind::ParameterAdded { required: true } => format!("new required {part}"),
        ChangeKind::ParameterAdded { required: false } => format!("new optional {part}"),
        ChangeKind::ParameterBecameRequired => format!("{part} is now required"),
        ChangeKind::ParameterBecameOptional => format!("{part} is now optional"),
        ChangeKind::ParameterDeprecated => format!("{part} is now deprecated"),
        ChangeKind::RequestBodyAdded { required: true } => {
            "a request body is now required".to_owned()
        }
        ChangeKind::RequestBodyAdded { required: false } => {
            "an optional request body was added".to_owned()
        }
        ChangeKind::RequestBodyRemoved => "the request body is no longer accepted".to_owned(),
        ChangeKind::RequestBodyBecameRequired => "the request body is now required".to_owned(),
        ChangeKind::RequestBodyBecameOptional => "the request body is now optional".to_owned(),
        ChangeKind::MediaTypeRemoved => format!("{part} is no longer supported"),
        ChangeKind::MediaTypeAdded => format!("{part} is now supported"),
        ChangeKind::ResponseStatusRemoved => format!("{part} is no longer returned"),
        ChangeKind::ResponseStatusAdded => format!("{part} may now be returned"),
        ChangeKind::ResponseHeaderRemoved { .. } => format!("{part} is no longer sent"),
        ChangeKind::ResponseHeaderAdded { .. } => format!("{part} is now sent"),
        ChangeKind::ResponseHeaderBecameRequired => format!("{part} is now always sent"),
        ChangeKind::ResponseHeaderBecameOptional => format!("{part} may now be absent"),
        ChangeKind::PropertyRemoved => format!("{at} was removed"),
        ChangeKind::PropertyAdded { required: true } => format!("new required property {at}"),
        ChangeKind::PropertyAdded { required: false } => format!("new optional property {at}"),
        ChangeKind::PropertyBecameRequired => format!("{at} is now required"),
        ChangeKind::PropertyBecameOptional => format!("{at} is now optional and may be absent"),
        ChangeKind::PropertyDeprecated => format!("{at} is now deprecated"),
        ChangeKind::BecameReadOnly => format!("{at} is now read-only and can no longer be sent"),
        ChangeKind::BecameWriteOnly => format!("{at} is now write-only and is no longer returned"),
        ChangeKind::TypeChanged { from, to } => {
            format!(
                "type of {at} changed from {} to {}",
                from.join("|"),
                to.join("|")
            )
        }
        ChangeKind::NullabilityChanged { nullable: true } => format!("{at} can now be null"),
        ChangeKind::NullabilityChanged { nullable: false } => {
            format!("{at} no longer accepts null")
        }
        ChangeKind::FormatChanged { from, to } => format!(
            "format of {at} changed from {} to {}",
            from.as_deref().unwrap_or("none"),
            to.as_deref().unwrap_or("none")
        ),
        ChangeKind::EnumValueRemoved { value } => {
            format!("enum value {} was removed from {at}", literal(value))
        }
        ChangeKind::EnumValueAdded { value } => {
            format!("enum value {} was added to {at}", literal(value))
        }
        ChangeKind::EnumConstraintAdded { values } => format!(
            "{at} is now restricted to [{}]",
            values.iter().map(literal).collect::<Vec<_>>().join(", ")
        ),
        ChangeKind::EnumConstraintRemoved => {
            format!("{at} is no longer restricted to a fixed set of values")
        }
        ChangeKind::ConstraintTightened {
            constraint,
            from,
            to,
        } => format!(
            "`{constraint}` on {at} tightened from {} to {}",
            bound(from.as_ref()),
            bound(to.as_ref())
        ),
        ChangeKind::ConstraintRelaxed {
            constraint,
            from,
            to,
        } => format!(
            "`{constraint}` on {at} relaxed from {} to {}",
            bound(from.as_ref()),
            bound(to.as_ref())
        ),
        ChangeKind::VariantRemoved { variant } => {
            format!("{at} no longer accepts the `{variant}` variant")
        }
        ChangeKind::VariantAdded { variant } => format!("{at} gained the `{variant}` variant"),
        ChangeKind::DiscriminatorChanged {
            from: Some(from),
            to: Some(to),
        } => format!("{at} now picks its variant by `{to}` instead of `{from}`"),
        ChangeKind::DiscriminatorChanged { from: None, to } => format!(
            "{at} now picks its variant by `{}`",
            to.as_deref().unwrap_or("an unnamed property")
        ),
        ChangeKind::DiscriminatorChanged {
            from: Some(from),
            to: None,
        } => format!("{at} no longer picks its variant by `{from}`"),
        ChangeKind::DiscriminatorValueRemoved { value } => {
            format!("discriminator value \"{value}\" was removed from {at}")
        }
        ChangeKind::DiscriminatorValueAdded { value } => {
            format!("discriminator value \"{value}\" was added to {at}")
        }
        ChangeKind::OperationNotCompared { reason } => {
            format!("{surface} could not be compared, so its changes are not reported: {reason}")
        }
        ChangeKind::AdditionalPropertiesRestricted => {
            format!("{at} no longer allows undeclared properties")
        }
        ChangeKind::AdditionalPropertiesAllowed => format!("{at} now allows undeclared properties"),
    }
}

fn literal(value: &Value) -> String {
    match value {
        Value::String(s) => format!("\"{s}\""),
        other => other.to_string(),
    }
}

fn bound(value: Option<&Value>) -> String {
    value.map_or_else(|| "unset".to_owned(), ToString::to_string)
}
