//! Finding messages that name the object and field a developer reads, not
//! the description's JSON path: `Subscription.current_period_end was removed
//! in Stripe API 2025-03-31.basil (GET /v1/subscriptions)`.

use gitgo_core::{ChangeKind, ContractPart, FieldSegment, SemanticChange, Surface};
use serde_json::Value;

use crate::tables::stripe::{
    KnownRemoval, api_version_gte, known_field_removal, known_operation_removal,
};
use crate::vendor::Vendor;

/// The message for `change` found between two API versions, `version`
/// being the one the code moves to. `owner` is the named schema component
/// that holds the changed field and the number of field-path segments that
/// lead into it (`gitgo_spec::field_owner`). `older` is set when `version`
/// is older than the one the code leaves (a reverted upgrade): what the
/// diff calls removed was added after it, so it "is not in" that version.
pub fn finding_message(
    change: &SemanticChange,
    owner: Option<(&str, usize)>,
    vendor: Vendor,
    version: &str,
    older: bool,
) -> String {
    finding_message_for_span(change, owner, vendor, None::<&str>, version, older)
}

/// Like [`finding_message`], but aware of the starting version `from` so
/// upgrades never falsely attribute an uncataloged removal to `to`.
///
/// Accepts either `&str` or `Option<&str>` for `from`.
/// When `!older` and `from` is `Some(f)`:
/// - If a known Stripe removal catalog entry falls in `(f, to]`, its verified
///   `removed_in` release and replacement hint are named.
/// - Otherwise (uncataloged removal, even between releases that appear adjacent
///   in GitGo's SDK table), `"is not in ... API {to} (removed between {f} and {to})"`
///   is emitted so `to` is never falsely blamed.
pub fn finding_message_for_span<'a>(
    change: &SemanticChange,
    owner: Option<(&str, usize)>,
    vendor: Vendor,
    from: impl Into<Option<&'a str>>,
    to: &str,
    older: bool,
) -> String {
    let from = from.into();
    let api = format!("{} API {to}", vendor.display());
    let surface = &change.location.surface;
    if change.location.part == ContractPart::Operation {
        match change.kind {
            ChangeKind::OperationRemoved if older => return format!("{surface} is not in {api}"),
            ChangeKind::OperationRemoved => {
                return operation_removed_message(change, vendor, from, to, &api);
            }
            ChangeKind::OperationDeprecated => return format!("{surface} is deprecated in {api}"),
            _ => {}
        }
    }
    let field = owner.and_then(|(name, start)| subject(change, name, start));
    if !older && change.kind == ChangeKind::PropertyRemoved {
        return field_removed_message(change, owner, field.as_deref(), vendor, from, to, &api);
    }
    let what = match change.kind {
        ChangeKind::PropertyRemoved if older => Some("is not".to_owned()),
        _ => predicate(change),
    };
    match (field, what) {
        (Some(field), Some(what)) => format!("{field} {what} in {api} ({surface})"),
        _ => format!("{} in {api}", change.message),
    }
}

fn operation_removed_message(
    change: &SemanticChange,
    vendor: Vendor,
    from: Option<&str>,
    to: &str,
    api: &str,
) -> String {
    let surface = &change.location.surface;
    let Some(from_ver) = from else {
        return format!("{surface} is not in {api}");
    };
    if let Some(rem) = known_stripe_operation_in_span(change, vendor, from_ver, to) {
        return format!(
            "{surface} was removed in {} API {} (use {})",
            vendor.display(),
            rem.removed_in,
            rem.replacement
        );
    }
    format!("{surface} is not in {api} (removed between {from_ver} and {to})")
}

fn field_removed_message(
    change: &SemanticChange,
    owner: Option<(&str, usize)>,
    field: Option<&str>,
    vendor: Vendor,
    from: Option<&str>,
    to: &str,
    api: &str,
) -> String {
    let surface = &change.location.surface;
    let Some(from_ver) = from else {
        return match field {
            Some(field) => format!("{field} is not in {api} ({surface})"),
            None => format!("{} in {api}", change.message),
        };
    };
    if let Some(rem) = known_stripe_field_in_span(change, owner, vendor, from_ver, to) {
        return match field {
            Some(field) => format!(
                "{field} was removed in {} API {} ({surface}; use {})",
                vendor.display(),
                rem.removed_in,
                rem.replacement
            ),
            None => format!(
                "{} in {} API {} (use {})",
                change.message,
                vendor.display(),
                rem.removed_in,
                rem.replacement
            ),
        };
    }
    match field {
        Some(field) => {
            format!("{field} is not in {api} (removed between {from_ver} and {to}) ({surface})")
        }
        None => format!(
            "{} (removed between {from_ver} and {to}) in {api}",
            change.message
        ),
    }
}

fn known_stripe_operation_in_span(
    change: &SemanticChange,
    vendor: Vendor,
    from_ver: &str,
    to: &str,
) -> Option<&'static KnownRemoval> {
    if vendor != Vendor::Stripe {
        return None;
    }
    let Surface::Operation { method, path, .. } = &change.location.surface else {
        return None;
    };
    known_operation_removal(method.as_str(), path, to)
        .filter(|rem| !api_version_gte(from_ver, rem.removed_in))
}

fn relative_field_path(segments: &[FieldSegment]) -> Option<String> {
    if segments.is_empty() {
        return None;
    }
    let mut out = String::new();
    for segment in segments {
        match segment {
            FieldSegment::Property(name) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(name);
            }
            FieldSegment::Items => out.push_str("[]"),
            FieldSegment::AdditionalProperties => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push('*');
            }
            FieldSegment::Variant(_) => {}
        }
    }
    (!out.is_empty()).then_some(out)
}

fn known_stripe_field_in_span(
    change: &SemanticChange,
    owner: Option<(&str, usize)>,
    vendor: Vendor,
    from_ver: &str,
    to: &str,
) -> Option<&'static KnownRemoval> {
    if !matches!(change.location.part, ContractPart::Response { .. }) {
        return None;
    }
    if vendor != Vendor::Stripe {
        return None;
    }
    if let Some((name, start)) = owner
        && let Some(rel) = change
            .location
            .field_path
            .segments()
            .get(start..)
            .and_then(relative_field_path)
        && let Some(rem) = known_field_removal(name, &rel, to)
            .filter(|rem| !api_version_gte(from_ver, rem.removed_in))
    {
        return Some(rem);
    }
    let segments = change.location.field_path.segments();
    if let Some((v_idx, variant_name)) =
        segments
            .iter()
            .enumerate()
            .rev()
            .find_map(|(i, s)| match s {
                FieldSegment::Variant(name) => Some((i, name.as_str())),
                _ => None,
            })
        && let Some(rel) = segments.get(v_idx + 1..).and_then(relative_field_path)
        && let Some(rem) = known_field_removal(variant_name, &rel, to)
            .filter(|rem| !api_version_gte(from_ver, rem.removed_in))
    {
        return Some(rem);
    }
    let full =
        relative_field_path(segments).unwrap_or_else(|| change.location.field_path.to_string());
    if let Some(schema) = change.location.schema.as_deref()
        && let Some(rem) = known_field_removal(schema, &full, to)
            .filter(|rem| !api_version_gte(from_ver, rem.removed_in))
    {
        return Some(rem);
    }
    if let Surface::Operation { path, .. } = &change.location.surface {
        return known_field_removal(path, &full, to)
            .filter(|rem| !api_version_gte(from_ver, rem.removed_in));
    }
    None
}

/// The message for `change` between two descriptions of one API (`gitgo
/// diff`, `gitgo scan`): the object and field it is to, as
/// `Order.customer_email was removed`. The renderers name the operation.
/// `None` keeps the differ's wording: an operation-level change, a field in
/// an unnamed schema, or a kind this module has no wording for.
pub fn object_message(change: &SemanticChange, owner: Option<(&str, usize)>) -> Option<String> {
    let field = owner.and_then(|(name, start)| subject(change, name, start))?;
    Some(format!("{field} {}", predicate(change)?))
}

/// The message for an operation the new SDK release has no method for.
/// `older` is set when that release is built for an older API version than
/// the one it replaces: the operation was added after it, not removed.
pub fn removed_from_sdk(
    change: &SemanticChange,
    vendor: Vendor,
    version: &str,
    older: bool,
) -> String {
    if older {
        return format!(
            "{} is not in {} API {version}, which the SDK release this pull request moves to \
             is built for, so the SDK has no method for it",
            change.location.surface,
            vendor.display()
        );
    }
    format!(
        "{} is not in {} API {version}, which the new SDK release is built for, so the SDK has \
         no method for it",
        change.location.surface,
        vendor.display()
    )
}

/// `Invoice.paid`, `LineItem.plan`, `Invoice.status_transitions.paid_at`.
fn subject(change: &SemanticChange, owner: &str, start: usize) -> Option<String> {
    let rest = change.location.field_path.segments().get(start..)?;
    if rest.is_empty() {
        return None;
    }
    let mut out = type_name(owner);
    for segment in rest {
        match segment {
            FieldSegment::Property(name) => {
                out.push('.');
                out.push_str(name);
            }
            FieldSegment::Items => out.push_str("[]"),
            FieldSegment::AdditionalProperties => out.push_str(".*"),
            FieldSegment::Variant(_) => {}
        }
    }
    Some(out)
}

/// `line_item` -> `LineItem`, `checkout.session` -> `Checkout.Session`.
fn type_name(component: &str) -> String {
    component
        .split('.')
        .map(|part| {
            part.split('_')
                .map(|word| {
                    let mut chars = word.chars();
                    chars.next().map_or_else(String::new, |first| {
                        first.to_ascii_uppercase().to_string() + chars.as_str()
                    })
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// What happened to the field, or `None` to keep the differ's wording.
fn predicate(change: &SemanticChange) -> Option<String> {
    Some(match &change.kind {
        ChangeKind::PropertyRemoved => "was removed".to_owned(),
        ChangeKind::PropertyAdded { required: true } => "was added and is required".to_owned(),
        ChangeKind::PropertyBecameRequired => "is now required".to_owned(),
        ChangeKind::PropertyBecameOptional => "may now be absent".to_owned(),
        ChangeKind::PropertyDeprecated => "is deprecated".to_owned(),
        // The scan merges "optional" into the nullability change.
        ChangeKind::NullabilityChanged { nullable: true }
            if change.message.ends_with("null or absent") =>
        {
            "can now be null or absent".to_owned()
        }
        ChangeKind::NullabilityChanged { nullable: true } => "can now be null".to_owned(),
        ChangeKind::NullabilityChanged { nullable: false } => "can no longer be null".to_owned(),
        ChangeKind::TypeChanged { from, to } => {
            format!(
                "changed type from {} to {}",
                from.join(" or "),
                to.join(" or ")
            )
        }
        ChangeKind::FormatChanged { from, to } => format!(
            "changed format from {} to {}",
            from.as_deref().unwrap_or("none"),
            to.as_deref().unwrap_or("none")
        ),
        ChangeKind::EnumValueAdded { value } => format!("can now be {}", literal(value)),
        ChangeKind::EnumValueRemoved { value } => format!("can no longer be {}", literal(value)),
        _ => return None,
    })
}

/// `"paused"`; several values merged on one read (`["a", "b"]`) read as
/// `"a", "b" or "c"`, and past three as `"a", "b", "c" or 13 other values`.
fn literal(value: &Value) -> String {
    let Value::Array(values) = value else {
        return value.to_string();
    };
    let shown: Vec<String> = values.iter().take(3).map(Value::to_string).collect();
    match values.len() {
        0 => "[]".to_owned(),
        1 => shown[0].clone(),
        2 | 3 => format!(
            "{} or {}",
            shown[..shown.len() - 1].join(", "),
            shown[shown.len() - 1]
        ),
        4 => format!("{} or 1 other value", shown.join(", ")),
        n => format!("{} or {} other values", shown.join(", "), n - 3),
    }
}

/// Whether the installed SDK, built for `active`, lacks a method the pinned
/// version `wire` still serves: the endpoint was removed between the two.
fn sdk_lacks_method(active: &str, wire: &str, removed_in: &str) -> bool {
    active != wire && api_version_gte(active, removed_in) && !api_version_gte(wire, removed_in)
}

/// Title and detail for a call to an operation the catalog says a Stripe API
/// release removed. `name` is `METHOD /path`. `active` is the API version the
/// check compares with, `wire` the version the code pins.
pub fn call_removed(
    name: &str,
    removed_in: &str,
    replacement: &str,
    active: &str,
    wire: &str,
) -> (String, String) {
    if sdk_lacks_method(active, wire, removed_in) {
        return (
            format!("{name} is not in the installed Stripe SDK"),
            format!(
                "The SDK is built for Stripe API {active}, which removed this endpoint in \
                 {removed_in}. The pinned API version {wire} still serves it, but this SDK has \
                 no method for it. Replace with {replacement}, or use an SDK release built for a \
                 release before {removed_in}."
            ),
        );
    }
    (
        format!("{name} was removed in Stripe API {removed_in}"),
        format!("Active Stripe API version is {wire}. Replace with {replacement}."),
    )
}

/// Title and detail for a call the active API version does not define.
/// `sdk_call` is the SDK method for a typed call, `None` for a raw request.
/// When the SDK is built for a newer version than the pin, the SDK is the
/// reason, so the message says that.
pub fn call_not_in_api(
    name: &str,
    sdk_call: Option<&str>,
    active: &str,
    wire: &str,
) -> (String, String) {
    if active != wire {
        return (
            format!("{name} is not in the installed Stripe SDK"),
            format!(
                "The SDK is built for Stripe API {active}, which defines no such endpoint. \
                 The pinned API version is {wire}."
            ),
        );
    }
    let detail = match sdk_call {
        Some(call) => format!(
            "Active Stripe API version is {active}. Call `{call}` is not defined in this Stripe \
             API version."
        ),
        None => format!(
            "Active Stripe API version is {active}. Operation is not defined in this Stripe API \
             version."
        ),
    };
    (format!("{name} is not in Stripe API {active}"), detail)
}

/// Title and detail for a response field the catalog says a release removed.
/// `field` is the catalog's `Object.field` name.
pub fn field_removed(
    field: &str,
    removed_in: &str,
    replacement: &str,
    active: &str,
) -> (String, String) {
    (
        format!("{field} was removed in Stripe API {removed_in}"),
        format!("Active Stripe API version is {active}. Replace with {replacement}."),
    )
}

/// Title and detail for calls GitGo could not compare with the API. `active`
/// is `None` when no API version could be read for them. `names` are the
/// calls, in order; the detail shows the first few distinct operations (with
/// repeat counts when an endpoint appears multiple times).
pub fn calls_not_checked(active: Option<&str>, names: &[String]) -> (String, String) {
    const SHOWN: usize = 3;
    let count = names.len();
    let calls = if count == 1 {
        "1 Stripe call".to_owned()
    } else {
        format!("{count} Stripe calls")
    };
    let mut distinct: Vec<(&str, usize)> = Vec::new();
    for name in names {
        if let Some((_, c)) = distinct.iter_mut().find(|(n, _)| *n == name.as_str()) {
            *c += 1;
        } else {
            distinct.push((name.as_str(), 1));
        }
    }
    let shown_slice = &distinct[..distinct.len().min(SHOWN)];
    let shown_calls: usize = shown_slice.iter().map(|(_, c)| *c).sum();
    let shown = shown_slice
        .iter()
        .map(|(name, c)| {
            if *c > 1 {
                format!("{name} (x{c})")
            } else {
                (*name).to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let more = count.saturating_sub(shown_calls);
    let listed = if shown.is_empty() {
        String::new()
    } else if more == 0 {
        shown
    } else {
        format!("{shown}, and {more} more")
    };
    match active {
        Some(version) => (
            format!("{calls} not checked: Stripe API {version} spec not found"),
            if listed.is_empty() {
                format!(
                    "Not compared with Stripe API {version}. Run `gitgo bump --list-specs` \
                     to see where to download the spec, then pass `--specs DIR`."
                )
            } else {
                format!(
                    "Not compared with Stripe API {version}: {listed}. Run `gitgo bump --list-specs` \
                     to see where to download the spec, then pass `--specs DIR`."
                )
            },
        ),
        None => (
            format!("{calls} not checked: Stripe API version unknown"),
            if listed.is_empty() {
                "No pinned API version or installed Stripe SDK was found, so no calls were \
                 compared. Pin the version in code or install the SDK."
                    .to_owned()
            } else {
                let pronoun = if count == 1 {
                    "the call was"
                } else {
                    "the calls were"
                };
                format!(
                    "No pinned API version or installed Stripe SDK was found for {listed}, so \
                     {pronoun} not compared. Pin the version in code or install the SDK."
                )
            },
        ),
    }
}

#[cfg(test)]
mod tests {
    use gitgo_core::{ApiLocation, Direction, FieldPath, HttpMethod, Severity, Surface};
    use pretty_assertions::assert_eq;
    use serde_json::json;

    use super::*;

    fn change(
        path: &str,
        part: ContractPart,
        segments: &[FieldSegment],
        kind: ChangeKind,
    ) -> SemanticChange {
        let mut field_path = FieldPath::root();
        for segment in segments {
            field_path = field_path.child(segment.clone());
        }
        SemanticChange {
            severity: Severity::Breaking,
            direction: Some(Direction::Inbound),
            kind,
            location: ApiLocation {
                surface: Surface::Operation {
                    method: HttpMethod::Get,
                    path: path.to_owned(),
                    operation_id: None,
                },
                part,
                field_path,
                schema: None,
            },
            message: "differ text".to_owned(),
        }
    }

    fn response() -> ContractPart {
        ContractPart::Response {
            status: "200".to_owned(),
            media_type: Some("application/json".to_owned()),
        }
    }

    fn prop(name: &str) -> FieldSegment {
        FieldSegment::Property(name.to_owned())
    }

    #[test]
    fn names_the_object_and_field() {
        // action-node PR #1: `invoice.paid` read from `stripe.invoices.retrieve`.
        let paid = change(
            "/v1/invoices/{invoice}",
            response(),
            &[prop("paid")],
            ChangeKind::PropertyRemoved,
        );
        assert_eq!(
            finding_message_for_span(
                &paid,
                Some(("invoice", 0)),
                Vendor::Stripe,
                "2025-02-24.acacia",
                "2025-03-31.basil",
                false
            ),
            "Invoice.paid was removed in Stripe API 2025-03-31.basil (GET /v1/invoices/{invoice}; \
             use invoice.status === 'paid')"
        );
        // nextjs-subscription-payments: a list read through `data[]`.
        let period = change(
            "/v1/subscriptions",
            response(),
            &[
                prop("data"),
                FieldSegment::Items,
                prop("current_period_end"),
            ],
            ChangeKind::PropertyRemoved,
        );
        assert_eq!(
            finding_message_for_span(
                &period,
                Some(("subscription", 2)),
                Vendor::Stripe,
                "2025-02-24.acacia",
                "2025-03-31.basil",
                false
            ),
            "Subscription.current_period_end was removed in Stripe API 2025-03-31.basil \
             (GET /v1/subscriptions; use subscription.items.data[0].current_period_end)"
        );
        let plan = change(
            "/v1/invoices/{invoice}",
            response(),
            &[
                prop("lines"),
                prop("data"),
                FieldSegment::Items,
                prop("plan"),
            ],
            ChangeKind::PropertyRemoved,
        );
        assert_eq!(
            finding_message_for_span(
                &plan,
                Some(("line_item", 3)),
                Vendor::Stripe,
                "2025-02-24.acacia",
                "2025-03-31.basil",
                false
            ),
            "LineItem.plan is not in Stripe API 2025-03-31.basil (removed between 2025-02-24.acacia \
             and 2025-03-31.basil) (GET /v1/invoices/{invoice})"
        );
    }

    #[test]
    fn says_what_changed() {
        let status = change(
            "/v1/subscriptions/{id}",
            response(),
            &[prop("status")],
            ChangeKind::EnumValueAdded {
                value: json!("paused"),
            },
        );
        assert_eq!(
            finding_message(
                &status,
                Some(("subscription", 0)),
                Vendor::Stripe,
                "2025-03-31.basil",
                false
            ),
            "Subscription.status can now be \"paused\" in Stripe API 2025-03-31.basil (GET /v1/subscriptions/{id})"
        );
        let mut cancel = change(
            "/v1/subscriptions/{id}",
            response(),
            &[prop("cancel_at_period_end")],
            ChangeKind::NullabilityChanged { nullable: true },
        );
        cancel.message =
            "$.cancel_at_period_end in response 200 can now be null or absent".to_owned();
        assert_eq!(
            finding_message(
                &cancel,
                Some(("subscription", 0)),
                Vendor::Stripe,
                "v",
                false
            ),
            "Subscription.cancel_at_period_end can now be null or absent in Stripe API v (GET /v1/subscriptions/{id})"
        );
        let session = change(
            "/v1/checkout/sessions/{session}",
            response(),
            &[prop("shipping_rate")],
            ChangeKind::TypeChanged {
                from: vec!["string".into()],
                to: vec!["object".into()],
            },
        );
        assert_eq!(
            finding_message(
                &session,
                Some(("checkout.session", 0)),
                Vendor::Stripe,
                "v",
                false
            ),
            "Checkout.Session.shipping_rate changed type from string to object in Stripe API v \
             (GET /v1/checkout/sessions/{session})"
        );
    }

    /// nextjs-subscription-payments: `payment_method[payment_method.type]`
    /// read once; basil added 16 payment method types.
    #[test]
    fn merged_enum_values_are_listed() {
        let at = |values: Value| {
            let change = change(
                "/v1/payment_methods/{payment_method}",
                response(),
                &[prop("type")],
                ChangeKind::EnumValueAdded { value: values },
            );
            finding_message(
                &change,
                Some(("payment_method", 0)),
                Vendor::Stripe,
                "v",
                false,
            )
        };
        assert_eq!(
            at(json!(["alma", "twint"])),
            "PaymentMethod.type can now be \"alma\" or \"twint\" in Stripe API v \
             (GET /v1/payment_methods/{payment_method})"
        );
        assert_eq!(
            at(json!([
                "alma",
                "amazon_pay",
                "billie",
                "kakao_pay",
                "kr_card"
            ])),
            "PaymentMethod.type can now be \"alma\", \"amazon_pay\", \"billie\" or 2 other \
             values in Stripe API v (GET /v1/payment_methods/{payment_method})"
        );
    }

    /// gitgo-scenario-action-openapi PR #1: `Order.customer_email` dropped
    /// from the Orders API, reported as a JSON path.
    #[test]
    fn object_wording_without_a_vendor() {
        let email = change(
            "/orders",
            response(),
            &[prop("data"), FieldSegment::Items, prop("customer_email")],
            ChangeKind::PropertyRemoved,
        );
        assert_eq!(
            object_message(&email, Some(("Order", 2))).as_deref(),
            Some("Order.customer_email was removed")
        );
        assert_eq!(object_message(&email, None), None);
        let removed = change(
            "/orders",
            ContractPart::Operation,
            &[],
            ChangeKind::OperationRemoved,
        );
        assert_eq!(object_message(&removed, None), None);
    }

    /// The engine review: stripe 18 -> 17.7 (and a basil -> acacia pin)
    /// said `GET /v1/invoice_payments/{invoice_payment}` "was removed
    /// before 2025-02-24.acacia"; basil added it.
    #[test]
    fn moving_to_an_older_version() {
        let payments = change(
            "/v1/invoice_payments/{invoice_payment}",
            ContractPart::Operation,
            &[],
            ChangeKind::OperationRemoved,
        );
        assert_eq!(
            removed_from_sdk(&payments, Vendor::Stripe, "2025-02-24.acacia", true),
            "GET /v1/invoice_payments/{invoice_payment} is not in Stripe API 2025-02-24.acacia, \
             which the SDK release this pull request moves to is built for, so the SDK has no \
             method for it"
        );
        assert_eq!(
            finding_message(&payments, None, Vendor::Stripe, "2025-02-24.acacia", true),
            "GET /v1/invoice_payments/{invoice_payment} is not in Stripe API 2025-02-24.acacia"
        );
        let field = change(
            "/v1/invoices/{invoice}",
            response(),
            &[prop("payments")],
            ChangeKind::PropertyRemoved,
        );
        assert_eq!(
            finding_message(
                &field,
                Some(("invoice", 0)),
                Vendor::Stripe,
                "2025-02-24.acacia",
                true
            ),
            "Invoice.payments is not in Stripe API 2025-02-24.acacia (GET /v1/invoices/{invoice})"
        );
    }

    #[test]
    fn operations_and_unknown_owners() {
        // action-node PR #1: `stripe.invoices.retrieveUpcoming` at billing.ts:33.
        let upcoming = change(
            "/v1/invoices/upcoming",
            ContractPart::Operation,
            &[],
            ChangeKind::OperationRemoved,
        );
        assert_eq!(
            finding_message_for_span(
                &upcoming,
                None,
                Vendor::Stripe,
                "2025-02-24.acacia",
                "2025-03-31.basil",
                false
            ),
            "GET /v1/invoices/upcoming was removed in Stripe API 2025-03-31.basil \
             (use POST /v1/invoices/create_preview)"
        );
        assert_eq!(
            removed_from_sdk(&upcoming, Vendor::Stripe, "2025-12-15.clover", false),
            "GET /v1/invoices/upcoming is not in Stripe API 2025-12-15.clover, which the new SDK \
             release is built for, so the SDK has no method for it"
        );
        // No named owner: keep the differ's text.
        let inline = change(
            "/v1/things",
            response(),
            &[prop("x")],
            ChangeKind::PropertyRemoved,
        );
        assert_eq!(
            finding_message_for_span(&inline, None, Vendor::Stripe, "u", "v", false),
            "differ text (removed between u and v) in Stripe API v"
        );
        let constraint = change(
            "/v1/things",
            response(),
            &[prop("x")],
            ChangeKind::ConstraintTightened {
                constraint: "maxLength".into(),
                from: None,
                to: Some(json!(5)),
            },
        );
        assert_eq!(
            finding_message(&constraint, Some(("thing", 0)), Vendor::Stripe, "v", false),
            "differ text in Stripe API v"
        );
    }

    #[test]
    fn multi_version_span_names_exact_cataloged_removal_and_hedges_unknowns() {
        let start = change(
            "/v1/subscriptions/{id}",
            response(),
            &[prop("current_period_start")],
            ChangeKind::PropertyRemoved,
        );
        assert_eq!(
            finding_message_for_span(
                &start,
                Some(("subscription", 0)),
                Vendor::Stripe,
                Some("2023-10-16"),
                "2026-11-18.endive",
                false,
            ),
            "Subscription.current_period_start was removed in Stripe API 2025-03-31.basil \
             (GET /v1/subscriptions/{id}; use subscription.items.data[0].current_period_start)"
        );

        let summaries = change(
            "/v1/subscription_items/{subscription_item}/usage_record_summaries",
            ContractPart::Operation,
            &[],
            ChangeKind::OperationRemoved,
        );
        assert_eq!(
            finding_message_for_span(
                &summaries,
                None,
                Vendor::Stripe,
                Some("2023-10-16"),
                "2026-11-18.endive",
                false,
            ),
            "GET /v1/subscription_items/{subscription_item}/usage_record_summaries was removed in \
             Stripe API 2025-03-31.basil (use Stripe Billing Meters \
             (GET /v1/billing/meters/{id}/event_summaries))"
        );

        // Uncataloged intermediate field removal on a multi-version jump does not falsely blame `to`.
        let uncataloged_field = change(
            "/v1/invoices/{invoice}",
            response(),
            &[
                prop("lines"),
                prop("data"),
                FieldSegment::Items,
                prop("plan"),
            ],
            ChangeKind::PropertyRemoved,
        );
        assert_eq!(
            finding_message_for_span(
                &uncataloged_field,
                Some(("line_item", 3)),
                Vendor::Stripe,
                Some("2023-10-16"),
                "2026-11-18.endive",
                false,
            ),
            "LineItem.plan is not in Stripe API 2026-11-18.endive \
             (removed between 2023-10-16 and 2026-11-18.endive) (GET /v1/invoices/{invoice})"
        );

        // Uncataloged intermediate operation removal on a multi-version jump.
        let uncataloged_op = change(
            "/v1/legacy_things",
            ContractPart::Operation,
            &[],
            ChangeKind::OperationRemoved,
        );
        assert_eq!(
            finding_message_for_span(
                &uncataloged_op,
                None,
                Vendor::Stripe,
                Some("2023-10-16"),
                "2026-11-18.endive",
                false,
            ),
            "GET /v1/legacy_things is not in Stripe API 2026-11-18.endive \
             (removed between 2023-10-16 and 2026-11-18.endive)"
        );
    }

    #[test]
    fn uncataloged_adjacent_release_removal_does_not_blame_target() {
        let uncataloged_field = change(
            "/v1/invoices/{invoice}",
            response(),
            &[
                prop("lines"),
                prop("data"),
                FieldSegment::Items,
                prop("plan"),
            ],
            ChangeKind::PropertyRemoved,
        );
        let uncataloged_op = change(
            "/v1/legacy_things",
            ContractPart::Operation,
            &[],
            ChangeKind::OperationRemoved,
        );
        // An uncataloged removal between releases that appear adjacent in the
        // SDK table still does not blame `to`: the catalog does not list every release.
        assert_eq!(
            finding_message_for_span(
                &uncataloged_field,
                Some(("line_item", 3)),
                Vendor::Stripe,
                "2025-02-24.acacia",
                "2025-03-31.basil",
                false,
            ),
            "LineItem.plan is not in Stripe API 2025-03-31.basil \
             (removed between 2025-02-24.acacia and 2025-03-31.basil) (GET /v1/invoices/{invoice})"
        );
        assert_eq!(
            finding_message_for_span(
                &uncataloged_op,
                None,
                Vendor::Stripe,
                "2025-02-24.acacia",
                "2025-03-31.basil",
                false,
            ),
            "GET /v1/legacy_things is not in Stripe API 2025-03-31.basil \
             (removed between 2025-02-24.acacia and 2025-03-31.basil)"
        );
    }

    #[test]
    fn multi_version_jump_from_2024_names_the_2025_basil_removal() {
        // Regression: a 2024 pin moved to 2026-11-18.endive crosses basil
        // (2025-03-31.basil). The removal must name basil, not the target.
        let current_period = change(
            "/v1/subscriptions/{id}",
            response(),
            &[prop("current_period_start")],
            ChangeKind::PropertyRemoved,
        );
        assert_eq!(
            finding_message_for_span(
                &current_period,
                Some(("subscription", 0)),
                Vendor::Stripe,
                Some("2024-06-20"),
                "2026-11-18.endive",
                false,
            ),
            "Subscription.current_period_start was removed in Stripe API 2025-03-31.basil \
             (GET /v1/subscriptions/{id}; use subscription.items.data[0].current_period_start)"
        );

        let usage_records = change(
            "/v1/subscription_items/{subscription_item}/usage_record_summaries",
            ContractPart::Operation,
            &[],
            ChangeKind::OperationRemoved,
        );
        assert_eq!(
            finding_message_for_span(
                &usage_records,
                None,
                Vendor::Stripe,
                Some("2024-06-20"),
                "2026-11-18.endive",
                false,
            ),
            "GET /v1/subscription_items/{subscription_item}/usage_record_summaries was removed in \
             Stripe API 2025-03-31.basil (use Stripe Billing Meters \
             (GET /v1/billing/meters/{id}/event_summaries))"
        );

        // Without a starting version there is no span to prove `to` removed it.
        assert_eq!(
            finding_message_for_span(
                &usage_records,
                None,
                Vendor::Stripe,
                None::<&str>,
                "2026-11-18.endive",
                false,
            ),
            "GET /v1/subscription_items/{subscription_item}/usage_record_summaries is not in \
             Stripe API 2026-11-18.endive"
        );
    }

    #[test]
    fn sdk_missing_call_names_the_sdk_not_the_api_removal() {
        // Pin 2023-10-16 still serves the endpoint; SDK 23 is built for endive.
        let (title, detail) = call_removed(
            "POST /v1/subscription_items/{id}/usage_records",
            "2025-03-31.basil",
            "Stripe Billing Meters (POST /v1/billing/meter_events)",
            "2026-11-18.endive",
            "2023-10-16",
        );
        assert_eq!(
            title,
            "POST /v1/subscription_items/{id}/usage_records is not in the installed Stripe SDK"
        );
        assert!(detail.contains("still serves it"), "{detail}");
        assert!(
            detail.contains("built for a release before 2025-03-31.basil"),
            "{detail}"
        );
        assert!(!title.contains("was removed"), "{title}");

        // Pin at or after the removal (even when SDK is built for a newer version):
        // report the active wire version, not the SDK version.
        let (title, detail) = call_removed(
            "POST /v1/subscription_items/{id}/usage_records",
            "2025-03-31.basil",
            "Stripe Billing Meters",
            "2026-11-18.endive",
            "2025-03-31.basil",
        );
        assert_eq!(
            title,
            "POST /v1/subscription_items/{id}/usage_records was removed in Stripe API 2025-03-31.basil"
        );
        assert!(
            detail.contains("Active Stripe API version is 2025-03-31.basil."),
            "{detail}"
        );

        let (title, detail) = call_not_in_api(
            "GET /v1/x",
            Some("x.get"),
            "2026-11-18.endive",
            "2023-10-16",
        );
        assert_eq!(title, "GET /v1/x is not in the installed Stripe SDK");
        assert!(
            detail.contains("pinned API version is 2023-10-16"),
            "{detail}"
        );
    }

    #[test]
    fn not_checked_calls_never_read_as_a_pass() {
        let names = vec!["a.b".to_owned(), "c.d".to_owned()];
        let (title, detail) = calls_not_checked(Some("2026-11-18.endive"), &names);
        assert_eq!(
            title,
            "2 Stripe calls not checked: Stripe API 2026-11-18.endive spec not found"
        );
        assert!(detail.contains("--list-specs"), "{detail}");
        assert!(detail.contains("--specs DIR"), "{detail}");
        let (title, _) = calls_not_checked(None, &names[..1]);
        assert_eq!(
            title,
            "1 Stripe call not checked: Stripe API version unknown"
        );

        let repeated = vec![
            "GET /v1/payment_intents/{id}".to_owned(),
            "GET /v1/payment_intents/{id}".to_owned(),
            "GET /v1/payment_intents/{id}".to_owned(),
            "POST /v1/customers".to_owned(),
        ];
        let (_, detail) = calls_not_checked(Some("2022-11-15"), &repeated);
        assert!(
            detail.contains("GET /v1/payment_intents/{id} (x3), POST /v1/customers."),
            "{detail}"
        );
    }

    #[test]
    fn request_body_property_removal_does_not_match_response_catalog() {
        // Request-body property removal must NOT match the response-field removal catalog.
        let req_discount = change(
            "/v1/subscriptions/{id}",
            ContractPart::RequestBody {
                media_type: Some("application/x-www-form-urlencoded".to_owned()),
            },
            &[prop("discount")],
            ChangeKind::PropertyRemoved,
        );
        assert_eq!(
            finding_message_for_span(
                &req_discount,
                Some(("subscription", 0)),
                Vendor::Stripe,
                Some("2023-10-16"),
                "2026-11-18.endive",
                false,
            ),
            "Subscription.discount is not in Stripe API 2026-11-18.endive \
             (removed between 2023-10-16 and 2026-11-18.endive) (GET /v1/subscriptions/{id})"
        );
    }

    #[test]
    fn direct_removal_version_still_includes_replacement_hint() {
        // Direct upgrade to the exact removal release includes the replacement hint.
        let end = change(
            "/v1/subscriptions/{id}",
            response(),
            &[prop("current_period_end")],
            ChangeKind::PropertyRemoved,
        );
        assert_eq!(
            finding_message_for_span(
                &end,
                Some(("subscription", 0)),
                Vendor::Stripe,
                Some("2025-02-24.acacia"),
                "2025-03-31.basil",
                false,
            ),
            "Subscription.current_period_end was removed in Stripe API 2025-03-31.basil \
             (GET /v1/subscriptions/{id}; use subscription.items.data[0].current_period_end)"
        );

        let upcoming = change(
            "/v1/invoices/upcoming",
            ContractPart::Operation,
            &[],
            ChangeKind::OperationRemoved,
        );
        assert_eq!(
            finding_message_for_span(
                &upcoming,
                None,
                Vendor::Stripe,
                Some("2025-02-24.acacia"),
                "2025-03-31.basil",
                false,
            ),
            "GET /v1/invoices/upcoming was removed in Stripe API 2025-03-31.basil \
             (use POST /v1/invoices/create_preview)"
        );

        // Even without `owner`, a Variant segment like `<discount>.coupon` resolves Discount.coupon.
        let variant_coupon = change(
            "/v1/subscriptions/{id}",
            response(),
            &[
                prop("discounts"),
                FieldSegment::Items,
                FieldSegment::Variant("discount".to_owned()),
                prop("coupon"),
            ],
            ChangeKind::PropertyRemoved,
        );
        let msg = finding_message_for_span(
            &variant_coupon,
            None,
            Vendor::Stripe,
            Some("2025-03-31.basil"),
            "2026-02-25.clover",
            false,
        );
        assert!(msg.contains("use discount.source.coupon"), "{msg}");
    }
}
