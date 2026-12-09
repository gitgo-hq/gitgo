//! Finding messages that name the object and field a developer reads, not
//! the description's JSON path: `Invoice.paid was removed in Stripe API
//! 2025-03-31.basil (GET /v1/invoices/{invoice})`.

use gitgo_core::{ChangeKind, ContractPart, FieldSegment, SemanticChange, Surface};
use serde_json::Value;

use crate::tables::stripe::{
    KnownRemoval, api_version_gte, is_consecutive_api_version, known_field_removal,
    known_operation_removal,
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
    finding_message_for_span(change, owner, vendor, None, version, older)
}

/// Like [`finding_message`], but aware of the starting version `from` so
/// multi-version upgrades do not falsely attribute an intermediate removal to
/// `to`.
///
/// When `!older` and `from` is `Some(f)`:
/// - If a known Stripe removal catalog entry falls in `(f, to]`, its exact
///   `removed_in` release is named (with its replacement hint when `removed_in != to`).
/// - Else if `f` and `to` are consecutive Stripe API releases, `"was removed
///   in ... API {to}"` is used.
/// - Otherwise (multi-version jump with an uncataloged intermediate removal),
///   `"is not in ... API {to} (removed between {f} and {to})"` is emitted.
pub fn finding_message_for_span(
    change: &SemanticChange,
    owner: Option<(&str, usize)>,
    vendor: Vendor,
    from: Option<&str>,
    to: &str,
    older: bool,
) -> String {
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
    if !older
        && change.kind == ChangeKind::PropertyRemoved
        && let Some(from_ver) = from
    {
        return field_removed_message(
            change,
            owner,
            field.as_deref(),
            vendor,
            (from_ver, to),
            &api,
        );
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
        return format!("{surface} was removed in {api}");
    };
    if let Some(rem) = known_stripe_operation_in_span(change, vendor, from_ver, to) {
        if rem.removed_in == to {
            return format!("{surface} was removed in {api}");
        }
        return format!(
            "{surface} was removed in {} API {} (use {})",
            vendor.display(),
            rem.removed_in,
            rem.replacement
        );
    }
    if vendor == Vendor::Stripe && is_consecutive_api_version(from_ver, to) {
        return format!("{surface} was removed in {api}");
    }
    format!("{surface} is not in {api} (removed between {from_ver} and {to})")
}

fn field_removed_message(
    change: &SemanticChange,
    owner: Option<(&str, usize)>,
    field: Option<&str>,
    vendor: Vendor,
    (from_ver, to): (&str, &str),
    api: &str,
) -> String {
    let surface = &change.location.surface;
    if let Some(rem) = known_stripe_field_in_span(change, owner, vendor, from_ver, to) {
        return match field {
            Some(field) if rem.removed_in == to => {
                format!("{field} was removed in {api} ({surface})")
            }
            Some(field) => format!(
                "{field} was removed in {} API {} ({surface}; use {})",
                vendor.display(),
                rem.removed_in,
                rem.replacement
            ),
            None if rem.removed_in == to => format!("{} in {api}", change.message),
            None => format!(
                "{} in {} API {} (use {})",
                change.message,
                vendor.display(),
                rem.removed_in,
                rem.replacement
            ),
        };
    }
    let consecutive = vendor == Vendor::Stripe && is_consecutive_api_version(from_ver, to);
    match field {
        Some(field) if consecutive => format!("{field} was removed in {api} ({surface})"),
        Some(field) => {
            format!("{field} is not in {api} (removed between {from_ver} and {to}) ({surface})")
        }
        None if consecutive => format!("{} in {api}", change.message),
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
    let full = change.location.field_path.to_string();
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
        "{} was removed before {} API {version}, which the new SDK release is built for, so \
         the SDK has no method for it",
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
            finding_message(
                &paid,
                Some(("invoice", 0)),
                Vendor::Stripe,
                "2025-03-31.basil",
                false
            ),
            "Invoice.paid was removed in Stripe API 2025-03-31.basil (GET /v1/invoices/{invoice})"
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
            finding_message(
                &period,
                Some(("subscription", 2)),
                Vendor::Stripe,
                "2025-03-31.basil",
                false
            ),
            "Subscription.current_period_end was removed in Stripe API 2025-03-31.basil (GET /v1/subscriptions)"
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
            finding_message(
                &plan,
                Some(("line_item", 3)),
                Vendor::Stripe,
                "2025-03-31.basil",
                false
            ),
            "LineItem.plan was removed in Stripe API 2025-03-31.basil (GET /v1/invoices/{invoice})"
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
            finding_message(&upcoming, None, Vendor::Stripe, "2025-03-31.basil", false),
            "GET /v1/invoices/upcoming was removed in Stripe API 2025-03-31.basil"
        );
        assert_eq!(
            removed_from_sdk(&upcoming, Vendor::Stripe, "2025-12-15.clover", false),
            "GET /v1/invoices/upcoming was removed before Stripe API 2025-12-15.clover, which the \
             new SDK release is built for, so the SDK has no method for it"
        );
        // No named owner: keep the differ's text.
        let inline = change(
            "/v1/things",
            response(),
            &[prop("x")],
            ChangeKind::PropertyRemoved,
        );
        assert_eq!(
            finding_message(&inline, None, Vendor::Stripe, "v", false),
            "differ text in Stripe API v"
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

        // Consecutive release upgrade keeps `"was removed in Stripe API {to}"`.
        assert_eq!(
            finding_message_for_span(
                &uncataloged_field,
                Some(("line_item", 3)),
                Vendor::Stripe,
                Some("2025-02-24.acacia"),
                "2025-03-31.basil",
                false,
            ),
            "LineItem.plan was removed in Stripe API 2025-03-31.basil (GET /v1/invoices/{invoice})"
        );
    }
}
