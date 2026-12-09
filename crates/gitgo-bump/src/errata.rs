//! Known errors in vendors' API descriptions. A change that only exists
//! because one version's description is wrong is not a change to the API,
//! and reporting it would fail a check on code that keeps working.

use gitgo_core::{ChangeKind, FieldSegment, SemanticChange};

/// One field a vendor's description of one API version gets wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Erratum {
    /// The API version whose description is wrong, as its `info.version`
    /// states it.
    pub version: &'static str,
    /// The schema component that holds the field.
    pub schema: &'static str,
    pub field: &'static str,
    pub wrong: Wrong,
    /// How the error was established.
    pub evidence: &'static str,
}

/// What the description gets wrong about the field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wrong {
    /// Marked nullable, though the API never returns null for it.
    Nullable,
    /// Left out of `required`, though the API always returns it.
    Optional,
}

pub const ERRATA: &[Erratum] = &[
    Erratum {
        version: "2025-03-31.basil",
        schema: "subscription",
        field: "cancel_at_period_end",
        wrong: Wrong::Nullable,
        evidence: "Stripe's descriptions of 2025-03-31.basil (stripe/openapi v1642, spec3.json \
                   and spec3.sdk.json) mark it nullable; 2025-02-24.acacia and every version \
                   from 2025-04-30.basil on mark it a non-null boolean, and no changelog entry \
                   changes it",
    },
    Erratum {
        version: "2025-03-31.basil",
        schema: "subscription",
        field: "cancel_at_period_end",
        wrong: Wrong::Optional,
        evidence: "spec3.json at v1642 also leaves it out of `required`; spec3.sdk.json at the \
                   same tag, and every other version, keep it required",
    },
];

/// The erratum `change` comes from, when one side of the comparison is a
/// version whose description is listed as wrong about the changed field.
pub fn erratum(change: &SemanticChange, from: &str, to: &str) -> Option<&'static Erratum> {
    let location = &change.location;
    let field = match location.field_path.segments().last()? {
        FieldSegment::Property(name) => name.as_str(),
        _ => return None,
    };
    ERRATA.iter().find(|e| {
        (e.version == from || e.version == to)
            && location.schema.as_deref() == Some(e.schema)
            && field == e.field
            && match e.wrong {
                Wrong::Nullable => matches!(change.kind, ChangeKind::NullabilityChanged { .. }),
                Wrong::Optional => matches!(
                    change.kind,
                    ChangeKind::PropertyBecameOptional | ChangeKind::PropertyBecameRequired
                ),
            }
    })
}

#[cfg(test)]
mod tests {
    use gitgo_core::{
        ApiLocation, ContractPart, Direction, FieldPath, HttpMethod, Severity, Surface,
    };

    use super::*;

    fn change(schema: &str, segments: &[&str], kind: ChangeKind) -> SemanticChange {
        let mut field_path = FieldPath::root();
        for segment in segments {
            field_path = field_path.child(match *segment {
                "[]" => FieldSegment::Items,
                name => FieldSegment::Property(name.to_owned()),
            });
        }
        SemanticChange {
            severity: Severity::Breaking,
            direction: Some(Direction::Inbound),
            kind,
            location: ApiLocation {
                surface: Surface::Operation {
                    method: HttpMethod::Get,
                    path: "/v1/subscriptions".to_owned(),
                    operation_id: None,
                },
                part: ContractPart::Response {
                    status: "200".to_owned(),
                    media_type: Some("application/json".to_owned()),
                },
                field_path,
                schema: Some(schema.to_owned()),
            },
            message: String::new(),
        }
    }

    /// vercel/nextjs-subscription-payments moving from 2023-10-16 to
    /// 2025-03-31.basil: `subscription.cancel_at_period_end` read in
    /// `utils/supabase/admin.ts` was reported as "can now be null".
    #[test]
    fn the_basil_cancel_at_period_end_null_is_an_erratum() {
        let nullable = ChangeKind::NullabilityChanged { nullable: true };
        let read = change(
            "subscription",
            &["data", "[]", "cancel_at_period_end"],
            nullable.clone(),
        );
        assert!(erratum(&read, "2023-10-16", "2025-03-31.basil").is_some());
        // Leaving basil for a later version reverts it: also not a change.
        let back = change(
            "subscription",
            &["cancel_at_period_end"],
            ChangeKind::NullabilityChanged { nullable: false },
        );
        assert!(erratum(&back, "2025-03-31.basil", "2025-04-30.basil").is_some());
        // Other versions, fields, schemas and kinds stay reported.
        assert!(erratum(&read, "2023-10-16", "2025-04-30.basil").is_none());
        let other = change("subscription", &["cancel_at"], nullable.clone());
        assert!(erratum(&other, "2023-10-16", "2025-03-31.basil").is_none());
        let elsewhere = change("subscription_schedule", &["cancel_at_period_end"], nullable);
        assert!(erratum(&elsewhere, "2023-10-16", "2025-03-31.basil").is_none());
        let removed = change(
            "subscription",
            &["cancel_at_period_end"],
            ChangeKind::PropertyRemoved,
        );
        assert!(erratum(&removed, "2023-10-16", "2025-03-31.basil").is_none());
        // The public spec3.json of basil also drops it from `required`.
        let optional = change(
            "subscription",
            &["cancel_at_period_end"],
            ChangeKind::PropertyBecameOptional,
        );
        assert!(erratum(&optional, "2023-10-16", "2025-03-31.basil").is_some());
    }
}
