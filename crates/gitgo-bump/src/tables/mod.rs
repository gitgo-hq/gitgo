//! Which API version an SDK release sends when the code does not set one.
//!
//! Stripe's SDKs pin an API version per release. [`stripe`] holds one row
//! per release that changed the pin, generated from the SDKs' own release
//! tags by `tools/stripe-api-versions.py`; a release uses the row of the
//! newest release at or below it. Releases before the SDK started sending
//! its pin on every request used the Stripe account's default version.
//!
//! Shopify's SDKs take the API version from the app (`apiVersion` in the
//! `shopifyApi` / `shopifyApp` config, the version in `shopify.Session`), so
//! for Shopify the version pinned in code is what counts.

pub mod stripe;

pub use stripe::{
    KNOWN_FIELD_REMOVALS, KNOWN_OPERATION_REMOVALS, KnownRemoval, api_version_gte,
    is_consecutive_api_version, known_field_removal, known_operation_removal,
};

use serde::Serialize;

use crate::vendor::Sdk;
use crate::version::SdkVersion;

/// One stripe-node or stripe-python release that changed the pinned API
/// version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StripePin {
    pub(crate) since: SdkVersion,
    pub(crate) api: &'static str,
    /// The `stripe/openapi` tag whose SDK description (`spec3.sdk.json`)
    /// states `api`: the one the release was generated from, or the nearest
    /// that states it. `None` when no tag describes `api`.
    pub(crate) openapi_tag: Option<&'static str>,
    /// The SDK's own API version file at the release tag was read and
    /// agreed with the changelog.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) verified_at_tag: bool,
    /// The changelog entry.
    pub(crate) source: &'static str,
}

/// The API version an SDK release sends when the code sets none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DefaultApi {
    Pinned {
        api: &'static str,
        /// Where the SDK says so.
        source: &'static str,
    },
    /// The release sends no version, so Stripe uses the account's default.
    AccountDefault { source: &'static str },
    /// Not known: an SDK whose version comes from the app, a release older
    /// than the table, or a major release newer than it.
    Unknown,
}

/// First `@shopify/shopify-api` release that requires `apiVersion` in the
/// app's config: `LATEST_API_VERSION` was removed.
pub const SHOPIFY_NODE_VERSION_REQUIRED_SINCE: SdkVersion = SdkVersion::new(12, 0, 0);
/// Where `@shopify/shopify-api` says so.
pub const SHOPIFY_NODE_VERSION_REQUIRED_SOURCE: &str = "https://github.com/Shopify/shopify-app-js/blob/main/packages/apps/shopify-api/CHANGELOG.md#1200";

/// The API version `sdk` at `version` sends when the code sets none.
pub fn default_api(sdk: Sdk, version: SdkVersion) -> DefaultApi {
    match sdk {
        Sdk::StripeNode => stripe_default(
            stripe::NODE,
            stripe::NODE_SENDS_PIN_SINCE,
            stripe::NODE_SENDS_PIN_SOURCE,
            version,
        ),
        Sdk::StripePython => stripe_default(
            stripe::PYTHON,
            stripe::PYTHON_SENDS_PIN_SINCE,
            stripe::PYTHON_SENDS_PIN_SOURCE,
            version,
        ),
        Sdk::StripeRust => stripe_default(
            stripe::RUST,
            stripe::RUST_SENDS_PIN_SINCE,
            stripe::RUST_SENDS_PIN_SOURCE,
            version,
        ),
        Sdk::ShopifyNode | Sdk::ShopifyPython => DefaultApi::Unknown,
    }
}

/// Whether `version` is in a newer potentially breaking release series than
/// `newest` (major bump, or 0.x minor bump under Cargo/SemVer 0.x rules).
const fn newer_series(version: SdkVersion, newest: SdkVersion) -> bool {
    version.major > newest.major || (newest.major == 0 && version.minor > newest.minor)
}

fn stripe_default(
    rows: &[StripePin],
    sends_since: SdkVersion,
    sends_source: &'static str,
    version: SdkVersion,
) -> DefaultApi {
    if version < sends_since {
        return DefaultApi::AccountDefault {
            source: sends_source,
        };
    }
    let Some(newest) = rows.last() else {
        return DefaultApi::Unknown;
    };
    // A major release (or 0.x minor release) after the table was generated may pin a new version.
    if newer_series(version, newest.since) {
        return DefaultApi::Unknown;
    }
    rows.iter()
        .rev()
        .find(|row| row.since <= version)
        .map_or(DefaultApi::Unknown, |row| DefaultApi::Pinned {
            api: row.api,
            source: row.source,
        })
}

/// The newest release of `sdk` GitGo knows the API version of: the last
/// row of its table. `None` for Shopify's SDKs, whose version comes from the
/// app.
pub fn newest_release(sdk: Sdk) -> Option<SdkVersion> {
    let rows = match sdk {
        Sdk::StripeNode => stripe::NODE,
        Sdk::StripePython => stripe::PYTHON,
        Sdk::StripeRust => stripe::RUST,
        Sdk::ShopifyNode | Sdk::ShopifyPython => return None,
    };
    rows.last().map(|row| row.since)
}

/// The API version a Stripe SDK release is built for: the one its methods
/// were generated from, whether or not the release sends it (stripe-node
/// before 12 has the methods of its pinned version but sends none). `None`
/// for Shopify's SDKs, a release older than the table, or a major release
/// newer than it.
pub fn built_for(sdk: Sdk, version: SdkVersion) -> Option<&'static str> {
    let rows = match sdk {
        Sdk::StripeNode => stripe::NODE,
        Sdk::StripePython => stripe::PYTHON,
        Sdk::StripeRust => stripe::RUST,
        Sdk::ShopifyNode | Sdk::ShopifyPython => return None,
    };
    let newest = rows.last()?;
    if newer_series(version, newest.since) {
        return None;
    }
    rows.iter()
        .rev()
        .find(|row| row.since <= version)
        .map(|row| row.api)
}

/// The `stripe/openapi` tag whose SDK description is `api`, from the first
/// SDK release that pinned it.
pub fn stripe_openapi_tag(api: &str) -> Option<&'static str> {
    stripe::NODE
        .iter()
        .chain(stripe::PYTHON)
        .chain(stripe::RUST)
        .find(|row| row.api == api && row.openapi_tag.is_some())
        .and_then(|row| row.openapi_tag)
}

/// Where to download Stripe's `OpenAPI` description of `api`: the
/// `stripe/openapi` repository at [`stripe_openapi_tag`]. The SDK
/// description, not `spec3.json`: it keeps fields the SDKs still have
/// (`line_item.plan`) and maps each SDK method to its operation
/// (`x-stripeOperations`).
pub fn stripe_spec_url(api: &str) -> Option<String> {
    stripe_openapi_tag(api).map(|tag| {
        format!("https://raw.githubusercontent.com/stripe/openapi/{tag}/openapi/spec3.sdk.json")
    })
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;

    use super::*;

    fn pinned(sdk: Sdk, v: (u32, u32, u32)) -> Option<&'static str> {
        match default_api(sdk, SdkVersion::new(v.0, v.1, v.2)) {
            DefaultApi::Pinned { api, .. } => Some(api),
            _ => None,
        }
    }

    #[test]
    fn stripe_node() {
        assert!(matches!(
            default_api(Sdk::StripeNode, SdkVersion::new(11, 2, 0)),
            DefaultApi::AccountDefault { .. }
        ));
        assert_eq!(pinned(Sdk::StripeNode, (12, 0, 0)), Some("2022-11-15"));
        assert_eq!(pinned(Sdk::StripeNode, (16, 12, 0)), Some("2024-06-20"));
        assert_eq!(
            pinned(Sdk::StripeNode, (17, 0, 0)),
            Some("2024-09-30.acacia")
        );
        assert_eq!(
            pinned(Sdk::StripeNode, (17, 3, 1)),
            Some("2024-10-28.acacia")
        );
        assert_eq!(
            default_api(Sdk::StripeNode, SdkVersion::new(999, 0, 0)),
            DefaultApi::Unknown
        );
    }

    #[test]
    fn stripe_python() {
        assert!(matches!(
            default_api(Sdk::StripePython, SdkVersion::new(5, 5, 0)),
            DefaultApi::AccountDefault { .. }
        ));
        assert_eq!(pinned(Sdk::StripePython, (6, 0, 0)), Some("2023-08-16"));
        assert_eq!(pinned(Sdk::StripePython, (10, 1, 0)), Some("2024-06-20"));
    }

    #[test]
    fn rows_are_ordered_and_well_formed() {
        for rows in [stripe::NODE, stripe::PYTHON, stripe::RUST] {
            assert!(rows.windows(2).all(|w| w[0].since < w[1].since));
            assert!(rows.iter().all(|r| {
                r.source.starts_with("https://github.com/stripe/")
                    || r.source
                        .starts_with("https://github.com/arlyon/async-stripe/")
            }));
        }
    }

    #[test]
    fn rows_since_the_sdk_sends_its_pin_were_checked_at_their_tags() {
        for (rows, since) in [
            (stripe::NODE, stripe::NODE_SENDS_PIN_SINCE),
            (stripe::PYTHON, stripe::PYTHON_SENDS_PIN_SINCE),
        ] {
            // Stripe publishes a version's description after the SDK
            // release that pins it, so only the newest rows may lack one.
            let described = rows.iter().rposition(|r| r.openapi_tag.is_some());
            for (i, row) in rows.iter().enumerate().filter(|(_, r)| r.since >= since) {
                assert!(row.verified_at_tag, "{row:?}");
                assert!(row.openapi_tag.is_some() || described < Some(i), "{row:?}");
            }
        }
    }

    #[test]
    fn spec_urls() {
        assert_eq!(
            stripe_spec_url("2022-11-15").as_deref(),
            Some("https://raw.githubusercontent.com/stripe/openapi/v208/openapi/spec3.sdk.json")
        );
        // stripe-node 11.0.0 was generated from v207, whose description
        // still states 2022-08-01 (PaymentIntent `charges` is there); v208
        // is the first that states 2022-11-15.
        assert_eq!(stripe_openapi_tag("2022-11-15"), Some("v208"));
        // stripe-node 20.1.0 was generated from v2140. Its SDK description
        // states 2025-12-15.clover; its public `spec3.json` already states
        // 2026-01-28.clover.
        assert_eq!(stripe_openapi_tag("2025-12-15.clover"), Some("v2140"));
        assert_eq!(stripe_spec_url("2019-01-01"), None);
        assert_eq!(
            default_api(Sdk::ShopifyNode, SdkVersion::new(11, 0, 0)),
            DefaultApi::Unknown
        );
    }

    #[test]
    fn zero_major_minor_bumps_beyond_table_are_unknown() {
        let newest = newest_release(Sdk::StripeRust).expect("rust table");
        assert_eq!(newest.major, 0);
        // Patch release in the newest 0.x minor still resolves.
        assert!(matches!(
            default_api(
                Sdk::StripeRust,
                SdkVersion::new(0, newest.minor, newest.patch + 1)
            ),
            DefaultApi::Pinned { .. }
        ));
        assert!(
            built_for(
                Sdk::StripeRust,
                SdkVersion::new(0, newest.minor, newest.patch + 1)
            )
            .is_some()
        );
        // Next 0.(minor+1).0 release is treated as Unknown.
        assert_eq!(
            default_api(Sdk::StripeRust, SdkVersion::new(0, newest.minor + 1, 0)),
            DefaultApi::Unknown
        );
        assert_eq!(
            built_for(Sdk::StripeRust, SdkVersion::new(0, newest.minor + 1, 0)),
            None
        );
    }
}
