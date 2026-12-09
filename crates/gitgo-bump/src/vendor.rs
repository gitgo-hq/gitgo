//! Vendors, package ecosystems and the SDK packages this crate follows.

use std::fmt;

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Vendor {
    Stripe,
    Shopify,
}

impl Vendor {
    pub const ALL: [Self; 2] = [Self::Stripe, Self::Shopify];

    /// Lower-case id, the same as `gitgo_core::ApiUsage::vendor`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stripe => "stripe",
            Self::Shopify => "shopify",
        }
    }

    pub const fn display(self) -> &'static str {
        match self {
            Self::Stripe => "Stripe",
            Self::Shopify => "Shopify",
        }
    }

    pub fn parse(id: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|v| v.as_str().eq_ignore_ascii_case(id.trim()))
    }
}

impl fmt::Display for Vendor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    Npm,
    #[serde(rename = "pypi")]
    PyPi,
    Cargo,
}

impl Ecosystem {
    /// The ecosystem whose SDK a code file at `path` uses: Python files
    /// `PyPI`, Rust files `Cargo`, everything else npm.
    pub fn of_code(path: &str) -> Self {
        let ext = path.rsplit_once('.').map_or("", |(_, e)| e);
        if ext.eq_ignore_ascii_case("py") || ext.eq_ignore_ascii_case("pyi") {
            Self::PyPi
        } else if ext.eq_ignore_ascii_case("rs") {
            Self::Cargo
        } else {
            Self::Npm
        }
    }
}

/// An SDK family. Packages that wrap the same client share one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Sdk {
    /// npm `stripe` (stripe-node).
    StripeNode,
    /// `PyPI` `stripe` (stripe-python).
    StripePython,
    /// crates.io `async-stripe` / `stripe-rust`.
    StripeRust,
    /// npm `@shopify/shopify-api` and the Shopify packages built on it.
    ShopifyNode,
    /// `PyPI` `ShopifyAPI` (`shopify_python_api`).
    ShopifyPython,
}

impl Sdk {
    pub const fn vendor(self) -> Vendor {
        match self {
            Self::StripeNode | Self::StripePython | Self::StripeRust => Vendor::Stripe,
            Self::ShopifyNode | Self::ShopifyPython => Vendor::Shopify,
        }
    }

    pub const fn ecosystem(self) -> Ecosystem {
        match self {
            Self::StripeNode | Self::ShopifyNode => Ecosystem::Npm,
            Self::StripePython | Self::ShopifyPython => Ecosystem::PyPi,
            Self::StripeRust => Ecosystem::Cargo,
        }
    }

    /// The SDK a package name belongs to. npm names are exact; `PyPI` names
    /// are compared after PEP 503 normalisation (`ShopifyAPI`, `shopify_api`
    /// and `shopify-api` are one name).
    pub fn for_package(ecosystem: Ecosystem, name: &str) -> Option<Self> {
        match ecosystem {
            Ecosystem::Npm => match name {
                "stripe" => Some(Self::StripeNode),
                // The Admin API client and the app frameworks that pick its
                // API version. Other `@shopify/*` packages (Polaris, App
                // Bridge, the CLI) do not call the Admin API.
                "@shopify/shopify-api"
                | "@shopify/admin-api-client"
                | "@shopify/graphql-client"
                | "@shopify/shopify-app-remix"
                | "@shopify/shopify-app-react-router"
                | "@shopify/shopify-app-express" => Some(Self::ShopifyNode),
                _ => None,
            },
            Ecosystem::PyPi => match normalize_pypi(name).as_str() {
                "stripe" => Some(Self::StripePython),
                "shopifyapi" | "shopify-api" => Some(Self::ShopifyPython),
                _ => None,
            },
            Ecosystem::Cargo => match name.trim().to_ascii_lowercase().replace('_', "-").as_str() {
                "async-stripe" | "stripe-rust" | "stripe" => Some(Self::StripeRust),
                _ => None,
            },
        }
    }
}

/// PEP 503: lower case, runs of `-`, `_` and `.` become one `-`.
pub(crate) fn normalize_pypi(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut dash = false;
    for c in name.trim().chars() {
        if matches!(c, '-' | '_' | '.') {
            dash = true;
            continue;
        }
        if dash && !out.is_empty() {
            out.push('-');
        }
        dash = false;
        out.extend(c.to_lowercase());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packages() {
        assert_eq!(
            Sdk::for_package(Ecosystem::Npm, "stripe"),
            Some(Sdk::StripeNode)
        );
        assert_eq!(
            Sdk::for_package(Ecosystem::Npm, "@shopify/shopify-app-remix"),
            Some(Sdk::ShopifyNode)
        );
        assert_eq!(Sdk::for_package(Ecosystem::Npm, "@shopify/polaris"), None);
        assert_eq!(Sdk::for_package(Ecosystem::Npm, "Stripe"), None);
        assert_eq!(
            Sdk::for_package(Ecosystem::PyPi, "ShopifyAPI"),
            Some(Sdk::ShopifyPython)
        );
        assert_eq!(
            Sdk::for_package(Ecosystem::PyPi, "shopify_api"),
            Some(Sdk::ShopifyPython)
        );
        assert_eq!(
            Sdk::for_package(Ecosystem::PyPi, "Stripe"),
            Some(Sdk::StripePython)
        );
        assert_eq!(Sdk::for_package(Ecosystem::PyPi, "stripe-mock"), None);
        assert_eq!(normalize_pypi("Foo__Bar.baz"), "foo-bar-baz");
    }
}
