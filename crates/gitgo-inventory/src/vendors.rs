//! External API & vendor fingerprinter: identifies third-party APIs and
//! cloud SDKs a repository depends on from manifests, lockfiles, and source
//! URL/import cues.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::ecosystem::{Ecosystem, Package};
use crate::manifest::ManifestSummary;

/// One concrete source file & line where a repository references an external
/// API host or imports a vendor SDK.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VendorCallSite {
    /// Repository-relative file path.
    pub path: String,
    /// 1-indexed line number in `path`.
    pub line: usize,
    /// Matched host or SDK package/import token (e.g. `api.stripe.com`, `stripe`).
    pub symbol: String,
    /// `"api_host"` or `"sdk_import"`.
    pub kind: String,
}

/// One detected external API vendor in a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedVendor {
    /// Canonical lowercase vendor slug (e.g. `stripe`, `github`, `anthropic`).
    pub vendor: String,
    /// Human-readable display name.
    pub name: String,
    /// Confidence: `high` (direct SDK/package or explicit API host) or `medium`.
    pub confidence: String,
    /// Distinct evidence entries (package names, lockfiles, or API host URLs).
    pub evidence: Vec<String>,
    /// Bounded source-file call sites / SDK imports with exact line numbers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<VendorCallSite>,
}

struct VendorRule {
    slug: &'static str,
    name: &'static str,
    packages: &'static [(Ecosystem, &'static str)],
    package_prefixes: &'static [(Ecosystem, &'static str)],
    url_hosts: &'static [&'static str],
}

const RULES: &[VendorRule] = &[
    VendorRule {
        slug: "stripe",
        name: "Stripe",
        packages: &[
            (Ecosystem::Npm, "stripe"),
            (Ecosystem::Npm, "@stripe/stripe-js"),
            (Ecosystem::PyPi, "stripe"),
            (Ecosystem::CratesIo, "async-stripe"),
            (Ecosystem::CratesIo, "stripe-rust"),
            (Ecosystem::Go, "github.com/stripe/stripe-go"),
            (Ecosystem::RubyGems, "stripe"),
            (Ecosystem::Packagist, "stripe/stripe-php"),
        ],
        package_prefixes: &[(Ecosystem::Go, "github.com/stripe/stripe-go/")],
        url_hosts: &["api.stripe.com", "checkout.stripe.com"],
    },
    VendorRule {
        slug: "shopify",
        name: "Shopify",
        packages: &[
            (Ecosystem::Npm, "@shopify/shopify-api"),
            (Ecosystem::Npm, "@shopify/admin-api-client"),
            (Ecosystem::PyPi, "shopifyapi"),
            (Ecosystem::RubyGems, "shopify_api"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@shopify/")],
        url_hosts: &["myshopify.com/admin/api"],
    },
    VendorRule {
        slug: "github",
        name: "GitHub",
        packages: &[
            (Ecosystem::Npm, "@octokit/rest"),
            (Ecosystem::Npm, "octokit"),
            (Ecosystem::PyPi, "pygithub"),
            (Ecosystem::CratesIo, "octocrab"),
            (Ecosystem::Go, "github.com/google/go-github"),
        ],
        package_prefixes: &[
            (Ecosystem::Npm, "@octokit/"),
            (Ecosystem::Go, "github.com/google/go-github/"),
        ],
        url_hosts: &["api.github.com"],
    },
    VendorRule {
        slug: "anthropic",
        name: "Anthropic",
        packages: &[
            (Ecosystem::Npm, "@anthropic-ai/sdk"),
            (Ecosystem::PyPi, "anthropic"),
            (Ecosystem::Go, "github.com/anthropics/anthropic-sdk-go"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@anthropic-ai/")],
        url_hosts: &["api.anthropic.com"],
    },
    VendorRule {
        slug: "openai",
        name: "OpenAI",
        packages: &[
            (Ecosystem::Npm, "openai"),
            (Ecosystem::PyPi, "openai"),
            (Ecosystem::CratesIo, "async-openai"),
            (Ecosystem::Go, "github.com/openai/openai-go"),
        ],
        package_prefixes: &[],
        url_hosts: &["api.openai.com"],
    },
    VendorRule {
        slug: "google",
        name: "Google AI / Cloud",
        packages: &[
            (Ecosystem::Npm, "@google/genai"),
            (Ecosystem::Npm, "@google/generative-ai"),
            (Ecosystem::PyPi, "google-genai"),
            (Ecosystem::PyPi, "google-generativeai"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@google-cloud/")],
        url_hosts: &["generativelanguage.googleapis.com"],
    },
    VendorRule {
        slug: "bedrock",
        name: "AWS Bedrock",
        packages: &[
            (Ecosystem::Npm, "@aws-sdk/client-bedrock-runtime"),
            (Ecosystem::CratesIo, "aws-sdk-bedrockruntime"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@aws-sdk/client-bedrock")],
        url_hosts: &["bedrock-runtime."],
    },
    VendorRule {
        slug: "resend",
        name: "Resend",
        packages: &[
            (Ecosystem::Npm, "resend"),
            (Ecosystem::PyPi, "resend"),
            (Ecosystem::CratesIo, "resend-rs"),
        ],
        package_prefixes: &[],
        url_hosts: &["api.resend.com"],
    },
    VendorRule {
        slug: "cloudflare",
        name: "Cloudflare / Turnstile",
        packages: &[
            (Ecosystem::Npm, "cloudflare"),
            (Ecosystem::Npm, "wrangler"),
            (Ecosystem::PyPi, "cloudflare"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@cloudflare/")],
        url_hosts: &["challenges.cloudflare.com", "api.cloudflare.com"],
    },
    VendorRule {
        slug: "osv",
        name: "OSV.dev",
        packages: &[],
        package_prefixes: &[],
        url_hosts: &["api.osv.dev"],
    },
    VendorRule {
        slug: "slack",
        name: "Slack",
        packages: &[
            (Ecosystem::Npm, "@slack/web-api"),
            (Ecosystem::Npm, "@slack/bolt"),
            (Ecosystem::PyPi, "slack-sdk"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@slack/")],
        url_hosts: &["hooks.slack.com", "slack.com/api"],
    },
    VendorRule {
        slug: "pagerduty",
        name: "PagerDuty",
        packages: &[
            (Ecosystem::Npm, "@pagerduty/pdjs"),
            (Ecosystem::PyPi, "pdpyras"),
        ],
        package_prefixes: &[],
        url_hosts: &["events.pagerduty.com", "api.pagerduty.com"],
    },
    VendorRule {
        slug: "datadog",
        name: "Datadog",
        packages: &[
            (Ecosystem::Npm, "dd-trace"),
            (Ecosystem::PyPi, "datadog"),
            (Ecosystem::PyPi, "ddtrace"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@datadog/")],
        url_hosts: &["api.datadoghq.com", "api.datadoghq.eu"],
    },
    VendorRule {
        slug: "twilio",
        name: "Twilio",
        packages: &[(Ecosystem::Npm, "twilio"), (Ecosystem::PyPi, "twilio")],
        package_prefixes: &[],
        url_hosts: &["api.twilio.com"],
    },
    VendorRule {
        slug: "sendgrid",
        name: "SendGrid",
        packages: &[
            (Ecosystem::Npm, "@sendgrid/mail"),
            (Ecosystem::PyPi, "sendgrid"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@sendgrid/")],
        url_hosts: &["api.sendgrid.com"],
    },
    VendorRule {
        slug: "supabase",
        name: "Supabase",
        packages: &[
            (Ecosystem::Npm, "@supabase/supabase-js"),
            (Ecosystem::PyPi, "supabase"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@supabase/")],
        url_hosts: &[".supabase.co"],
    },
    VendorRule {
        slug: "sentry",
        name: "Sentry",
        packages: &[
            (Ecosystem::PyPi, "sentry-sdk"),
            (Ecosystem::CratesIo, "sentry"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@sentry/")],
        url_hosts: &["ingest.sentry.io"],
    },
    VendorRule {
        slug: "linear",
        name: "Linear",
        packages: &[(Ecosystem::Npm, "@linear/sdk")],
        package_prefixes: &[],
        url_hosts: &["api.linear.app"],
    },
];

const MAX_SITES_PER_VENDOR: usize = 24;

type VendorHit = (
    &'static str,
    bool,
    BTreeSet<String>,
    BTreeSet<VendorCallSite>,
);

/// Streaming accumulator for external API vendor detection so large
/// repositories can scan every source file without retaining source text in RAM.
#[derive(Default)]
pub(crate) struct VendorScanner {
    /// `slug -> (display_name, has_package_or_manifest_match, evidence, sites)`
    hits: BTreeMap<&'static str, VendorHit>,
}

impl VendorScanner {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn record(&mut self, rule: &VendorRule, from_pkg: bool, ev: String) {
        let entry = self
            .hits
            .entry(rule.slug)
            .or_insert_with(|| (rule.name, false, BTreeSet::new(), BTreeSet::new()));
        if from_pkg {
            entry.1 = true;
        }
        if entry.2.len() < 16 {
            entry.2.insert(ev);
        }
    }

    fn record_site(
        &mut self,
        rule: &VendorRule,
        path: &str,
        line: usize,
        symbol: &str,
        kind: &str,
    ) {
        let entry = self
            .hits
            .entry(rule.slug)
            .or_insert_with(|| (rule.name, false, BTreeSet::new(), BTreeSet::new()));
        if entry.3.len() < MAX_SITES_PER_VENDOR {
            entry.3.insert(VendorCallSite {
                path: path.to_owned(),
                line,
                symbol: symbol.to_owned(),
                kind: kind.to_owned(),
            });
        }
    }

    /// Scan a single source file for vendor API host cues and SDK imports,
    /// capturing exact 1-indexed line numbers without retaining file contents.
    pub(crate) fn scan_source(&mut self, path: &str, content: &str) {
        let lower = content.to_ascii_lowercase();
        let mut matched_hosts: Vec<(&VendorRule, &str)> = Vec::new();
        for rule in RULES {
            for host in rule.url_hosts {
                if lower.contains(host) {
                    self.record(rule, false, format!("{host} ({path})"));
                    matched_hosts.push((rule, host));
                }
            }
        }
        // Only scan line-by-line when we hit a host or an import/require/use line
        // mentioning a known vendor package, keeping the non-matching fast path O(n).
        let has_import_kw = lower.contains("import")
            || lower.contains("require(")
            || lower.contains("use ")
            || lower.contains("from ");
        if matched_hosts.is_empty() && !has_import_kw {
            return;
        }
        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
                continue;
            }
            let line_lower = trimmed.to_ascii_lowercase();
            for &(rule, host) in &matched_hosts {
                if line_lower.contains(host) {
                    self.record_site(rule, path, line_no, host, "api_host");
                }
            }
            if has_import_kw && is_import_line(&line_lower) {
                for rule in RULES {
                    if let Some(pkg) = matched_import_package(rule, &line_lower) {
                        self.record(rule, false, format!("{pkg} ({path})"));
                        self.record_site(rule, path, line_no, pkg, "sdk_import");
                    }
                }
            }
        }
    }

    /// Combine accumulated source cues with manifests and lockfile packages.
    pub(crate) fn finish(
        mut self,
        manifests: &[ManifestSummary],
        packages: &[Package],
    ) -> Vec<DetectedVendor> {
        for m in manifests {
            for dep in &m.dependencies {
                let norm = m.ecosystem.normalize(&dep.name);
                for rule in RULES {
                    if matches_package(rule, m.ecosystem, &norm) {
                        self.record(rule, true, format!("{} ({})", dep.name, m.path));
                    }
                }
            }
        }

        for pkg in packages {
            for rule in RULES {
                if matches_package(rule, pkg.ecosystem, &pkg.name) {
                    self.record(
                        rule,
                        true,
                        format!("{}@{} ({})", pkg.name, pkg.version, pkg.path),
                    );
                }
            }
        }

        self.hits
            .into_iter()
            .map(|(slug, (name, has_pkg, ev, sites))| DetectedVendor {
                vendor: slug.to_owned(),
                name: name.to_owned(),
                confidence: if has_pkg { "high" } else { "medium" }.to_owned(),
                evidence: ev.into_iter().collect(),
                sites: sites.into_iter().collect(),
            })
            .collect()
    }
}

fn is_import_line(line_lower: &str) -> bool {
    line_lower.starts_with("import ")
        || line_lower.starts_with("import{")
        || line_lower.starts_with("from ")
        || line_lower.starts_with("use ")
        || line_lower.starts_with("require ")
        || line_lower.contains("require(")
        || line_lower.contains(" from '")
        || line_lower.contains(" from \"")
}

fn matched_import_package<'a>(rule: &'a VendorRule, line_lower: &str) -> Option<&'a str> {
    for &(_, pkg) in rule.packages {
        let pkg_lower = pkg.to_ascii_lowercase();
        if pkg_lower.len() < 4 {
            continue;
        }
        // Quoted JS/TS/Go/Ruby/PHP import (`"stripe"`, `'@anthropic-ai/sdk'`),
        // Python (`from stripe import`, `import openai`), or Rust (`use async_stripe::`).
        let double_quoted = format!("\"{pkg_lower}");
        let single_quoted = format!("'{pkg_lower}");
        if line_lower.contains(&double_quoted) || line_lower.contains(&single_quoted) {
            return Some(pkg);
        }
        let rust_ident = pkg_lower.replace('-', "_");
        if line_lower.starts_with(&format!("use {rust_ident}::"))
            || line_lower.starts_with(&format!("use {rust_ident};"))
            || line_lower.starts_with(&format!("from {rust_ident} "))
            || line_lower.starts_with(&format!("from {rust_ident}."))
            || (line_lower.starts_with(&format!("import {rust_ident}"))
                && line_lower
                    .as_bytes()
                    .get("import ".len() + rust_ident.len())
                    .is_none_or(|b| matches!(b, b' ' | b'.' | b',' | b';')))
        {
            return Some(pkg);
        }
    }
    None
}

/// Identify external API vendors from manifests, lockfiles, and optional source
/// URL/host cues `(path, content)`.
pub fn detect_vendors(
    manifests: &[ManifestSummary],
    packages: &[Package],
    source_samples: &[(&str, &str)],
) -> Vec<DetectedVendor> {
    let mut scanner = VendorScanner::new();
    for (path, content) in source_samples {
        scanner.scan_source(path, content);
    }
    scanner.finish(manifests, packages)
}

fn matches_package(rule: &VendorRule, eco: Ecosystem, name: &str) -> bool {
    rule.packages
        .iter()
        .any(|(e, p)| *e == eco && name.eq_ignore_ascii_case(p))
        || rule
            .package_prefixes
            .iter()
            .any(|(e, pref)| *e == eco && name.to_ascii_lowercase().starts_with(pref))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_vendors_from_packages_and_source_hosts() {
        let pkgs = vec![Package {
            ecosystem: Ecosystem::Npm,
            name: "stripe".into(),
            version: "17.0.0".into(),
            path: "package-lock.json".into(),
        }];
        let samples = vec![
            (
                "src/osv_client.rs",
                "// comment\nconst URL: &str = \"https://api.osv.dev/v1/querybatch\";",
            ),
            (
                "src/billing.ts",
                "import Stripe from \"stripe\";\nexport const client = new Stripe('sk');\n",
            ),
        ];
        let found = detect_vendors(&[], &pkgs, &samples);
        let slugs: Vec<&str> = found.iter().map(|v| v.vendor.as_str()).collect();
        assert!(slugs.contains(&"stripe"), "{slugs:?}");
        assert!(slugs.contains(&"osv"), "{slugs:?}");

        let osv = found.iter().find(|v| v.vendor == "osv").unwrap();
        assert_eq!(osv.sites.len(), 1);
        assert_eq!(osv.sites[0].path, "src/osv_client.rs");
        assert_eq!(osv.sites[0].line, 2);
        assert_eq!(osv.sites[0].kind, "api_host");

        let stripe = found.iter().find(|v| v.vendor == "stripe").unwrap();
        assert_eq!(stripe.sites.len(), 1);
        assert_eq!(stripe.sites[0].path, "src/billing.ts");
        assert_eq!(stripe.sites[0].line, 1);
        assert_eq!(stripe.sites[0].kind, "sdk_import");
    }
}
