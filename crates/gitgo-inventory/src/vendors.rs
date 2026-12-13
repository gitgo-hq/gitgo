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
    /// Capped at [`EVIDENCE_CAP`] entries per vendor.
    pub evidence: Vec<String>,
    /// Bounded source-file call sites / SDK imports with exact line numbers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<VendorCallSite>,
    /// Uncapped count of source host/import cues matched per source file.
    #[serde(default)]
    pub mentions: usize,
    /// Uncapped count of distinct non-manifest source files with a vendor cue.
    #[serde(default)]
    pub source_files: usize,
}

/// Maximum evidence entries kept per vendor.
const EVIDENCE_CAP: usize = 16;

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
            (Ecosystem::Npm, "@stripe/react-stripe-js"),
            (Ecosystem::PyPi, "stripe"),
            (Ecosystem::CratesIo, "async-stripe"),
            (Ecosystem::CratesIo, "stripe-rust"),
            (Ecosystem::Go, "github.com/stripe/stripe-go"),
            (Ecosystem::RubyGems, "stripe"),
            (Ecosystem::Packagist, "stripe/stripe-php"),
        ],
        package_prefixes: &[
            (Ecosystem::Npm, "@stripe/"),
            (Ecosystem::Go, "github.com/stripe/stripe-go/"),
        ],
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
        package_prefixes: &[
            (Ecosystem::Npm, "@anthropic-ai/"),
            (Ecosystem::Go, "github.com/anthropics/anthropic-sdk-go/"),
        ],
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
        package_prefixes: &[(Ecosystem::Go, "github.com/openai/openai-go/")],
        url_hosts: &["api.openai.com"],
    },
    VendorRule {
        slug: "google",
        name: "Google AI / Cloud",
        packages: &[
            (Ecosystem::Npm, "@google/genai"),
            (Ecosystem::Npm, "@google/generative-ai"),
            (Ecosystem::Npm, "googleapis"),
            (Ecosystem::PyPi, "google-genai"),
            (Ecosystem::PyPi, "google-generativeai"),
            (Ecosystem::Go, "google.golang.org/genai"),
        ],
        package_prefixes: &[
            (Ecosystem::Npm, "@google-cloud/"),
            (Ecosystem::PyPi, "google-cloud-"),
        ],
        url_hosts: &["generativelanguage.googleapis.com"],
    },
    VendorRule {
        slug: "aws",
        name: "AWS",
        packages: &[
            (Ecosystem::Npm, "@aws-sdk/client-s3"),
            (Ecosystem::Npm, "@aws-sdk/client-dynamodb"),
            (Ecosystem::Npm, "@aws-sdk/client-sts"),
            (Ecosystem::Npm, "@aws-sdk/client-sqs"),
            (Ecosystem::Npm, "@aws-sdk/client-sns"),
            (Ecosystem::Npm, "@aws-sdk/client-ses"),
            (Ecosystem::Npm, "@aws-sdk/client-lambda"),
            (Ecosystem::Npm, "@aws-sdk/client-bedrock-runtime"),
            (Ecosystem::Npm, "@aws-sdk/client-secrets-manager"),
            (Ecosystem::Npm, "@aws-sdk/client-kms"),
            (Ecosystem::Npm, "@aws-sdk/s3-request-presigner"),
            (Ecosystem::PyPi, "boto3"),
            (Ecosystem::PyPi, "botocore"),
            (Ecosystem::CratesIo, "aws-config"),
            (Ecosystem::CratesIo, "aws-sdk-s3"),
            (Ecosystem::CratesIo, "aws-sdk-bedrockruntime"),
            (Ecosystem::Go, "github.com/aws/aws-sdk-go-v2"),
        ],
        package_prefixes: &[
            (Ecosystem::Npm, "@aws-sdk/"),
            (Ecosystem::CratesIo, "aws-sdk-"),
            (Ecosystem::Go, "github.com/aws/aws-sdk-go-v2/"),
        ],
        url_hosts: &["bedrock-runtime."],
    },
    VendorRule {
        slug: "vercel",
        name: "Vercel AI SDK",
        packages: &[(Ecosystem::Npm, "ai"), (Ecosystem::Npm, "@vercel/ai")],
        package_prefixes: &[(Ecosystem::Npm, "@ai-sdk/")],
        url_hosts: &[],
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
            (Ecosystem::Npm, "@supabase/ssr"),
            (Ecosystem::Npm, "@supabase/postgrest-js"),
            (Ecosystem::Npm, "@supabase/auth-js"),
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
            (Ecosystem::Go, "github.com/getsentry/sentry-go"),
        ],
        package_prefixes: &[
            (Ecosystem::Npm, "@sentry/"),
            (Ecosystem::Go, "github.com/getsentry/sentry-go/"),
        ],
        url_hosts: &["ingest.sentry.io"],
    },
    VendorRule {
        slug: "linear",
        name: "Linear",
        packages: &[(Ecosystem::Npm, "@linear/sdk")],
        package_prefixes: &[],
        url_hosts: &["api.linear.app"],
    },
    VendorRule {
        slug: "clerk",
        name: "Clerk",
        packages: &[
            (Ecosystem::Npm, "@clerk/nextjs"),
            (Ecosystem::Npm, "@clerk/express"),
            (Ecosystem::Npm, "@clerk/backend"),
            (Ecosystem::Npm, "@clerk/clerk-js"),
            (Ecosystem::Npm, "@clerk/clerk-react"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@clerk/")],
        url_hosts: &["api.clerk.com", "api.clerk.dev"],
    },
    VendorRule {
        slug: "firebase",
        name: "Firebase",
        packages: &[
            (Ecosystem::Npm, "firebase"),
            (Ecosystem::Npm, "firebase-admin"),
            (Ecosystem::PyPi, "firebase-admin"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@firebase/")],
        url_hosts: &["firestore.googleapis.com", "identitytoolkit.googleapis.com"],
    },
    VendorRule {
        slug: "auth0",
        name: "Auth0",
        packages: &[
            (Ecosystem::Npm, "auth0"),
            (Ecosystem::Npm, "@auth0/nextjs-auth0"),
            (Ecosystem::PyPi, "auth0-python"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@auth0/")],
        url_hosts: &[".auth0.com"],
    },
    VendorRule {
        slug: "redis",
        name: "Redis",
        packages: &[
            (Ecosystem::Npm, "ioredis"),
            (Ecosystem::Npm, "redis"),
            (Ecosystem::PyPi, "redis"),
            (Ecosystem::CratesIo, "redis"),
            (Ecosystem::Go, "github.com/redis/go-redis"),
        ],
        package_prefixes: &[
            (Ecosystem::Npm, "@redis/"),
            (Ecosystem::Go, "github.com/redis/go-redis/"),
        ],
        url_hosts: &[],
    },
    VendorRule {
        slug: "upstash",
        name: "Upstash",
        packages: &[
            (Ecosystem::Npm, "@upstash/redis"),
            (Ecosystem::PyPi, "upstash-redis"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@upstash/")],
        url_hosts: &[".upstash.io"],
    },
    VendorRule {
        slug: "mongodb",
        name: "MongoDB",
        packages: &[
            (Ecosystem::Npm, "mongodb"),
            (Ecosystem::Npm, "mongoose"),
            (Ecosystem::PyPi, "pymongo"),
            (Ecosystem::CratesIo, "mongodb"),
            (Ecosystem::Go, "go.mongodb.org/mongo-driver"),
        ],
        package_prefixes: &[(Ecosystem::Go, "go.mongodb.org/mongo-driver/")],
        url_hosts: &[],
    },
    VendorRule {
        slug: "neon",
        name: "Neon",
        packages: &[(Ecosystem::Npm, "@neondatabase/serverless")],
        package_prefixes: &[(Ecosystem::Npm, "@neondatabase/")],
        url_hosts: &[".neon.tech"],
    },
    VendorRule {
        slug: "algolia",
        name: "Algolia",
        packages: &[
            (Ecosystem::Npm, "algoliasearch"),
            (Ecosystem::PyPi, "algoliasearch"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@algolia/")],
        url_hosts: &[".algolia.net", ".algolianet.com"],
    },
    VendorRule {
        slug: "discord",
        name: "Discord",
        packages: &[
            (Ecosystem::Npm, "discord.js"),
            (Ecosystem::PyPi, "discord.py"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@discordjs/")],
        url_hosts: &["discord.com/api"],
    },
    VendorRule {
        slug: "notion",
        name: "Notion",
        packages: &[
            (Ecosystem::Npm, "@notionhq/client"),
            (Ecosystem::PyPi, "notion-client"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@notionhq/")],
        url_hosts: &["api.notion.com"],
    },
    VendorRule {
        slug: "authjs",
        name: "Auth.js",
        packages: &[
            (Ecosystem::Npm, "next-auth"),
            (Ecosystem::Npm, "@auth/core"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@auth/")],
        url_hosts: &[],
    },
    VendorRule {
        slug: "better-auth",
        name: "Better Auth",
        packages: &[(Ecosystem::Npm, "better-auth")],
        package_prefixes: &[(Ecosystem::Npm, "@better-auth/")],
        url_hosts: &[],
    },
    VendorRule {
        slug: "uvicorn",
        name: "Uvicorn",
        packages: &[(Ecosystem::PyPi, "uvicorn")],
        package_prefixes: &[],
        url_hosts: &[],
    },
    VendorRule {
        slug: "paypal",
        name: "PayPal",
        packages: &[
            (Ecosystem::Npm, "@paypal/checkout-server-sdk"),
            (Ecosystem::Npm, "@paypal/paypal-server-sdk"),
            (Ecosystem::Npm, "@paypal/react-paypal-js"),
            (Ecosystem::PyPi, "paypal-server-sdk"),
            (Ecosystem::PyPi, "paypalrestsdk"),
        ],
        package_prefixes: &[(Ecosystem::Npm, "@paypal/")],
        url_hosts: &[
            "api-m.paypal.com",
            "api-m.sandbox.paypal.com",
            "api.paypal.com",
        ],
    },
];

const MAX_SITES_PER_VENDOR: usize = 24;

#[derive(Default)]
struct VendorHit {
    name: &'static str,
    has_package: bool,
    evidence: BTreeSet<String>,
    sites: BTreeSet<VendorCallSite>,
    mentions: usize,
    source_paths: BTreeSet<String>,
}

/// Streaming accumulator for external API vendor detection so large
/// repositories can scan every source file without retaining source text in RAM.
#[derive(Default)]
pub(crate) struct VendorScanner {
    hits: BTreeMap<&'static str, VendorHit>,
}

impl VendorScanner {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn merge(&mut self, other: Self) {
        for (slug, hit) in other.hits {
            let entry = self.hits.entry(slug).or_insert_with(|| VendorHit {
                name: hit.name,
                ..VendorHit::default()
            });
            entry.has_package |= hit.has_package;
            entry.mentions += hit.mentions;
            for ev in hit.evidence {
                if entry.evidence.len() >= EVIDENCE_CAP {
                    break;
                }
                entry.evidence.insert(ev);
            }
            for site in hit.sites {
                if entry.sites.len() >= MAX_SITES_PER_VENDOR {
                    break;
                }
                entry.sites.insert(site);
            }
            entry.source_paths.extend(hit.source_paths);
        }
    }

    fn entry(&mut self, rule: &VendorRule) -> &mut VendorHit {
        self.hits.entry(rule.slug).or_insert_with(|| VendorHit {
            name: rule.name,
            ..VendorHit::default()
        })
    }

    fn record(&mut self, rule: &VendorRule, from_pkg: bool, ev: String) {
        let entry = self.entry(rule);
        if from_pkg {
            entry.has_package = true;
        }
        if entry.evidence.len() < EVIDENCE_CAP {
            entry.evidence.insert(ev);
        }
    }

    fn record_source_mention(
        &mut self,
        rule: &VendorRule,
        path: &str,
        symbol: &str,
        seen_in_file: &mut BTreeSet<(&'static str, String)>,
    ) {
        if seen_in_file.insert((rule.slug, symbol.to_owned())) {
            let entry = self.entry(rule);
            entry.mentions += 1;
            if !entry.source_paths.contains(path) {
                entry.source_paths.insert(path.to_owned());
            }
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
        let entry = self.entry(rule);
        if entry.sites.len() < MAX_SITES_PER_VENDOR {
            entry.sites.insert(VendorCallSite {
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
        let mut candidate_hosts: Vec<(&VendorRule, &str)> = Vec::new();
        for rule in RULES {
            for host in rule.url_hosts {
                if lower.contains(host) {
                    candidate_hosts.push((rule, host));
                }
            }
        }
        // Only scan line-by-line when we hit a candidate host or an
        // import/require/use line, keeping the non-matching fast path O(n).
        let has_import_kw = lower.contains("import")
            || lower.contains("require(")
            || lower.contains("require ")
            || lower.contains("use ")
            || lower.contains("from ")
            || lower.contains("from\"")
            || lower.contains("from'");
        if candidate_hosts.is_empty() && !has_import_kw {
            return;
        }

        let is_rust = std::path::Path::new(path)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("rs"));
        let is_go = std::path::Path::new(path)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("go"));
        let mut in_block_comment = false;
        let mut in_go_import_block = false;
        let mut seen_in_file: BTreeSet<(&'static str, String)> = BTreeSet::new();
        let mut stripped_buf = String::new();
        let mut line_lower = String::new();

        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            strip_source_comments_into(raw_line, &mut in_block_comment, is_rust, &mut stripped_buf);
            let trimmed = stripped_buf.trim();
            if trimmed.is_empty() {
                continue;
            }
            line_lower.clear();
            line_lower.push_str(trimmed);
            line_lower.make_ascii_lowercase();

            if is_go {
                if in_go_import_block {
                    if line_lower == ")" || line_lower.starts_with(')') {
                        in_go_import_block = false;
                        continue;
                    }
                } else if (line_lower.starts_with("import (") || line_lower.starts_with("import("))
                    && !line_lower.contains(')')
                {
                    in_go_import_block = true;
                    continue;
                }
            }

            for &(rule, host) in &candidate_hosts {
                if line_lower.contains(host) {
                    self.record(rule, false, format!("{host} ({path})"));
                    self.record_source_mention(rule, path, host, &mut seen_in_file);
                    self.record_site(rule, path, line_no, host, "api_host");
                }
            }

            let check_import = has_import_kw && (in_go_import_block || is_import_line(&line_lower));
            if check_import {
                let quoted = import_module_specifiers(&line_lower, is_go, in_go_import_block);
                for rule in RULES {
                    if let Some(pkg) = matched_import_package(rule, &line_lower, &quoted) {
                        self.record(rule, false, format!("{pkg} ({path})"));
                        self.record_source_mention(rule, path, &pkg, &mut seen_in_file);
                        self.record_site(rule, path, line_no, &pkg, "sdk_import");
                    }
                }
            }

            if is_go && in_go_import_block && line_lower.ends_with(')') {
                in_go_import_block = false;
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
            .map(|(slug, hit)| DetectedVendor {
                vendor: slug.to_owned(),
                name: hit.name.to_owned(),
                confidence: if hit.has_package { "high" } else { "medium" }.to_owned(),
                evidence: hit.evidence.into_iter().collect(),
                sites: hit.sites.into_iter().collect(),
                mentions: hit.mentions,
                source_files: hit.source_paths.len(),
            })
            .collect()
    }
}

fn next_char_end(s: &str, idx: usize) -> usize {
    idx + s[idx..].chars().next().map_or(1, char::len_utf8)
}

fn skip_rust_char_literal(line: &str, start: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    if bytes.get(start) != Some(&b'\'') {
        return None;
    }
    let next = *bytes.get(start + 1)?;
    if next == b'\\' {
        let mut i = start + 2;
        if i < bytes.len() {
            i = next_char_end(line, i);
        }
        while i < bytes.len() && bytes[i] != b'\'' && bytes[i] != b'\n' {
            i = next_char_end(line, i);
        }
        return (bytes.get(i) == Some(&b'\'')).then_some(i + 1);
    }
    let ch = line[start + 1..].chars().next()?;
    let close_idx = start + 1 + ch.len_utf8();
    (bytes.get(close_idx) == Some(&b'\'')).then_some(close_idx + 1)
}

/// Strip single-line (`//`, `#`) and block (`/* ... */`) comments from a
/// single source line into `out`, reusing its heap allocation across lines,
/// while preserving `https://` and `#` inside string literals, Rust lifetimes,
/// and Rust `#[...]` / `#![...]` attributes.
fn strip_source_comments_into(
    raw_line: &str,
    in_block_comment: &mut bool,
    is_rust: bool,
    out: &mut String,
) {
    out.clear();
    let bytes = raw_line.as_bytes();
    out.reserve(bytes.len().saturating_sub(out.capacity()));

    if !*in_block_comment {
        let trimmed = raw_line.trim_start();
        if trimmed == "*" || trimmed.starts_with("* ") || trimmed.starts_with("*\t") {
            return;
        }
    }

    let mut i = 0usize;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        if *in_block_comment {
            if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(q) = in_quote {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                let next_end = next_char_end(raw_line, i + 1);
                out.push_str(&raw_line[i..next_end]);
                i = next_end;
                continue;
            }
            let next_end = next_char_end(raw_line, i);
            out.push_str(&raw_line[i..next_end]);
            if bytes[i] == q {
                in_quote = None;
            }
            i = next_end;
            continue;
        }

        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            *in_block_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            break;
        }
        if b == b'#' {
            let at_line_start = bytes[..i].iter().all(u8::is_ascii_whitespace);
            let preceded_by_ws = i > 0 && bytes[i - 1].is_ascii_whitespace();
            let is_rust_attr = is_rust
                && (bytes.get(i + 1) == Some(&b'[') || bytes.get(i + 1..i + 3) == Some(b"!["));
            if !is_rust_attr && (at_line_start || preceded_by_ws) {
                break;
            }
        }
        if b == b'"' || (!is_rust && (b == b'\'' || b == b'`')) {
            in_quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        if is_rust
            && b == b'\''
            && let Some(after) = skip_rust_char_literal(raw_line, i)
        {
            out.push_str(&raw_line[i..after]);
            i = after;
            continue;
        }
        let next_end = next_char_end(raw_line, i);
        out.push_str(&raw_line[i..next_end]);
        i = next_end;
    }
}

const fn is_quoted_import_ecosystem(eco: Ecosystem) -> bool {
    matches!(
        eco,
        Ecosystem::Npm | Ecosystem::Go | Ecosystem::RubyGems | Ecosystem::Packagist
    )
}

const fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$'
}

fn skip_quoted_literal(line: &str, start: usize) -> usize {
    let bytes = line.as_bytes();
    let quote = bytes[start];
    let mut idx = start + 1;
    while idx < bytes.len() {
        if bytes[idx] == b'\\' && idx + 1 < bytes.len() {
            idx = next_char_end(line, idx + 1);
            continue;
        }
        if bytes[idx] == quote {
            return idx + 1;
        }
        idx = next_char_end(line, idx);
    }
    bytes.len()
}

fn parse_quoted_at(line: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = line.as_bytes();
    let quote = *bytes.get(start)?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let content_start = start + 1;
    let mut idx = content_start;
    while idx < bytes.len() {
        if bytes[idx] == b'\\' && idx + 1 < bytes.len() {
            idx = next_char_end(line, idx + 1);
            continue;
        }
        if bytes[idx] == quote {
            return Some((&line[content_start..idx], idx + 1));
        }
        idx = next_char_end(line, idx);
    }
    None
}

fn skip_hws(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t') {
        idx += 1;
    }
    idx
}

fn parse_call_module_spec(line: &str, after_kw: usize, allow_comma: bool) -> Option<(&str, usize)> {
    let bytes = line.as_bytes();
    let open = skip_hws(bytes, after_kw);
    if bytes.get(open) != Some(&b'(') {
        return None;
    }
    let arg_start = skip_hws(bytes, open + 1);
    let (spec, after_quote) = parse_quoted_at(line, arg_start)?;
    let close = skip_hws(bytes, after_quote);
    let closed =
        bytes.get(close) == Some(&b')') || (allow_comma && bytes.get(close) == Some(&b','));
    closed.then_some((spec, close + 1))
}

fn parse_go_import_spec(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    if let Some((spec, _)) = parse_quoted_at(trimmed, 0) {
        return Some(spec);
    }
    let rest = if let Some(after) = trimmed.strip_prefix('.') {
        after
    } else {
        let (ident, after) = extract_leading_ident(trimmed);
        if ident.is_empty() {
            return None;
        }
        after
    };
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    parse_quoted_at(rest.trim_start(), 0).map(|(spec, _)| spec)
}

fn is_keyword_at(line: &str, idx: usize, kw: &str) -> bool {
    let bytes = line.as_bytes();
    let prev_ok = idx == 0 || (!is_ident_byte(bytes[idx - 1]) && bytes[idx - 1] != b'.');
    prev_ok
        && line[idx..].starts_with(kw)
        && bytes
            .get(idx + kw.len())
            .is_none_or(|next| !is_ident_byte(*next))
}

fn try_extract_specifier(
    line: &str,
    idx: usize,
    at_stmt_start: bool,
    is_go: bool,
) -> Option<(&str, usize)> {
    let bytes = line.as_bytes();
    if is_keyword_at(line, idx, "from") {
        let q_start = skip_hws(bytes, idx + 4);
        return parse_quoted_at(line, q_start);
    }
    if is_keyword_at(line, idx, "import") {
        if let Some(found) = parse_call_module_spec(line, idx + 6, true) {
            return Some(found);
        }
        if at_stmt_start {
            let arg_start = skip_hws(bytes, idx + 6);
            if let Some(found) = parse_quoted_at(line, arg_start) {
                return Some(found);
            }
            if is_go
                && arg_start > idx + 6
                && let Some(spec) = parse_go_import_spec(&line[arg_start..])
            {
                return Some((spec, line.len()));
            }
        }
    }
    if is_keyword_at(line, idx, "require") {
        if let Some(found) = parse_call_module_spec(line, idx + 7, false) {
            return Some(found);
        }
        if at_stmt_start {
            let arg_start = skip_hws(bytes, idx + 7);
            if arg_start > idx + 7 {
                return parse_quoted_at(line, arg_start);
            }
        }
    }
    None
}

/// Extract only quoted module-specifier strings from an import/require line
/// (`from "..."`, `import(...)`, `require(...)`, bare `import "..."` / `require "..."`,
/// or Go import block entries), ignoring arbitrary string literals later on the line.
fn import_module_specifiers(line: &str, is_go: bool, in_go_import_block: bool) -> Vec<&str> {
    if in_go_import_block {
        return parse_go_import_spec(line).into_iter().collect();
    }
    let bytes = line.as_bytes();
    let mut specs = Vec::new();
    let mut idx = 0usize;
    let mut at_stmt_start = true;

    while idx < bytes.len() {
        let byte = bytes[idx];
        if matches!(byte, b' ' | b'\t') {
            idx += 1;
            continue;
        }
        if byte == b';' {
            at_stmt_start = true;
            idx += 1;
            continue;
        }
        if matches!(byte, b'"' | b'\'' | b'`') {
            idx = skip_quoted_literal(line, idx);
            at_stmt_start = false;
            continue;
        }
        if let Some((spec, after)) = try_extract_specifier(line, idx, at_stmt_start, is_go) {
            specs.push(spec);
            idx = after;
            at_stmt_start = false;
            continue;
        }
        at_stmt_start = false;
        idx = next_char_end(line, idx);
    }
    specs
}

fn is_import_line(line_lower: &str) -> bool {
    line_lower.starts_with("import ")
        || line_lower.starts_with("import{")
        || line_lower.starts_with("import(")
        || line_lower.starts_with("import\"")
        || line_lower.starts_with("import'")
        || line_lower.starts_with("from ")
        || line_lower.starts_with("use ")
        || line_lower.starts_with("require ")
        || line_lower.contains("require(")
        || line_lower.contains("import(")
        || line_lower.contains(" from '")
        || line_lower.contains(" from \"")
        || line_lower.contains("}from'")
        || line_lower.contains("}from\"")
}

fn extract_leading_ident(s: &str) -> (&str, &str) {
    let end = s
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    (&s[..end], &s[end..])
}

fn matched_import_package(rule: &VendorRule, line_lower: &str, quoted: &[&str]) -> Option<String> {
    // 1. Exact quoted package matches first (`"stripe"`, `'@anthropic-ai/sdk'`),
    //    plus Python (`from stripe import`, `import openai`) and Rust (`use async_stripe::`).
    for &(eco, pkg) in rule.packages {
        let pkg_lower = pkg.to_ascii_lowercase();
        if is_quoted_import_ecosystem(eco)
            && pkg_lower.len() >= 2
            && quoted.iter().any(|q| *q == pkg_lower)
        {
            return Some(pkg.to_owned());
        }
        if pkg_lower.len() >= 4 && matches!(eco, Ecosystem::PyPi | Ecosystem::CratesIo) {
            let ident = pkg_lower.replace('-', "_");
            if line_lower.starts_with(&format!("use {ident}::"))
                || line_lower.starts_with(&format!("use {ident};"))
                || line_lower.starts_with(&format!("from {ident} "))
                || line_lower.starts_with(&format!("from {ident}."))
                || (line_lower.starts_with(&format!("import {ident}"))
                    && line_lower
                        .as_bytes()
                        .get("import ".len() + ident.len())
                        .is_none_or(|b| matches!(b, b' ' | b'.' | b',' | b';')))
            {
                return Some(pkg.to_owned());
            }
        }
    }

    // 2. Package-prefix matches (`@aws-sdk/client-s3`, `@ai-sdk/openai`,
    //    `github.com/stripe/stripe-go/v79`, `use aws_sdk_s3::`), returning
    //    the concrete imported package/module token.
    for &(eco, pref) in rule.package_prefixes {
        let pref_lower = pref.to_ascii_lowercase();
        if is_quoted_import_ecosystem(eco)
            && let Some(matched) = quoted.iter().find(|q| {
                q.strip_prefix(&pref_lower)
                    .is_some_and(|rest| !rest.is_empty())
            })
        {
            return Some((*matched).to_owned());
        }
        if eco == Ecosystem::CratesIo
            && let Some(after) = line_lower.strip_prefix("use ")
        {
            let rust_pref = pref_lower.replace('-', "_");
            let (ident, rest) = extract_leading_ident(after);
            if ident.starts_with(&rust_pref)
                && ident.len() > rust_pref.len()
                && (rest.starts_with("::") || rest.starts_with(';'))
            {
                return Some(ident.replace('_', "-"));
            }
        }
        if eco == Ecosystem::PyPi {
            let py_pref = pref_lower.replace('-', "_");
            for kw in ["from ", "import "] {
                if let Some(after) = line_lower.strip_prefix(kw) {
                    let (ident, rest) = extract_leading_ident(after);
                    if ident.starts_with(&py_pref)
                        && ident.len() > py_pref.len()
                        && rest
                            .as_bytes()
                            .first()
                            .is_none_or(|b| matches!(b, b' ' | b'.' | b',' | b';'))
                    {
                        return Some(ident.replace('_', "-"));
                    }
                }
            }
        }
    }

    // 3. Subpath imports of exact packages (`"stripe/resources"`), requiring
    //    a `/` boundary so `"stripe-mock-server"` never matches `"stripe"`.
    for &(eco, pkg) in rule.packages {
        let pkg_lower = pkg.to_ascii_lowercase();
        if is_quoted_import_ecosystem(eco)
            && pkg_lower.len() >= 2
            && let Some(matched) = quoted.iter().find(|q| {
                q.strip_prefix(&pkg_lower)
                    .is_some_and(|rest| rest.starts_with('/'))
            })
        {
            return Some(if eco == Ecosystem::Go {
                (*matched).to_owned()
            } else {
                pkg.to_owned()
            });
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

    #[test]
    fn commented_out_url_hosts_do_not_link_vendors() {
        let samples = vec![
            (
                "src/notes.ts",
                "// Docs: https://api.stripe.com/v1/charges\n\
                 /*\n\
                  * Reference: https://api.anthropic.com/v1/messages\n\
                  */\n\
                 * standalone doc line https://api.resend.com/emails\n\
                 const x = \"https://example.com\"; // migrated from https://api.twilio.com\n\
                 const live = \"https://api.osv.dev/v1/query\"; // real call\n",
            ),
            (
                "src/worker.py",
                "# docs: https://api.openai.com/v1/chat\n\
                 url = 'https://example.com'  # old: https://api.linear.app/graphql\n",
            ),
        ];
        let found = detect_vendors(&[], &[], &samples);
        let slugs: Vec<&str> = found.iter().map(|v| v.vendor.as_str()).collect();
        assert_eq!(
            slugs,
            vec!["osv"],
            "only non-comment host should match: {found:?}"
        );
        assert_eq!(found[0].sites.len(), 1);
        assert_eq!(found[0].sites[0].line, 7);
    }

    #[test]
    fn import_matching_enforces_boundaries_and_handles_prefixes() {
        let samples = vec![
            (
                "src/false_positives.ts",
                "import mock from \"stripe-mock-server\";\n\
                 import helper from 'stripe-local-helper';\n\
                 import local from \"./stripe\";\n",
            ),
            (
                "src/real_sdks.ts",
                "import Stripe from \"stripe/resources\";\n\
                 import { S3Client } from \"@aws-sdk/client-s3\";\n\
                 import { openai } from \"@ai-sdk/openai\";\n\
                 import { createServerClient } from \"@supabase/ssr\";\n\
                 import { loadStripe } from \"@stripe/stripe-js\";\n\
                 import * as Sentry from \"@sentry/react\";\n\
                 import { clerkMiddleware } from \"@clerk/express\";\n\
                 import { Storage } from \"@google-cloud/storage\";\n",
            ),
            ("src/aws_rust.rs", "use aws_sdk_s3::Client;\n"),
        ];
        let found = detect_vendors(&[], &[], &samples);

        let stripe = found.iter().find(|v| v.vendor == "stripe").expect("stripe");
        assert!(
            stripe.sites.iter().all(|s| s.path == "src/real_sdks.ts"),
            "stripe-mock-server / stripe-local-helper must not match: {:?}",
            stripe.sites
        );
        assert_eq!(stripe.sites.len(), 2, "{:?}", stripe.sites);

        let aws = found.iter().find(|v| v.vendor == "aws").expect("aws");
        assert!(
            aws.sites
                .iter()
                .any(|s| s.path == "src/real_sdks.ts" && s.symbol == "@aws-sdk/client-s3"),
            "{:?}",
            aws.sites
        );
        assert!(
            aws.sites
                .iter()
                .any(|s| s.path == "src/aws_rust.rs" && s.symbol == "aws-sdk-s3"),
            "{:?}",
            aws.sites
        );

        let vercel = found.iter().find(|v| v.vendor == "vercel").expect("vercel");
        assert_eq!(vercel.sites[0].symbol, "@ai-sdk/openai");

        let supabase = found
            .iter()
            .find(|v| v.vendor == "supabase")
            .expect("supabase");
        assert_eq!(supabase.sites[0].symbol, "@supabase/ssr");

        let sentry = found.iter().find(|v| v.vendor == "sentry").expect("sentry");
        assert_eq!(sentry.sites[0].symbol, "@sentry/react");

        let clerk = found.iter().find(|v| v.vendor == "clerk").expect("clerk");
        assert_eq!(clerk.sites[0].symbol, "@clerk/express");

        let google = found.iter().find(|v| v.vendor == "google").expect("google");
        assert_eq!(google.sites[0].symbol, "@google-cloud/storage");
    }

    #[test]
    fn go_multiline_import_block_records_call_sites() {
        let go_src = "\
package billing

import (
\t\"context\"
\t\"github.com/stripe/stripe-go/v79\"
\tcustomer \"github.com/stripe/stripe-go/v79/customer\"
\t// \"github.com/openai/openai-go\"
\t\"github.com/aws/aws-sdk-go-v2/service/s3\"
)

func charge() {}
";
        let found = detect_vendors(&[], &[], &[("billing/charge.go", go_src)]);
        let slugs: Vec<&str> = found.iter().map(|v| v.vendor.as_str()).collect();
        assert!(slugs.contains(&"stripe"), "{slugs:?}");
        assert!(slugs.contains(&"aws"), "{slugs:?}");
        assert!(
            !slugs.contains(&"openai"),
            "commented Go import must not match: {found:?}"
        );

        let stripe = found.iter().find(|v| v.vendor == "stripe").unwrap();
        assert_eq!(stripe.sites.len(), 2, "{:?}", stripe.sites);
        assert_eq!(stripe.sites[0].line, 5);
        assert_eq!(stripe.sites[0].symbol, "github.com/stripe/stripe-go/v79");
        assert_eq!(stripe.sites[1].line, 6);
        assert_eq!(
            stripe.sites[1].symbol,
            "github.com/stripe/stripe-go/v79/customer"
        );

        let aws = found.iter().find(|v| v.vendor == "aws").unwrap();
        assert_eq!(aws.sites.len(), 1);
        assert_eq!(aws.sites[0].line, 8);
        assert_eq!(
            aws.sites[0].symbol,
            "github.com/aws/aws-sdk-go-v2/service/s3"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn bedrock_unifies_under_aws_and_mainstream_packages_detect() {
        let pkgs = vec![
            Package {
                ecosystem: Ecosystem::Npm,
                name: "@aws-sdk/client-bedrock-runtime".into(),
                version: "3.700.0".into(),
                path: "package-lock.json".into(),
            },
            Package {
                ecosystem: Ecosystem::PyPi,
                name: "botocore".into(),
                version: "1.35.0".into(),
                path: "uv.lock".into(),
            },
            Package {
                ecosystem: Ecosystem::Npm,
                name: "firebase-admin".into(),
                version: "13.0.0".into(),
                path: "package-lock.json".into(),
            },
            Package {
                ecosystem: Ecosystem::Npm,
                name: "auth0".into(),
                version: "4.0.0".into(),
                path: "package-lock.json".into(),
            },
            Package {
                ecosystem: Ecosystem::Npm,
                name: "ioredis".into(),
                version: "5.4.0".into(),
                path: "package-lock.json".into(),
            },
            Package {
                ecosystem: Ecosystem::Npm,
                name: "@upstash/redis".into(),
                version: "1.34.0".into(),
                path: "package-lock.json".into(),
            },
            Package {
                ecosystem: Ecosystem::Npm,
                name: "mongoose".into(),
                version: "8.8.0".into(),
                path: "package-lock.json".into(),
            },
            Package {
                ecosystem: Ecosystem::Npm,
                name: "@neondatabase/serverless".into(),
                version: "0.10.0".into(),
                path: "package-lock.json".into(),
            },
            Package {
                ecosystem: Ecosystem::Npm,
                name: "algoliasearch".into(),
                version: "5.0.0".into(),
                path: "package-lock.json".into(),
            },
            Package {
                ecosystem: Ecosystem::Npm,
                name: "discord.js".into(),
                version: "14.16.0".into(),
                path: "package-lock.json".into(),
            },
            Package {
                ecosystem: Ecosystem::Npm,
                name: "@notionhq/client".into(),
                version: "2.2.15".into(),
                path: "package-lock.json".into(),
            },
            Package {
                ecosystem: Ecosystem::Npm,
                name: "next-auth".into(),
                version: "4.24.0".into(),
                path: "package-lock.json".into(),
            },
            Package {
                ecosystem: Ecosystem::Npm,
                name: "better-auth".into(),
                version: "1.0.0".into(),
                path: "package-lock.json".into(),
            },
            Package {
                ecosystem: Ecosystem::PyPi,
                name: "uvicorn".into(),
                version: "0.32.0".into(),
                path: "uv.lock".into(),
            },
            Package {
                ecosystem: Ecosystem::Npm,
                name: "@paypal/paypal-server-sdk".into(),
                version: "1.0.0".into(),
                path: "package-lock.json".into(),
            },
        ];
        let found = detect_vendors(&[], &pkgs, &[]);
        let slugs: BTreeSet<&str> = found.iter().map(|v| v.vendor.as_str()).collect();
        assert!(!slugs.contains("bedrock"), "bedrock should unify under aws");
        for expected in [
            "aws",
            "firebase",
            "auth0",
            "redis",
            "upstash",
            "mongodb",
            "neon",
            "algolia",
            "discord",
            "notion",
            "authjs",
            "better-auth",
            "uvicorn",
            "paypal",
        ] {
            assert!(
                slugs.contains(expected),
                "missing vendor `{expected}` in {slugs:?}"
            );
        }
    }

    #[test]
    fn quoted_import_matching_only_inspects_module_specifiers_and_quoted_ecosystems() {
        let false_positive_samples = vec![
            (
                "src/app.py",
                "import os; mode = \"ai\"\n\
                 from os import path; tag = 'ai'\n",
            ),
            (
                "src/ui.ts",
                "import { t } from 'i18n'; const tag = \"ai\";\n\
                 const msg = \"migrated from 'ai' to local\";\n\
                 obj.import(\"ai\");\n\
                 custom_require(\"ai\");\n\
                 import boto from \"boto3\";\n\
                 import uv from \"uvicorn\";\n\
                 import gh from \"octocrab\";\n\
                 import gcs from \"google-cloud-storage\";\n",
            ),
        ];
        let fp_found = detect_vendors(&[], &[], &false_positive_samples);
        assert!(
            fp_found.is_empty(),
            "arbitrary quoted strings and PyPi/CratesIo names in JS quotes must not match: {fp_found:?}"
        );

        let real_samples = vec![
            (
                "src/chat.ts",
                "import { streamText } from \"ai\";\n\
                 export { generateText } from 'ai';\n\
                 const dyn = await import(\"ai\");\n\
                 const s = require(\"stripe\"); const tag = \"ai\";\n",
            ),
            (
                "src/side_effect.ts",
                "import \"ai\"; const ignored = \"stripe\";\n",
            ),
            ("src/client.rb", "require 'stripe'; mode = \"ai\"\n"),
        ];
        let found = detect_vendors(&[], &[], &real_samples);
        let vercel = found
            .iter()
            .find(|v| v.vendor == "vercel")
            .expect("vercel AI SDK should match real module specifiers");
        let vercel_sites: Vec<(&str, usize, &str)> = vercel
            .sites
            .iter()
            .map(|s| (s.path.as_str(), s.line, s.symbol.as_str()))
            .collect();
        assert_eq!(
            vercel_sites,
            vec![
                ("src/chat.ts", 1, "ai"),
                ("src/chat.ts", 2, "ai"),
                ("src/chat.ts", 3, "ai"),
                ("src/side_effect.ts", 1, "ai"),
            ],
            "only real module specifiers should produce vercel sites: {vercel_sites:?}"
        );

        let stripe = found
            .iter()
            .find(|v| v.vendor == "stripe")
            .expect("stripe should match require(\"stripe\") and Ruby require 'stripe'");
        let stripe_sites: Vec<(&str, usize, &str)> = stripe
            .sites
            .iter()
            .map(|s| (s.path.as_str(), s.line, s.symbol.as_str()))
            .collect();
        assert_eq!(
            stripe_sites,
            vec![("src/chat.ts", 4, "stripe"), ("src/client.rb", 1, "stripe"),],
            "ignored string literals must not produce stripe sites: {stripe_sites:?}"
        );
    }

    #[test]
    fn go_v2_openai_and_anthropic_prefixes_match_packages_and_imports() {
        let pkgs = vec![
            Package {
                ecosystem: Ecosystem::Go,
                name: "github.com/openai/openai-go/v2".into(),
                version: "2.1.0".into(),
                path: "go.sum".into(),
            },
            Package {
                ecosystem: Ecosystem::Go,
                name: "github.com/anthropics/anthropic-sdk-go/v2".into(),
                version: "2.0.0".into(),
                path: "go.sum".into(),
            },
        ];
        let go_src = "\
package ai

import (
\t\"github.com/openai/openai-go/v2\"
\t\"github.com/anthropics/anthropic-sdk-go/v2\"
)
";
        let found = detect_vendors(&[], &pkgs, &[("ai/client.go", go_src)]);
        let openai = found.iter().find(|v| v.vendor == "openai").expect("openai");
        assert_eq!(openai.confidence, "high");
        assert!(
            openai
                .sites
                .iter()
                .any(|s| s.symbol == "github.com/openai/openai-go/v2" && s.line == 4),
            "{:?}",
            openai.sites
        );
        let anthropic = found
            .iter()
            .find(|v| v.vendor == "anthropic")
            .expect("anthropic");
        assert_eq!(anthropic.confidence, "high");
        assert!(
            anthropic
                .sites
                .iter()
                .any(|s| s.symbol == "github.com/anthropics/anthropic-sdk-go/v2" && s.line == 5),
            "{:?}",
            anthropic.sites
        );
    }

    #[test]
    fn counts_source_mentions_and_files_beyond_evidence_cap() {
        let mut scanner = VendorScanner::new();
        for i in 0..20 {
            scanner.scan_source(
                &format!("src/pay{i}.ts"),
                "fetch('https://api.stripe.com/v1')",
            );
        }
        // Two hosts in one file: one source file, two mentions.
        scanner.scan_source(
            "src/checkout.ts",
            "const a = 'https://api.stripe.com'; const b = 'https://checkout.stripe.com';",
        );
        let found = scanner.finish(&[], &[]);
        let stripe = found.iter().find(|v| v.vendor == "stripe").unwrap();
        assert_eq!(stripe.evidence.len(), EVIDENCE_CAP);
        assert_eq!(stripe.mentions, 22);
        assert_eq!(stripe.source_files, 21);
        assert_eq!(stripe.confidence, "medium");
    }

    #[test]
    fn package_only_vendor_has_no_source_mentions() {
        let pkgs = vec![Package {
            ecosystem: Ecosystem::Npm,
            name: "@supabase/supabase-js".into(),
            version: "2.0.0".into(),
            path: "package-lock.json".into(),
        }];
        let found = detect_vendors(&[], &pkgs, &[]);
        let supabase = found.iter().find(|v| v.vendor == "supabase").unwrap();
        assert_eq!(supabase.mentions, 0);
        assert_eq!(supabase.source_files, 0);
        assert_eq!(supabase.confidence, "high");
    }
}
