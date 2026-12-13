//! Cheap byte checks that decide whether a file is worth parsing.

use std::sync::LazyLock;

use memchr::memmem::Finder;

/// Which supported vendors a file mentions.
#[allow(clippy::struct_excessive_bools)] // One flag per vendor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Vendors {
    pub stripe: bool,
    pub shopify: bool,
    pub supabase: bool,
    /// The file makes plain HTTP requests (`fetch`, `axios`, Python
    /// `requests` or `httpx`). Only counts when the scan has a description of
    /// an API called that way ([`crate::OperationIndex::matches_http`]);
    /// callers clear it otherwise.
    pub http: bool,
}

impl Vendors {
    pub const ALL: Self = Self {
        stripe: true,
        shopify: true,
        supabase: true,
        http: true,
    };

    pub const fn any(self) -> bool {
        self.stripe || self.shopify || self.supabase || self.http
    }

    /// Stripe, Shopify or Supabase: a vendor matched through its SDK.
    pub const fn sdk(self) -> bool {
        self.stripe || self.shopify || self.supabase
    }
}

static STRIPE: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"tripe"));
static SHOPIFY: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"hopify"));
static SUPABASE: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"upabase"));
static CREATE_SERVER_CLIENT: LazyLock<Finder<'static>> =
    LazyLock::new(|| Finder::new(b"createServerClient"));
static CREATE_BROWSER_CLIENT: LazyLock<Finder<'static>> =
    LazyLock::new(|| Finder::new(b"createBrowserClient"));
static CREATE_ROUTE_HANDLER_CLIENT: LazyLock<Finder<'static>> =
    LazyLock::new(|| Finder::new(b"createRouteHandlerClient"));
static CREATE_MIDDLEWARE_CLIENT: LazyLock<Finder<'static>> =
    LazyLock::new(|| Finder::new(b"createMiddlewareClient"));
static FETCH: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"fetch"));
static AXIOS: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"axios"));
static REQUESTS: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"requests"));
static HTTPX: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"httpx"));

/// True when `needle` occurs in `bytes` directly after an `s` or `S`, so
/// `stripe`, `Stripe`, `shopify` and `Shopify` all count.
fn mentions(bytes: &[u8], finder: &Finder<'_>) -> bool {
    finder
        .find_iter(bytes)
        .any(|at| at > 0 && matches!(bytes[at - 1], b's' | b'S'))
}

const fn is_js_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$')
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// True when `finder` (length `len`) matches in `bytes` as a standalone
/// identifier token (not adjacent to ASCII letters, digits or `_`), so
/// `import requests` and `httpx.get(...)` match while `num_requests = 5`
/// does not.
fn mentions_word(bytes: &[u8], finder: &Finder<'_>, len: usize) -> bool {
    finder.find_iter(bytes).any(|at| {
        let before_ok = at == 0 || !is_ident_byte(bytes[at - 1]);
        let after = at + len;
        let after_ok = after == bytes.len() || !is_ident_byte(bytes[after]);
        before_ok && after_ok
    })
}

/// True when `bytes` contains a `fetch(...)` call, allowing ASCII whitespace
/// or TypeScript type arguments between `fetch` and `(` (for example
/// `fetch (url)`, `fetch\n(url)`, `fetch<Order>(url)`) while skipping
/// prefixed identifiers such as `prefetch(...)` or `refetch(...)`.
fn mentions_fetch(bytes: &[u8]) -> bool {
    FETCH.find_iter(bytes).any(|at| {
        if at > 0 && is_js_ident_byte(bytes[at - 1]) {
            return false;
        }
        bytes[at + 5..]
            .iter()
            .find(|b| !b.is_ascii_whitespace())
            .is_some_and(|&b| matches!(b, b'(' | b'<'))
    })
}

fn mentions_supabase(bytes: &[u8]) -> bool {
    mentions(bytes, &SUPABASE)
        || mentions_word(bytes, &CREATE_SERVER_CLIENT, b"createServerClient".len())
        || mentions_word(bytes, &CREATE_BROWSER_CLIENT, b"createBrowserClient".len())
        || mentions_word(
            bytes,
            &CREATE_ROUTE_HANDLER_CLIENT,
            b"createRouteHandlerClient".len(),
        )
        || mentions_word(
            bytes,
            &CREATE_MIDDLEWARE_CLIENT,
            b"createMiddlewareClient".len(),
        )
}

/// Vendor markers in a file's bytes. Files with none are never parsed.
pub fn prefilter(bytes: &[u8]) -> Vendors {
    Vendors {
        stripe: mentions(bytes, &STRIPE),
        shopify: mentions(bytes, &SHOPIFY),
        supabase: mentions_supabase(bytes),
        http: mentions_fetch(bytes)
            || AXIOS.find(bytes).is_some()
            || mentions_word(bytes, &REQUESTS, 8)
            || mentions_word(bytes, &HTTPX, 5),
    }
}

/// True for minified or bundled output: a `.min.` or bundle file name, or a
/// file over 2 KiB where at least half of the non-comment lines are longer
/// than 500 bytes. One long line (an embedded image, a key, a data table, or a
/// long guard condition) in an otherwise ordinary file does not count, while a
/// minified bundle preceded by a license banner still does.
pub fn looks_minified(path: &str, bytes: &[u8]) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    if name.contains(".min.") || name.ends_with("-min.js") || name.ends_with(".bundle.js") {
        return true;
    }
    if bytes.len() < 2048 {
        return false;
    }
    let (mut code_lines, mut long) = (0usize, 0usize);
    for line in bytes.split(|b| *b == b'\n') {
        let trimmed = line.trim_ascii_start();
        if trimmed.is_empty() {
            continue;
        }
        // Short banner/comment/source-map lines do not dilute a minified payload.
        if line.len() <= 500
            && (trimmed.starts_with(b"/*")
                || trimmed.starts_with(b"*")
                || trimmed.starts_with(b"//")
                || trimmed.starts_with(b"#"))
        {
            continue;
        }
        code_lines += 1;
        if line.len() > 500 {
            long += 1;
        }
    }
    long > 0 && long * 2 >= code_lines.max(1)
}

/// Directories never scanned, wherever they appear: dependencies, vendored
/// code, build output, virtual environments and coverage reports.
pub const EXCLUDED_DIRS: [&str; 17] = [
    "node_modules",
    "bower_components",
    "vendor",
    "third_party",
    "site-packages",
    "Pods",
    "dist",
    "build",
    "out",
    "target",
    ".next",
    ".turbo",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "coverage",
];

/// Hidden directories that hold application code: Remix and Vite keep
/// server-only and client-only modules in `.server/` and `.client/`.
pub const SOURCE_DOT_DIRS: [&str; 2] = [".server", ".client"];

/// True when a repository-relative path lies inside an
/// [`EXCLUDED_DIRS`] directory (vendored or dependency code).
pub fn is_vendored_path(path: &str) -> bool {
    path.rsplit_once('/').is_some_and(|(dir, _)| {
        dir.split('/')
            .any(|segment| EXCLUDED_DIRS.contains(&segment))
    })
}

/// True for generated code: a vendored path, or an explicit marker in the
/// first five lines: `@generated`, or Go's convention
/// `Code generated ... DO NOT EDIT.` A bare `DO NOT EDIT` elsewhere is not
/// enough; plenty of hand-written files carry one.
pub fn looks_generated(path: &str, bytes: &[u8]) -> bool {
    if is_vendored_path(path) {
        return true;
    }
    bytes.split(|b| *b == b'\n').take(5).any(|line| {
        memchr::memmem::find(line, b"@generated").is_some()
            || memchr::memmem::find(line, b"Code generated ")
                .is_some_and(|at| memchr::memmem::find(&line[at..], b"DO NOT EDIT.").is_some())
    })
}

/// True for test code: `*.test.*`, `*.spec.*`, `test_*.py`, `*_test.py`,
/// `conftest.py`, and anything under `__tests__/` or `__mocks__/`.
pub fn is_test_path(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let (stem, python) = match name.rsplit_once('.') {
        Some((stem, ext)) if ext.eq_ignore_ascii_case("py") => (stem, true),
        _ => (name, false),
    };
    path.split('/')
        .any(|segment| matches!(segment, "__tests__" | "__mocks__"))
        || name.contains(".test.")
        || name.contains(".spec.")
        || (python && (stem.starts_with("test_") || stem.ends_with("_test") || stem == "conftest"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_vendor_markers_in_either_case() {
        assert_eq!(
            prefilter(b"import Stripe from 'stripe'"),
            Vendors {
                stripe: true,
                shopify: false,
                supabase: false,
                http: false,
            }
        );
        assert!(prefilter(b"import { createClient } from '@supabase/supabase-js'").supabase);
        assert!(prefilter(b"const client = createServerClient(url, key, opts)").supabase);
        assert!(prefilter(b"const client = createBrowserClient(url, key)").supabase);
        assert!(prefilter(b"const client = createRouteHandlerClient({ cookies })").supabase);
        assert!(prefilter(b"const client = createMiddlewareClient({ req, res })").supabase);
        assert!(prefilter(b"function query(db: SupabaseClient) {}").supabase);
        assert!(prefilter(b"const x = supabase.from('users')").supabase);
        assert!(!prefilter(b"const upabase = 1;").supabase);
        assert!(
            !prefilter(b"import { createClient } from 'redis'; const c = createClient();").supabase
        );
        assert!(!prefilter(b"import { createClient } from '@sanity/client';").supabase);
        assert!(prefilter(b"await fetch(`${BASE}/orders`)").http);
        assert!(prefilter(b"await fetch (`${BASE}/orders`)").http);
        assert!(prefilter(b"await fetch\n(`${BASE}/orders`)").http);
        assert!(prefilter(b"await window.fetch (`${BASE}/orders`)").http);
        assert!(prefilter(b"await fetch<Order>(`${BASE}/orders`)").http);
        assert!(!prefilter(b"prefetch('/orders'); refetch('/orders');").http);
        assert!(prefilter(b"import axios from 'axios'").http);
        assert!(prefilter(b"import requests\nrequests.get(url)").http);
        assert!(prefilter(b"from requests import Session").http);
        assert!(prefilter(b"import httpx\nhttpx.AsyncClient()").http);
        assert!(prefilter(b"from httpx import Client").http);
        assert!(!prefilter(b"num_requests = 5\nrequests_count = 1\nmyhttpx = 0\n").http);
        assert!(prefilter(b"const s: Stripe = x").stripe);
        assert!(prefilter(b"import '@shopify/shopify-api'").shopify);
        assert!(prefilter(b"import shopify\n").shopify);
        assert!(!prefilter(b"const tripe = 1; // tripe").any());
        assert!(!prefilter(b"tripe at start").any());
        assert!(!prefilter(b"export const add = (a, b) => a + b;").any());
    }

    #[test]
    fn detects_minified_files() {
        assert!(looks_minified("dist/app.min.js", b"x"));
        assert!(looks_minified("vendor/stripe-min.js", b"x"));
        let long_line = vec![b'a'; 5000];
        assert!(looks_minified("src/bundle.js", &long_line));
        let normal = "const a = 1;\n".repeat(400);
        assert!(!looks_minified("src/a.js", normal.as_bytes()));
        let one_long_line = format!(
            "import Stripe from 'stripe';\nconst LOGO = '{}';\n{}",
            "A".repeat(100_000),
            "export const f = () => 1;\n".repeat(50)
        );
        assert!(!looks_minified("src/pay.ts", one_long_line.as_bytes()));
        let bundle = format!("{}\n{}\n", "var a=1;".repeat(400), "var b=2;".repeat(400));
        assert!(looks_minified("public/app.js", bundle.as_bytes()));
        // Minified single-line bundle preceded by a license banner (even > 10 lines) must still be caught.
        let bannered = format!(
            "/* MIT License */\n/* v1.0.0 */\n{}\n",
            "var x=1;".repeat(400)
        );
        assert!(looks_minified(
            "public/vendor-chunk.js",
            bannered.as_bytes()
        ));
        let apache_banner = format!(
            "/*\n{} */\n{}\n//# sourceMappingURL=app.js.map\n",
            " * Licensed under the Apache License, Version 2.0\n".repeat(12),
            "var x=1;".repeat(400)
        );
        assert!(looks_minified("public/vendor.js", apache_banner.as_bytes()));
        // A short hand-written source file with one long expression line must NOT be skipped.
        let short_with_one_long = format!(
            "import Stripe from 'stripe';\nconst s = new Stripe('k');\nexport function f(e: any) {{\n  if ({}) {{\n    return e.data;\n  }}\n}}\n",
            (0..150)
                .map(|i| format!("e.type === 'charge.e{i}'"))
                .collect::<Vec<_>>()
                .join(" || ")
        );
        assert!(!looks_minified(
            "src/webhook.ts",
            short_with_one_long.as_bytes()
        ));
        assert!(is_vendored_path("crate/target/debug/out.js"));
    }

    #[test]
    fn detects_generated_and_test_files() {
        assert!(looks_generated(
            "src/a.ts",
            b"// Code generated by openapi-generator. DO NOT EDIT.\n"
        ));
        assert!(looks_generated(
            "src/a.py",
            b"# -*- coding: utf-8 -*-\n#\n# @generated by sync-schemas\nimport stripe\n"
        ));
        assert!(looks_generated(
            "third_party/stripe/a.py",
            b"import stripe\n"
        ));
        assert!(looks_generated("web/node_modules/x/index.js", b"x"));
        // Names and loose markers are not enough.
        assert!(!looks_generated(
            "web/lib/api.generated.ts",
            b"export const a = 1;\n"
        ));
        assert!(!looks_generated(
            "api/proto/billing_pb2.py",
            b"# Generated by the protocol buffer compiler.  DO NOT EDIT!\n"
        ));
        assert!(!looks_generated(
            "src/a.ts",
            b"// DO NOT EDIT the retry logic below without a review.\nexport {};\n"
        ));
        assert!(!looks_generated(
            "src/a.ts",
            b"\n\n\n\n\n// @generated sections follow\n"
        ));
        assert!(!looks_generated(
            "src/generator.ts",
            b"export const a = 1;\n"
        ));
        assert!(!is_vendored_path("vendor.ts"));
        assert!(!is_vendored_path("src/environment.ts"));
        assert!(is_vendored_path("api/env/lib/x.py"));
        assert!(is_test_path("web/services/billing.test.ts"));
        assert!(is_test_path("src/__tests__/pay.ts"));
        assert!(is_test_path("api/tests/test_orders.py"));
        assert!(is_test_path("api/orders_test.py"));
        assert!(!is_test_path("api/testing/orders.py"));
        assert!(!is_test_path("src/contest.ts"));
    }
}
