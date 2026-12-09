//! A cheap, text-only list of the repository modules a file may import.
//!
//! The scan reads every source file but parses only those that matter. A
//! file that never names a vendor still matters when it imports a module
//! that exports an SDK client, so the scan needs every file's imports
//! without parsing it. This scan over-approximates: a string literal that
//! looks like a relative path counts even outside an import, which at worst
//! makes the scan parse one more file.

use std::collections::HashSet;

use gitgo_core::Language;

use super::{js, python};

/// Longest import specifier or Python module name looked at, in bytes. No
/// file path is longer than 4,096 bytes (Linux `PATH_MAX`), so a longer
/// string names no file of the repository.
pub(crate) const MAX_SPECIFIER_BYTES: usize = 4096;

/// Distinct local imports one file may list. A file imports tens of modules;
/// a barrel file that re-exports every module of a large package, a few
/// hundred.
pub(crate) const MAX_FILE_IMPORTS: usize = 4096;

/// Bytes of candidate paths one file may try (see [`import_candidates`]).
/// An ordinary file tries well under 1 MB: 100 `@/` imports 15 directories
/// deep try about 50,000 paths of 60 bytes.
pub(crate) const MAX_CANDIDATE_BYTES: usize = 32 << 20;

/// The repository files one file imports.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct LocalImports<T> {
    /// What `resolve` returned for each import that names a file of the
    /// repository, without repeats, in source order.
    pub(crate) targets: Vec<T>,
    /// The file lists more than [`MAX_FILE_IMPORTS`] imports, or trying them
    /// passed [`MAX_CANDIDATE_BYTES`], or an `@/` import that resolved
    /// nowhere was not tried above [`js::MAX_ALIAS_ASCENT`] directories: the
    /// rest were not resolved.
    pub(crate) capped: bool,
}

/// The repository files `source` imports. `resolve` says which file of the
/// repository a candidate path is, if any; each import resolves to the
/// first of its candidates that is one. Repeated imports are resolved once,
/// and the limits above bound what one file may cost whatever its content.
pub(crate) fn local_imports<T: PartialEq>(
    language: Language,
    file: &str,
    source: &str,
    mut resolve: impl FnMut(&str) -> Option<T>,
) -> LocalImports<T> {
    let mut out = LocalImports {
        targets: Vec::new(),
        capped: false,
    };
    let mut spent = 0usize;
    let mut try_candidates = |candidates: Vec<String>, out: &mut LocalImports<T>| -> bool {
        spent = candidates
            .iter()
            .fold(spent, |sum, c| sum.saturating_add(c.len()));
        if spent > MAX_CANDIDATE_BYTES {
            out.capped = true;
            return false;
        }
        if let Some(target) = candidates.iter().find_map(|c| resolve(c))
            && !out.targets.contains(&target)
        {
            out.targets.push(target);
        }
        true
    };
    match language {
        Language::Python => {
            let (modules, capped) = python_imports(source);
            out.capped |= capped;
            for (module, level) in modules {
                if !try_candidates(python::module_candidates(file, &module, level), &mut out) {
                    break;
                }
            }
        }
        Language::TypeScript | Language::Tsx | Language::JavaScript => {
            let (specs, capped) = js_specifiers(source);
            out.capped |= capped;
            let deep = super::parent_dir(file).split('/').count() > js::MAX_ALIAS_ASCENT;
            for spec in specs {
                let alias = spec.starts_with("@/") || spec.starts_with("~/");
                let before = out.targets.len();
                if !try_candidates(js::module_candidates(file, spec), &mut out) {
                    break;
                }
                if alias && deep && out.targets.len() == before {
                    out.capped = true;
                }
            }
        }
        Language::Other(_) => {}
    }
    out
}

/// Quoted strings that look like a local module specifier: `./x`, `../x`,
/// `.`, `..`, `@/x`, `~/x`, or a scoped package (`@acme/billing`) that may
/// be a workspace package of this repository. Each once, in source order,
/// at most [`MAX_FILE_IMPORTS`] of them (true when there were more).
fn js_specifiers(source: &str) -> (Vec<&str>, bool) {
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut i = 0;
    while i < bytes.len() {
        let Some(offset) = memchr::memchr3(b'\'', b'"', b'`', &bytes[i..]) else {
            break;
        };
        i += offset;
        let quote = bytes[i];
        let start = i + 1;
        let mut end = start;
        loop {
            let Some(rel) = memchr::memchr3(quote, b'\\', b'\n', &bytes[end..]) else {
                end = bytes.len();
                break;
            };
            end += rel;
            if bytes[end] == b'\\' {
                end = (end + 2).min(bytes.len());
            } else {
                break;
            }
        }
        if let Some(text) = source.get(start..end) {
            let local = text.starts_with("./")
                || text.starts_with("../")
                || text == "."
                || text == ".."
                || text.starts_with("@/")
                || text.starts_with("~/")
                || js::workspace_package(text).is_some();
            if local
                && text.len() <= MAX_SPECIFIER_BYTES
                && !text.contains("${")
                && seen.insert(text)
            {
                if out.len() == MAX_FILE_IMPORTS {
                    return (out, true);
                }
                out.push(text);
            }
        }
        // Continue after the closing quote (or the line break that ended an
        // unterminated string).
        i = end + 1;
    }
    (out, false)
}

/// `(module, level)` for every `import a.b`, `from a.b import c` and
/// `from ..a import b`; the names after `from ... import` are also listed as
/// submodules (`from app import billing` may import `app/billing.py`).
/// Each once, in source order, at most [`MAX_FILE_IMPORTS`] of them and
/// [`MAX_CANDIDATE_BYTES`] of names in all (true when there were more).
/// Names longer than [`MAX_SPECIFIER_BYTES`] are left out.
fn python_imports(source: &str) -> (Vec<(String, usize)>, bool) {
    let mut out = Vec::new();
    let mut seen: HashSet<(String, usize)> = HashSet::new();
    let mut bytes = 0usize;
    // False once the file lists more than the limits allow.
    let mut add = |module: String, level: usize, out: &mut Vec<(String, usize)>| {
        if module.len() > MAX_SPECIFIER_BYTES || seen.contains(&(module.clone(), level)) {
            return true;
        }
        bytes = bytes.saturating_add(module.len());
        if out.len() == MAX_FILE_IMPORTS || bytes > MAX_CANDIDATE_BYTES {
            return false;
        }
        seen.insert((module.clone(), level));
        out.push((module, level));
        true
    };
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let mut lines = source.lines();
    while let Some(line) = lines.next() {
        let line = strip_comment(line).trim();
        if let Some(rest) = line.strip_prefix("import ") {
            for part in rest.split(',') {
                if let Some(module) = part.split_whitespace().next()
                    && is_dotted_name(module)
                    && !add(module.to_owned(), 0, &mut out)
                {
                    return (out, true);
                }
            }
        } else if let Some(rest) = line.strip_prefix("from ") {
            let rest = rest.trim_start();
            let level = rest.bytes().take_while(|b| *b == b'.').count();
            let after_dots = &rest[level..];
            let module: String = after_dots
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
                .collect();
            if !module.is_empty() && !is_dotted_name(&module) {
                continue;
            }
            let Some((_, names)) = after_dots.split_once(" import ") else {
                continue;
            };
            let mut names = names.trim().to_owned();
            if names.starts_with('(') && !names.contains(')') {
                for next in lines.by_ref() {
                    let next = strip_comment(next);
                    names.push(' ');
                    names.push_str(next);
                    if next.contains(')') {
                        break;
                    }
                }
            }
            if module.len() > MAX_SPECIFIER_BYTES {
                continue;
            }
            if (level > 0 || !module.is_empty()) && !add(module.clone(), level, &mut out) {
                return (out, true);
            }
            for name in names
                .trim_matches(|c| c == '(' || c == ')' || c == ' ')
                .split(',')
                .filter_map(|n| n.split_whitespace().next())
                .map(|n| n.trim_matches(|c| c == '(' || c == ')'))
                .filter(|n| n.len() <= MAX_SPECIFIER_BYTES && is_dotted_name(n) && *n != "*")
            {
                let submodule = if module.is_empty() {
                    name.to_owned()
                } else {
                    format!("{module}.{name}")
                };
                if !add(submodule, level, &mut out) {
                    return (out, true);
                }
            }
        }
    }
    (out, false)
}

fn strip_comment(line: &str) -> &str {
    line.split_once('#').map_or(line, |(code, _)| code)
}

fn is_dotted_name(text: &str) -> bool {
    !text.is_empty()
        && text.split('.').all(|part| {
            !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !part.starts_with(|c: char| c.is_ascii_digit())
        })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fmt::Write as _;

    use super::*;

    /// Every candidate as its own target: the first candidate of each import.
    fn first_candidates(language: Language, file: &str, src: &str) -> LocalImports<String> {
        local_imports(language, file, src, |c| Some(c.to_owned()))
    }

    #[test]
    fn js_lists_local_specifiers_only() {
        let src = "import Stripe from 'stripe';\n\
                   import { a } from './a';\n\
                   export * from \"../lib\";\n\
                   const b = require('@/lib/b');\n\
                   const c = await import(`~/c`);\n\
                   const d = `./${name}`;\n\
                   const e = 'it\\'s ./not';\n\
                   import { f } from '@acme/billing';\n\
                   const g = '@media';\n\
                   const h = './a';\n";
        assert_eq!(
            js_specifiers(src),
            (
                vec!["./a", "../lib", "@/lib/b", "~/c", "@acme/billing"],
                false
            )
        );
        let found = first_candidates(Language::TypeScript, "web/app/x.ts", src);
        assert!(!found.capped);
        assert_eq!(found.targets.len(), 5);
        assert_eq!(found.targets[0], "web/app/a.ts");
    }

    #[test]
    fn python_lists_modules_and_submodules() {
        let src = "import os, api.payments as payments  # comment\n\
                   from . import client\n\
                   from ..shop import (\n    catalog,\n    session as s,\n)\n\
                   from api.payments.client import get_client\n\
                   def f():\n    from .orders import create\n\
                   import os\n";
        assert_eq!(
            python_imports(src),
            (
                vec![
                    ("os".to_owned(), 0),
                    ("api.payments".to_owned(), 0),
                    (String::new(), 1),
                    ("client".to_owned(), 1),
                    ("shop".to_owned(), 2),
                    ("shop.catalog".to_owned(), 2),
                    ("shop.session".to_owned(), 2),
                    ("api.payments.client".to_owned(), 0),
                    ("api.payments.client.get_client".to_owned(), 0),
                    ("orders".to_owned(), 1),
                    ("orders.create".to_owned(), 1),
                ],
                false
            )
        );
        let files = ["api/payments/client.py", "api/shop/catalog.py"];
        let found = local_imports(Language::Python, "api/payments/webhooks.py", src, |c| {
            files.contains(&c).then(|| c.to_owned())
        });
        assert_eq!(found.targets, files);
        assert!(!found.capped);
    }

    /// An ordinary file resolves each of its imports, relative, `@/` (from
    /// a few directories down) and workspace package, within the limits.
    #[test]
    fn ordinary_files_resolve_every_import() {
        let repo = [
            "web/app/api/refunds/helpers.ts",
            "web/app/lib/format.ts",
            "web/lib/clients/index.ts",
            "packages/billing/src/index.ts",
        ];
        let src = "import { h } from './helpers';\n\
                   import { f } from '../../lib/format';\n\
                   import { billingClient } from '@/lib/clients';\n\
                   import { plan } from '@acme/billing';\n\
                   import Stripe from 'stripe';\n\
                   const again = require('./helpers');\n";
        let found = local_imports(
            Language::TypeScript,
            "web/app/api/refunds/route.ts",
            src,
            |c| repo.contains(&c).then(|| c.to_owned()),
        );
        assert_eq!(found.targets, repo);
        assert!(!found.capped);
    }

    /// The audit's file: 160,000 copies of `'@/x'` 50 directories deep made
    /// (50 + 1) x 33 candidate paths each, 270 million in all. The import is
    /// now tried once, up to [`js::MAX_ALIAS_ASCENT`] directories up, and
    /// the file says that it was not tried further.
    #[test]
    fn repeated_alias_imports_are_tried_once_and_not_far_up() {
        let file = format!("{}x.ts", "d/".repeat(50));
        let src = "'@/x';\n".repeat(160_000);
        let tried = Cell::new(0usize);
        let found = local_imports(Language::TypeScript, &file, &src, |_| {
            tried.set(tried.get() + 1);
            None::<usize>
        });
        let most = (js::MAX_ALIAS_ASCENT + 1) * 3 * 11;
        assert!(tried.get() <= most, "{} candidates tried", tried.get());
        assert!(found.capped);
        assert_eq!(found.targets.len(), 0);
    }

    /// More distinct imports than [`MAX_FILE_IMPORTS`]: the first ones,
    /// the real import among them, still resolve, and the file says the
    /// rest were not tried.
    #[test]
    fn distinct_imports_stop_at_the_file_limit() {
        let mut src = "import { pay } from './real';\n".to_owned();
        for i in 0..5000 {
            let _ = writeln!(src, "'./m{i}';");
        }
        let tried = Cell::new(0usize);
        let found = local_imports(Language::TypeScript, "src/a.ts", &src, |c| {
            tried.set(tried.get() + 1);
            (c == "src/real.ts").then_some(1)
        });
        assert_eq!(found.targets, [1]);
        assert!(found.capped);
        assert!(
            tried.get() <= MAX_FILE_IMPORTS * 11,
            "{} candidates tried",
            tried.get()
        );
    }

    /// W3-A1: `from <500,000 dots> import a0, ..., a1999` in a file two
    /// directories down. Each of its 2,001 imports climbed 500,000
    /// directories, a billion steps, and then was tried at the root. Nothing
    /// above the repository root is a file of it: those imports are now
    /// tried nowhere, and up to the root they still resolve.
    #[test]
    fn relative_imports_above_the_root_are_not_tried() {
        let names = (0..2000).map(|i| format!("a{i}")).collect::<Vec<_>>();
        let src = format!("from {} import {}\n", ".".repeat(500_000), names.join(", "));
        let tried = Cell::new(0usize);
        let started = std::time::Instant::now();
        let found = local_imports(Language::Python, "app/api/x.py", &src, |_| {
            tried.set(tried.get() + 1);
            None::<usize>
        });
        println!(
            "{} candidates tried, {} ms",
            tried.get(),
            started.elapsed().as_millis()
        );
        assert_eq!(tried.get(), 0);
        assert_eq!(found.targets.len(), 0);
        let file = "app/api/x.py";
        assert_eq!(
            python::module_candidates(file, "m", 1),
            ["app/api/m.py", "app/api/m/__init__.py"]
        );
        assert_eq!(
            python::module_candidates(file, "m", 3),
            ["m.py", "m/__init__.py"]
        );
        assert_eq!(python::module_candidates(file, "", 2), ["app/__init__.py"]);
        assert_eq!(python::module_candidates(file, "m", 4).len(), 0);
        assert_eq!(python::module_candidates(file, "", 500_000).len(), 0);
    }

    /// `from <4,000-byte module> import n0, ..., n2999` names 3,000
    /// submodules of 4 KB, each tried at four places: about 48 MB of
    /// candidate paths. Trying stops at [`MAX_CANDIDATE_BYTES`].
    #[test]
    fn python_candidates_stop_at_the_byte_limit() {
        let module = "a".repeat(4000);
        let names = (0..3000).map(|i| format!("n{i}")).collect::<Vec<_>>();
        let src = format!("from {module} import {}\n", names.join(", "));
        let tried = Cell::new(0usize);
        let found = local_imports(Language::Python, "app/x.py", &src, |c| {
            tried.set(tried.get() + c.len());
            None::<usize>
        });
        assert!(found.capped);
        assert!(
            tried.get() <= MAX_CANDIDATE_BYTES,
            "{} bytes tried",
            tried.get()
        );
    }
}
