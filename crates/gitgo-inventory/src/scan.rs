//! Bounded local repository scanner producing languages, key files, SPDX
//! license summary, manifests, lockfile packages, unread manifests, and
//! detected external API vendors.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};

use crate::ecosystem::{
    Ecosystem, LockPath, LockfileKind, MAX_LOCKFILE_BYTES, Package, basename, is_requirements,
    lockfile_kind, unread_manifest,
};
use crate::lockfile::{dedupe, parse_lockfile_distinct};
use crate::manifest::{DirectDep, ManifestSummary, exact_pinned_version, parse_manifest};
use crate::vendors::{DetectedVendor, VendorScanner};

/// Limits for [`scan_directory`].
#[derive(Debug, Clone, Copy)]
pub struct ScanLimits {
    pub max_files: usize,
    pub max_manifest_bytes: u64,
    pub max_source_sample_bytes: u64,
    pub max_source_samples: usize,
    /// Whether to read source files to count lines and scan for vendor cues.
    pub scan_source_files: bool,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_files: 20_000,
            max_manifest_bytes: 2 * 1024 * 1024,
            max_source_sample_bytes: 64 * 1024,
            max_source_samples: 400,
            scan_source_files: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguageStat {
    pub name: String,
    pub files: usize,
    pub bytes: u64,
    pub lines: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyFile {
    pub path: String,
    pub kind: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LicenseSummary {
    pub files: Vec<String>,
    pub spdx: Option<String>,
    pub name: Option<String>,
    pub confidence: f64,
    pub osi_approved: bool,
    pub category: String,
    pub declared_in: Vec<String>,
}

/// Complete inventory returned by [`scan_directory`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct RepoInventory {
    pub files: usize,
    pub bytes: u64,
    pub languages: Vec<LanguageStat>,
    pub key_files: Vec<KeyFile>,
    pub license: LicenseSummary,
    pub manifests: Vec<ManifestSummary>,
    pub packages: Vec<Package>,
    pub packages_truncated: bool,
    pub unread_manifests: Vec<String>,
    pub vendors: Vec<DetectedVendor>,
    pub errors: Vec<String>,
}

/// Walk `root` honoring `.gitignore` (and skipping `.git`, `target`,
/// `node_modules`, `.next`, `dist`) to build a bounded [`RepoInventory`].
#[allow(
    clippy::too_many_lines,
    reason = "single-pass directory walker collecting languages, manifests, lockfiles, license, and vendor cues"
)]
pub fn scan_directory(root: &Path, limits: ScanLimits) -> RepoInventory {
    let mut inv = RepoInventory {
        license: LicenseSummary {
            category: "unknown".to_owned(),
            ..LicenseSummary::default()
        },
        ..RepoInventory::default()
    };

    let mut lang_map: BTreeMap<&'static str, (usize, u64, usize)> = BTreeMap::new();
    let mut all_packages: Vec<Package> = Vec::new();
    let mut covered_lockfile_dirs: BTreeSet<(String, Ecosystem)> = BTreeSet::new();
    let mut vendor_scanner = VendorScanner::new();
    let mut unread: BTreeSet<String> = BTreeSet::new();
    let mut source_samples = 0usize;
    // Track priority of detected license so root LICENSE / root manifest always
    // beats nested subdirectory licenses regardless of filesystem walk order:
    // 0 = none, 1 = nested manifest, 2 = nested LICENSE, 3 = root manifest, 4 = root LICENSE.
    let mut license_rank: u8 = 0;

    let walker = WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .sort_by_file_name(std::ffi::OsStr::cmp)
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                ".git"
                    | "target"
                    | "node_modules"
                    | ".next"
                    | "dist"
                    | ".venv"
                    | "venv"
                    | "__pycache__"
            )
        })
        .build();

    for entry in walker.flatten() {
        if inv.files >= limits.max_files {
            break;
        }
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() || ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let Ok(rel_path) = path.strip_prefix(root) else {
            continue;
        };
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let len = meta.len();
        inv.files += 1;
        inv.bytes = inv.bytes.saturating_add(len);

        // Key files
        if let Some(kind) = classify_key_file(&rel) {
            inv.key_files.push(KeyFile {
                path: rel.clone(),
                kind: kind.to_owned(),
            });
            if kind == "license"
                && len <= 256 * 1024
                && let Ok(text) = read_text_file(path)
            {
                inv.license.files.push(rel.clone());
                let rank = if rel.contains('/') { 2 } else { 4 };
                if rank > license_rank && detect_license(&text, &mut inv.license) {
                    license_rank = rank;
                }
            }
        }

        // Language stats + streaming vendor host scan
        if let Some(lang) = detect_language(&rel) {
            let entry = lang_map.entry(lang).or_insert((0, 0, 0));
            entry.0 += 1;
            entry.1 = entry.1.saturating_add(len);
            if limits.scan_source_files
                && source_samples < limits.max_source_samples
                && len <= limits.max_source_sample_bytes
                && let Ok(text) = read_text_file(path)
            {
                source_samples += 1;
                entry.2 = entry.2.saturating_add(text.lines().count());
                if !is_non_prod(&rel) {
                    let prod = strip_rust_cfg_test(&rel, &text);
                    vendor_scanner.scan_source(&rel, &prod);
                }
            }
        }

        // Manifests
        let mut pushed_manifest = false;
        let mut cached_text: Option<String> = None;
        let lock_kind = lockfile_kind(&rel);
        if len <= limits.max_manifest_bytes
            && (matches!(
                basename(&rel),
                "Cargo.toml"
                    | "package.json"
                    | "pyproject.toml"
                    | "go.mod"
                    | "composer.json"
                    | "Gemfile"
            ) || is_requirements(&rel))
            && let Ok(text) = read_text_file(path)
        {
            if let Some(m) = parse_manifest(&rel, &text) {
                let rank = if rel.contains('/') { 1 } else { 3 };
                if rank > license_rank && detect_declared_license(&rel, &text, &mut inv.license) {
                    license_rank = rank;
                }
                inv.manifests.push(m);
                pushed_manifest = true;
            }
            if lock_kind.is_some() {
                cached_text = Some(text);
            }
        }

        // Lockfiles
        if let Some(kind) = lock_kind {
            if len > MAX_LOCKFILE_BYTES as u64 {
                inv.errors.push(format!(
                    "{rel}: skipped lockfile larger than {MAX_LOCKFILE_BYTES} bytes"
                ));
            } else {
                let read_res = match cached_text {
                    Some(text) => Ok(text),
                    None => read_text_file(path),
                };
                match read_res {
                    Ok(text) => match parse_lockfile_distinct(&rel, &text) {
                        Ok((pkgs, trunc)) => {
                            if trunc {
                                inv.packages_truncated = true;
                            }
                            if !pkgs.is_empty() || !matches!(kind, LockfileKind::Requirements) {
                                covered_lockfile_dirs
                                    .insert((parent_dir(&rel).to_owned(), kind.ecosystem()));
                            }
                            if !pushed_manifest {
                                let deps = pkgs
                                    .iter()
                                    .take(500)
                                    .map(|p| DirectDep {
                                        name: p.name.clone(),
                                        version: Some(p.version.clone()),
                                        requirement: None,
                                        direct: false,
                                        dev: false,
                                    })
                                    .collect();
                                inv.manifests.push(ManifestSummary {
                                    path: rel.clone(),
                                    ecosystem: kind.ecosystem(),
                                    lockfile: true,
                                    dependencies: deps,
                                });
                            }
                            all_packages.extend(pkgs);
                        }
                        Err(e) => inv.errors.push(format!("{rel}: {e}")),
                    },
                    Err(e) => inv.errors.push(format!("{rel}: {e}")),
                }
            }
        } else if unread_manifest(&rel) {
            unread.insert(rel);
        }
    }

    // Capture exact `==` (or bare Poetry exact) pins declared in `pyproject.toml`
    // when no PyPI lockfile already covers that directory.
    for m in &inv.manifests {
        if m.lockfile || basename(&m.path) != "pyproject.toml" {
            continue;
        }
        if covered_lockfile_dirs.contains(&(parent_dir(&m.path).to_owned(), m.ecosystem)) {
            continue;
        }
        let lock_path = LockPath::from(m.path.as_str());
        for dep in &m.dependencies {
            if let Some(version) = dep.requirement.as_deref().and_then(exact_pinned_version) {
                all_packages.push(Package {
                    ecosystem: m.ecosystem,
                    name: dep.name.clone(),
                    version,
                    path: lock_path.clone(),
                });
            }
        }
    }

    let (deduped, trunc) = dedupe(all_packages);
    inv.packages = deduped;
    inv.packages_truncated |= trunc;
    inv.unread_manifests = unread.into_iter().collect();

    let mut languages: Vec<LanguageStat> = lang_map
        .into_iter()
        .map(|(name, (files, bytes, lines))| LanguageStat {
            name: name.to_owned(),
            files,
            bytes,
            lines,
        })
        .collect();
    languages.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
    inv.languages = languages;

    inv.vendors = vendor_scanner.finish(&inv.manifests, &inv.packages);

    inv
}

fn classify_key_file(rel: &str) -> Option<&'static str> {
    let base = basename(rel);
    let lower = base.to_ascii_lowercase();
    let ext_in = |exts: &[&str]| {
        std::path::Path::new(&lower)
            .extension()
            .is_some_and(|e| exts.iter().any(|want| e.eq_ignore_ascii_case(want)))
    };
    if lower.starts_with("readme") {
        return Some("readme");
    }
    if lower == "license"
        || lower == "licence"
        || ((lower.starts_with("license.") || lower.starts_with("licence."))
            && ext_in(&[
                "txt", "md", "markdown", "rst", "adoc", "html", "pdf", "mit", "apache", "bsd",
                "gpl",
            ]))
    {
        return Some("license");
    }
    if lower == "security.md" {
        return Some("security");
    }
    if lower == "contributing.md" {
        return Some("contributing");
    }
    if lower == "code_of_conduct.md" {
        return Some("code_of_conduct");
    }
    if lower == "codeowners" {
        return Some("code_owners");
    }
    if rel.starts_with(".github/workflows/") && ext_in(&["yml", "yaml"]) {
        return Some("ci");
    }
    if matches!(base, "Dockerfile" | "Containerfile") || lower.starts_with("docker-compose.") {
        return Some("container");
    }
    if matches!(
        base,
        "Cargo.toml" | "package.json" | "pyproject.toml" | "go.mod" | "Gemfile" | "composer.json"
    ) {
        return Some("manifest");
    }
    if lockfile_kind(rel).is_some() {
        return Some("lockfile");
    }
    if lower.contains("openapi") || lower.contains("swagger") || ext_in(&["graphql", "gql"]) {
        return Some("api_spec");
    }
    None
}

fn detect_language(rel: &str) -> Option<&'static str> {
    let ext = std::path::Path::new(rel)
        .extension()
        .and_then(|e| e.to_str())?
        .to_ascii_lowercase();
    Some(match ext.as_str() {
        "rs" => "Rust",
        "ts" | "tsx" | "mts" | "cts" => "TypeScript",
        "js" | "jsx" | "mjs" | "cjs" => "JavaScript",
        "py" | "pyi" => "Python",
        "go" => "Go",
        "rb" => "Ruby",
        "php" => "PHP",
        "java" => "Java",
        "kt" | "kts" => "Kotlin",
        "cs" => "C#",
        "c" | "h" => "C",
        "cc" | "cpp" | "cxx" | "hpp" => "C++",
        "swift" => "Swift",
        "sql" => "SQL",
        "sh" | "bash" | "zsh" => "Shell",
        "css" | "scss" => "CSS",
        "html" | "htm" => "HTML",
        _ => return None,
    })
}

fn is_non_prod(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.contains("/tests/")
        || lower.starts_with("tests/")
        || lower.contains("/test/")
        || lower.starts_with("test/")
        || lower.contains("/fixtures/")
        || lower.contains("/examples/")
        || lower.contains(".test.")
        || lower.contains(".spec.")
        || lower.ends_with("_test.rs")
        || lower.ends_with("_tests.rs")
        || lower.ends_with("/tests.rs")
        || lower == "tests.rs"
        || lower.ends_with("_test.go")
        || lower == "src/vendors.rs"
        || lower.ends_with("/gitgo-inventory/src/vendors.rs")
}

/// Drop `#[cfg(test)]` items from Rust source before scanning for vendor URL cues.
fn strip_rust_cfg_test<'a>(rel: &str, content: &'a str) -> Cow<'a, str> {
    if !Path::new(rel)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("rs"))
        || !content.contains("cfg(test)")
    {
        return Cow::Borrowed(content);
    }
    let mut out = String::with_capacity(content.len());
    let mut in_test_item = false;
    let mut awaiting_body = false;
    let mut brace_depth: usize = 0;
    let mut raw_str_hashes: Option<usize> = None;
    for line in content.split_inclusive('\n') {
        let mut segment = line;
        if !in_test_item && !awaiting_body && raw_str_hashes.is_none() {
            let trimmed = line.trim_start();
            if let Some(after) = strip_cfg_test_attr(trimmed) {
                awaiting_body = true;
                segment = after;
            }
        }
        if awaiting_body {
            // Strip any chained attributes on the same line (e.g. `#[cfg(test)] #[allow(...)] mod tests;`).
            let mut rest = segment.trim_start();
            while let Some(after_attr) = strip_leading_attr(rest) {
                rest = after_attr.trim_start();
            }
            let code = strip_line_comment(rest).trim();
            if code.is_empty() {
                continue;
            }
            let (opens, closes) = brace_deltas(rest, &mut raw_str_hashes);
            if opens > 0 {
                awaiting_body = false;
                if opens > closes {
                    in_test_item = true;
                    brace_depth = opens - closes;
                }
                continue;
            }
            if code.ends_with(';') {
                awaiting_body = false;
                continue;
            }
            continue;
        }
        if in_test_item {
            let (opens, closes) = brace_deltas(segment, &mut raw_str_hashes);
            brace_depth = brace_depth.saturating_add(opens);
            if closes >= brace_depth {
                brace_depth = 0;
                in_test_item = false;
            } else {
                brace_depth -= closes;
            }
            continue;
        }
        let _ = brace_deltas(segment, &mut raw_str_hashes);
        out.push_str(line);
    }
    Cow::Owned(out)
}

/// If `trimmed` begins with `#[cfg(test)]` (allowing ASCII whitespace inside),
/// returns the slice immediately after the closing `]`.
fn strip_cfg_test_attr(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix("#[")?;
    let end = rest.find(']')?;
    let inside = &rest[..end];
    let compact: String = inside
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    (compact == "cfg(test)").then_some(&rest[end + 1..])
}

/// If `trimmed` begins with a balanced `#[...]` attribute on the current line,
/// returns the slice after its closing `]`.
fn strip_leading_attr(trimmed: &str) -> Option<&str> {
    let bytes = trimmed.as_bytes();
    if bytes.get(..2) != Some(b"#[") {
        return None;
    }
    let mut depth = 0usize;
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'[' => depth += 1,
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&trimmed[i + 1..]);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Strips a trailing `// ...` comment outside quotes/char literals.
fn strip_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if !in_str && b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return &line[..i];
        }
        if !in_str
            && b == b'\''
            && let Some(next_i) = skip_char_literal(line, i)
        {
            i = next_i;
            continue;
        }
        if b == b'"' {
            in_str = !in_str;
            i += 1;
            continue;
        }
        if in_str && b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        i += 1;
    }
    line
}

/// If `line[start..]` begins with a Rust character literal (`'a'`, `'{'`, `'\\'`, `'\''`, `'\u{7b}'`),
/// returns the byte index immediately after the closing `'`. Lifetimes (`'a`, `'static`) return `None`.
fn skip_char_literal(line: &str, start: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    if bytes.get(start) != Some(&b'\'') {
        return None;
    }
    let next = *bytes.get(start + 1)?;
    if next == b'\\' {
        // Escaped char literal: `'\\'`, `'\''`, `'\n'`, `'\x7b'`, `'\u{7b}'`.
        let mut i = start + 2;
        if i < bytes.len() {
            i += 1;
        }
        while i < bytes.len() && bytes[i] != b'\'' && bytes[i] != b'\n' {
            i += 1;
        }
        return (bytes.get(i) == Some(&b'\'')).then_some(i + 1);
    }
    let ch = line[start + 1..].chars().next()?;
    let close_idx = start + 1 + ch.len_utf8();
    (bytes.get(close_idx) == Some(&b'\'')).then_some(close_idx + 1)
}

/// If `bytes[start..]` starts a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`),
/// returns `(opening_quote_after_idx, hash_count)`.
fn raw_string_start(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    // Must not be part of a larger identifier (`foo_r"..."`).
    if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        return None;
    }
    let mut i = start;
    if matches!(bytes.get(i), Some(b'b' | b'c')) {
        i += 1;
    }
    if bytes.get(i) != Some(&b'r') {
        return None;
    }
    i += 1;
    let mut hashes = 0usize;
    while bytes.get(i) == Some(&b'#') {
        hashes += 1;
        i += 1;
    }
    (bytes.get(i) == Some(&b'"')).then_some((i + 1, hashes))
}

fn brace_deltas(line: &str, raw_str_hashes: &mut Option<usize>) -> (usize, usize) {
    let bytes = line.as_bytes();
    let (mut i, mut opens, mut closes) = (0, 0, 0);
    let mut in_str = false;
    while i < bytes.len() {
        if let Some(hashes) = *raw_str_hashes {
            if bytes[i] == b'"'
                && bytes
                    .get(i + 1..i + 1 + hashes)
                    .is_some_and(|s| s.iter().all(|&c| c == b'#'))
            {
                i += 1 + hashes;
                *raw_str_hashes = None;
            } else {
                i += 1;
            }
            continue;
        }
        let b = bytes[i];
        if !in_str && b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            break;
        }
        if !in_str
            && matches!(b, b'r' | b'b' | b'c')
            && let Some((after_open, hashes)) = raw_string_start(bytes, i)
        {
            *raw_str_hashes = Some(hashes);
            i = after_open;
            continue;
        }
        if !in_str && b == b'\'' {
            if let Some(next_i) = skip_char_literal(line, i) {
                i = next_i;
                continue;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = !in_str;
            i += 1;
            continue;
        }
        if in_str {
            i += if b == b'\\' { 2 } else { 1 };
            continue;
        }
        match b {
            b'{' => opens += 1,
            b'}' => closes += 1,
            _ => {}
        }
        i += 1;
    }
    (opens, closes)
}

fn detect_license(text: &str, out: &mut LicenseSummary) -> bool {
    let lower = text.to_ascii_lowercase();
    let found = if lower.contains("apache license") && lower.contains("version 2.0") {
        Some(("Apache-2.0", "Apache License 2.0", true, "permissive"))
    } else if lower.contains("permission is hereby granted, free of charge") {
        Some(("MIT", "MIT License", true, "permissive"))
    } else if lower.contains("gnu general public license") && lower.contains("version 3") {
        Some((
            "GPL-3.0",
            "GNU General Public License v3.0",
            true,
            "copyleft",
        ))
    } else if lower.contains("bsd 3-clause")
        || lower.contains("neither the name of the copyright holder")
    {
        Some(("BSD-3-Clause", "BSD 3-Clause License", true, "permissive"))
    } else if lower.contains("bsd 2-clause")
        || (lower.contains("redistribution and use in source and binary forms")
            && !lower.contains("neither the name"))
    {
        Some(("BSD-2-Clause", "BSD 2-Clause License", true, "permissive"))
    } else if lower.contains("mozilla public license") && lower.contains("2.0") {
        Some((
            "MPL-2.0",
            "Mozilla Public License 2.0",
            true,
            "weak-copyleft",
        ))
    } else {
        None
    };
    if let Some((spdx, name, osi, cat)) = found {
        out.spdx = Some(spdx.to_owned());
        out.name = Some(name.to_owned());
        out.confidence = 0.95;
        out.osi_approved = osi;
        cat.clone_into(&mut out.category);
        return true;
    }
    false
}

fn classify_spdx(lic: &str) -> (bool, &'static str) {
    match lic.trim() {
        "Apache-2.0" | "MIT" | "MIT OR Apache-2.0" | "Apache-2.0 OR MIT" | "MIT/Apache-2.0"
        | "Apache-2.0/MIT" | "BSD-2-Clause" | "BSD-3-Clause" | "ISC" | "Zlib" | "0BSD"
        | "Unlicense" => (true, "permissive"),
        "MPL-2.0" | "LGPL-2.1" | "LGPL-2.1-only" | "LGPL-2.1-or-later" | "LGPL-3.0"
        | "LGPL-3.0-only" | "LGPL-3.0-or-later" => (true, "weak-copyleft"),
        "GPL-2.0" | "GPL-2.0-only" | "GPL-2.0-or-later" | "GPL-3.0" | "GPL-3.0-only"
        | "GPL-3.0-or-later" | "AGPL-3.0" | "AGPL-3.0-only" | "AGPL-3.0-or-later" => {
            (true, "copyleft")
        }
        _ => (false, "custom"),
    }
}

fn detect_declared_license(rel: &str, text: &str, out: &mut LicenseSummary) -> bool {
    let base = basename(rel);
    let lic = if base == "Cargo.toml"
        && let Ok(val) = toml::from_str::<toml::Value>(text)
    {
        val.get("workspace")
            .and_then(|w| w.get("package"))
            .and_then(|p| p.get("license"))
            .or_else(|| val.get("package").and_then(|p| p.get("license")))
            .and_then(toml::Value::as_str)
            .map(str::to_owned)
    } else if base == "package.json"
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(text)
    {
        val.get("license")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    } else {
        None
    };
    let Some(lic) = lic.filter(|s| !s.trim().is_empty()) else {
        return false;
    };
    if !out.declared_in.iter().any(|p| p == rel) {
        out.declared_in.push(rel.to_owned());
    }
    let (osi, cat) = classify_spdx(&lic);
    out.spdx = Some(lic.clone());
    out.name = Some(lic);
    out.confidence = 0.9;
    out.osi_approved = osi;
    cat.clone_into(&mut out.category);
    true
}

fn parent_dir(rel: &str) -> &str {
    rel.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// Read a text file supporting `UTF-8`, `UTF-8` BOM, `UTF-16LE` (BOM or
/// BOM-less), and `UTF-16BE` (BOM or BOM-less), rejecting genuine binary files
/// containing NUL bytes with [`std::io::ErrorKind::InvalidData`].
pub(crate) fn read_text_file(path: &Path) -> std::io::Result<String> {
    let bytes = std::fs::read(path)?;
    decode_text_bytes(&bytes).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid text encoding")
    })
}

fn is_ascii_text_byte(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r')
}

fn detect_utf16_le(bytes: &[u8]) -> Option<bool> {
    if bytes.starts_with(&[0xFF, 0xFE]) && !bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        return Some(true);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return Some(false);
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) || bytes.len() < 4 {
        return None;
    }
    let sample_len = bytes.len().min(4096) & !1;
    let pairs = sample_len / 2;
    let mut le_ascii = 0usize;
    let mut be_ascii = 0usize;
    for pair in bytes[..sample_len].chunks_exact(2) {
        if pair[0] == 0 && pair[1] == 0 {
            return None;
        }
        if pair[1] == 0 && is_ascii_text_byte(pair[0]) {
            le_ascii += 1;
        } else if pair[0] == 0 && is_ascii_text_byte(pair[1]) {
            be_ascii += 1;
        }
    }
    if le_ascii * 100 >= pairs * 85 {
        Some(true)
    } else if be_ascii * 100 >= pairs * 85 {
        Some(false)
    } else {
        None
    }
}

fn decode_text_bytes(bytes: &[u8]) -> Option<String> {
    if let Some(is_le) = detect_utf16_le(bytes) {
        let body = if is_le {
            bytes.strip_prefix(&[0xFF, 0xFE]).unwrap_or(bytes)
        } else {
            bytes.strip_prefix(&[0xFE, 0xFF]).unwrap_or(bytes)
        };
        let chunks = body.chunks_exact(2);
        if !chunks.remainder().is_empty() {
            return None;
        }
        let units = chunks.map(|p| {
            if is_le {
                u16::from_le_bytes([p[0], p[1]])
            } else {
                u16::from_be_bytes([p[0], p[1]])
            }
        });
        let mut out = String::with_capacity(body.len() / 2);
        for ch in char::decode_utf16(units) {
            out.push(ch.ok()?);
        }
        return Some(out);
    }
    if bytes.contains(&0) {
        return None;
    }
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    std::str::from_utf8(body).ok().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::{ScanLimits, scan_directory};

    fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-inv-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn encode_utf16(s: &str, le: bool, bom: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if bom {
            out.extend_from_slice(if le { &[0xFF, 0xFE] } else { &[0xFE, 0xFF] });
        }
        for unit in s.encode_utf16() {
            out.extend_from_slice(&if le {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            });
        }
        out
    }

    #[test]
    fn enforces_max_source_samples_and_scan_source_files_flag() {
        let dir = unique_tmp_dir("scan-limits");
        for i in 0..5 {
            std::fs::write(
                dir.join(format!("f{i}.ts")),
                "const u = 'https://api.stripe.com/v1/charges';\nconst x = 1;\n",
            )
            .unwrap();
        }
        std::fs::write(dir.join("requirements.txt"), "stripe==10.0.0\n").unwrap();

        // Cap source samples to 2: only 2 files' lines (4 lines total) should be counted.
        let capped = scan_directory(
            &dir,
            ScanLimits {
                max_source_samples: 2,
                ..ScanLimits::default()
            },
        );
        let ts = capped
            .languages
            .iter()
            .find(|l| l.name == "TypeScript")
            .expect("ts lang");
        assert_eq!(ts.files, 5);
        assert_eq!(ts.lines, 4);
        assert_eq!(capped.packages.len(), 1);
        assert_eq!(capped.manifests.len(), 1);

        // Disabling source scanning reads 0 lines while still parsing manifests/lockfiles.
        let no_src = scan_directory(
            &dir,
            ScanLimits {
                scan_source_files: false,
                ..ScanLimits::default()
            },
        );
        let ts_no = no_src
            .languages
            .iter()
            .find(|l| l.name == "TypeScript")
            .expect("ts lang");
        assert_eq!(ts_no.files, 5);
        assert_eq!(ts_no.lines, 0);
        assert_eq!(no_src.packages.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_utf16_source_files_and_skips_binary_files() {
        let dir = unique_tmp_dir("utf16-scan");
        let ts_src = "export type Database = {\n  url: 'https://api.stripe.com/v1/charges';\n};\n";
        std::fs::write(dir.join("types_db.ts"), encode_utf16(ts_src, true, true)).unwrap();
        std::fs::write(
            dir.join("be_helper.ts"),
            encode_utf16("export const ok = true;\n", false, true),
        )
        .unwrap();
        let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
        utf8_bom.extend_from_slice(b"export const bom = 1;\n");
        std::fs::write(dir.join("bom.ts"), utf8_bom).unwrap();
        // Genuine binary with NULs should not panic or count lines.
        std::fs::write(
            dir.join("corrupt.ts"),
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
        )
        .unwrap();

        let inv = scan_directory(&dir, ScanLimits::default());
        let ts = inv
            .languages
            .iter()
            .find(|l| l.name == "TypeScript")
            .expect("ts lang");
        assert_eq!(ts.files, 4);
        assert_eq!(ts.lines, 5);
        assert!(inv.vendors.iter().any(|v| v.vendor == "stripe"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn captures_exact_pyproject_pins_when_no_lockfile_covers_dir() {
        let dir = unique_tmp_dir("pyproject-pins");
        std::fs::write(
            dir.join("pyproject.toml"),
            "[project]\nname = \"app\"\ndependencies = [\"stripe==12.0.0\", \"httpx>=0.27.0\"]\n",
        )
        .unwrap();

        let inv = scan_directory(&dir, ScanLimits::default());
        assert_eq!(inv.packages.len(), 1);
        assert_eq!(inv.packages[0].name, "stripe");
        assert_eq!(inv.packages[0].version, "12.0.0");
        assert_eq!(inv.packages[0].path.as_str(), "pyproject.toml");
        assert!(inv.vendors.iter().any(|v| v.vendor == "stripe"));

        // When a PyPI lockfile covers the same directory, pyproject.toml pins must not duplicate it.
        std::fs::write(
            dir.join("uv.lock"),
            "version = 1\n\n[[package]]\nname = \"stripe\"\nversion = \"12.1.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        )
        .unwrap();
        let with_lock = scan_directory(&dir, ScanLimits::default());
        assert_eq!(with_lock.packages.len(), 1);
        assert_eq!(with_lock.packages[0].version, "12.1.0");
        assert_eq!(with_lock.packages[0].path.as_str(), "uv.lock");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::needless_raw_string_hashes)]
    fn strip_rust_cfg_test_preserves_prod_after_mod_use_comments_chars_and_raw_strings() {
        let src = r##"#[cfg(test)]
mod tests; // external test file

#[cfg(test)] use super::helper;
#[cfg(test)] mod inline_tests {
    fn check<'a>(_s: &'a str) {
        let _c1 = '{';
        let _c2 = '"';
        let _c3 = '\\';
        let _raw = r#"{"unbalanced": "https://api.twilio.com/2010-04-01""#;
    }
}

pub const PROD_URL: &str = "https://api.stripe.com/v1/charges";
"##;
        let stripped = super::strip_rust_cfg_test("src/lib.rs", src);
        assert!(
            stripped.contains("https://api.stripe.com/v1/charges"),
            "production code must survive after #[cfg(test)] mod/use/raw-string/char literals: {stripped}"
        );
        assert!(
            !stripped.contains("api.twilio.com"),
            "test-only vendor URL must be stripped: {stripped}"
        );
    }
}
