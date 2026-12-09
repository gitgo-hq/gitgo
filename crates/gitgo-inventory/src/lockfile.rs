//! Hardened polyglot lockfile parsers (15 formats across 7 ecosystems):
//! `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` (v1 & Berry),
//! `pnpm-lock.yaml` (v5, v6, v9), `bun.lock`, `Cargo.lock`, `requirements*.txt`,
//! `poetry.lock`, `uv.lock`, `Pipfile.lock`, `go.sum`, `go.work.sum`,
//! `Gemfile.lock`/`gems.locked`, `composer.lock`, `pom.xml`, and
//! `gradle.lockfile`.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::ecosystem::{LockPath, LockfileKind, MAX_PACKAGES, Package, basename, lockfile_kind};

/// Entries read from one lockfile before deduplication.
pub const MAX_RAW_ENTRIES: usize = 200_000;
/// Nesting read in a v1 `package-lock.json`.
const MAX_V1_DEPTH: usize = 64;

type Pairs = Vec<(String, String)>;

/// The packages `content` (the file at `path`) pins, every entry sharing one
/// [`LockPath`]. Unknown file names, unreadable files and files naming
/// [`MAX_RAW_ENTRIES`] entries or more are errors; entries that are not
/// registry versions (links, workspaces, git sources) are left out.
pub fn parse_lockfile(path: &str, content: &str) -> Result<Vec<Package>, String> {
    let (kind, pairs) = lockfile_pairs(path, content)?;
    let ecosystem = kind.ecosystem();
    let path = LockPath::from(path);
    Ok(pairs
        .into_iter()
        .filter(|(name, version)| valid_name(name) && valid_version(version))
        .map(|(name, version)| Package {
            ecosystem,
            name: ecosystem.normalize(&name),
            version,
            path: path.clone(),
        })
        .collect())
}

/// The distinct packages `content` (the file at `path`) pins, in order, capped
/// at [`MAX_PACKAGES`] (`true` when truncated).
pub fn parse_lockfile_distinct(path: &str, content: &str) -> Result<(Vec<Package>, bool), String> {
    let (kind, pairs) = lockfile_pairs(path, content)?;
    let ecosystem = kind.ecosystem();
    let path = LockPath::from(path);
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut out = Vec::new();
    for (name, version) in pairs {
        if !(valid_name(&name) && valid_version(&version)) {
            continue;
        }
        let key = (ecosystem.normalize(&name), version);
        if seen.contains(&key) {
            continue;
        }
        if out.len() == MAX_PACKAGES {
            return Ok((out, true));
        }
        out.push(Package {
            ecosystem,
            name: key.0.clone(),
            version: key.1.clone(),
            path: path.clone(),
        });
        seen.insert(key);
    }
    Ok((out, false))
}

/// Sorted, without repeats, at most [`MAX_PACKAGES`]; `true` when some were cut.
pub fn dedupe(packages: Vec<Package>) -> (Vec<Package>, bool) {
    let set: BTreeSet<Package> = packages.into_iter().collect();
    let truncated = set.len() > MAX_PACKAGES;
    (set.into_iter().take(MAX_PACKAGES).collect(), truncated)
}

fn lockfile_pairs(path: &str, content: &str) -> Result<(LockfileKind, Pairs), String> {
    let kind = lockfile_kind(path)
        .ok_or_else(|| format!("`{}` is not a lockfile GitGo reads", basename(path)))?;
    let pairs = match kind {
        LockfileKind::PackageLock => package_lock(content)?,
        LockfileKind::Yarn => yarn_lock(content)?,
        LockfileKind::Pnpm => pnpm_lock(content)?,
        LockfileKind::Bun => bun_lock(content)?,
        LockfileKind::Cargo => toml_packages(content, TomlLock::Cargo)?,
        LockfileKind::Poetry => toml_packages(content, TomlLock::Poetry)?,
        LockfileKind::Uv => toml_packages(content, TomlLock::Uv)?,
        LockfileKind::Pipfile => pipfile_lock(content)?,
        LockfileKind::Requirements => requirements(content),
        LockfileKind::GoSum | LockfileKind::GoWorkSum => go_sum(content),
        LockfileKind::Gemfile => gemfile_lock(content),
        LockfileKind::Composer => composer_lock(content)?,
        LockfileKind::PomXml => pom_xml(content),
        LockfileKind::GradleLockfile => gradle_lockfile(content),
    };
    if pairs.len() >= MAX_RAW_ENTRIES {
        return Err(format!(
            "it lists more than {MAX_RAW_ENTRIES} entries, which is more than GitGo reads"
        ));
    }
    Ok((kind, pairs))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 214
        && !name
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '"')
}

fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 128
        && version.starts_with(|c: char| c.is_ascii_digit())
        && !version.chars().any(|c| c.is_whitespace() || c.is_control())
}

// ---- typed JSON reads -------------------------------------------------------

#[derive(Debug, Default)]
enum Scalar<'a> {
    Str(Cow<'a, str>),
    True,
    #[default]
    Other,
}

impl Scalar<'_> {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            Self::True | Self::Other => None,
        }
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for Scalar<'a> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct ScalarVisitor;
        impl<'de> Visitor<'de> for ScalarVisitor {
            type Value = Scalar<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(Scalar::Str(Cow::Borrowed(v)))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Scalar::Str(Cow::Owned(v.to_owned())))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(Scalar::Str(Cow::Owned(v)))
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(if v { Scalar::True } else { Scalar::Other })
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(Scalar::Other)
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(Scalar::Other)
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(Scalar::Other)
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Scalar::Other)
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Scalar::Other)
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                d.deserialize_any(self)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Scalar::Other)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Scalar::Other)
            }
        }
        d.deserialize_any(ScalarVisitor)
    }
}

struct Entries<'a, V>(Vec<(Cow<'a, str>, V)>);

impl<'de: 'a, 'a, V: Deserialize<'de>> Deserialize<'de> for Entries<'a, V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct EntriesVisitor<'a, V>(PhantomData<(Cow<'a, str>, V)>);
        impl<'de: 'a, 'a, V: Deserialize<'de>> Visitor<'de> for EntriesVisitor<'a, V> {
            type Value = Entries<'a, V>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(map.size_hint().unwrap_or(0).min(4096));
                while let Some(key) = map.next_key::<Scalar<'a>>()? {
                    let value = map.next_value::<V>()?;
                    if let Scalar::Str(key) = key {
                        out.push((key, value));
                    }
                }
                Ok(Entries(out))
            }
        }
        d.deserialize_map(EntriesVisitor(PhantomData))
    }
}

#[derive(Deserialize)]
struct NpmPackage<'a> {
    #[serde(borrow, default)]
    name: Scalar<'a>,
    #[serde(borrow, default)]
    version: Scalar<'a>,
    #[serde(borrow, default)]
    link: Scalar<'a>,
}

#[derive(Deserialize)]
struct V1Dep<'a> {
    #[serde(borrow, default)]
    version: Scalar<'a>,
    #[serde(borrow, default)]
    dependencies: Option<Entries<'a, V1Dep<'a>>>,
}

struct NpmLock<'a> {
    packages: Option<Entries<'a, NpmPackage<'a>>>,
    dependencies: Option<Entries<'a, V1Dep<'a>>>,
}

impl<'de: 'a, 'a> Deserialize<'de> for NpmLock<'a> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct LockVisitor<'a>(PhantomData<&'a ()>);
        impl<'de: 'a, 'a> Visitor<'de> for LockVisitor<'a> {
            type Value = NpmLock<'a>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a package-lock.json object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut lock = NpmLock {
                    packages: None,
                    dependencies: None,
                };
                let (mut packages, mut dependencies) = (false, false);
                while let Some(key) = map.next_key::<Scalar<'a>>()? {
                    match key.as_str() {
                        Some("packages") if packages => {
                            return Err(de::Error::duplicate_field("packages"));
                        }
                        Some("dependencies") if dependencies => {
                            return Err(de::Error::duplicate_field("dependencies"));
                        }
                        Some("packages") => {
                            packages = true;
                            lock.packages = map.next_value()?;
                        }
                        Some("dependencies") if lock.packages.is_none() => {
                            dependencies = true;
                            lock.dependencies = map.next_value()?;
                        }
                        Some("dependencies") => {
                            dependencies = true;
                            map.next_value::<IgnoredAny>()?;
                        }
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                if lock.packages.is_some() {
                    lock.dependencies = None;
                }
                Ok(lock)
            }
        }
        d.deserialize_map(LockVisitor(PhantomData))
    }
}

fn package_lock(content: &str) -> Result<Pairs, String> {
    let doc: NpmLock<'_> =
        serde_json::from_str(content).map_err(|e| format!("not a lockfile GitGo can read: {e}"))?;
    let mut out = Vec::new();
    if let Some(Entries(packages)) = doc.packages {
        for (key, entry) in &packages {
            if out.len() >= MAX_RAW_ENTRIES {
                break;
            }
            let Some(idx) = key.rfind("node_modules/") else {
                continue;
            };
            if matches!(entry.link, Scalar::True) {
                continue;
            }
            let from_path = &key[idx + "node_modules/".len()..];
            let name = entry.name.as_str().unwrap_or(from_path);
            if let Some(version) = entry.version.as_str() {
                push_npm(&mut out, name, version);
            }
        }
        return Ok(out);
    }
    if let Some(Entries(deps)) = doc.dependencies {
        v1_walk(&deps, 0, &mut out);
    }
    Ok(out)
}

fn v1_walk(deps: &[(Cow<'_, str>, V1Dep<'_>)], depth: usize, out: &mut Pairs) {
    for (name, entry) in deps {
        if out.len() >= MAX_RAW_ENTRIES {
            return;
        }
        if let Some(version) = entry.version.as_str() {
            push_npm(out, name, version);
        }
        if depth < MAX_V1_DEPTH
            && let Some(Entries(nested)) = &entry.dependencies
        {
            v1_walk(nested, depth + 1, out);
        }
    }
}

/// `bun.lock` (text JSONC with trailing commas): `"packages": { "foo": ["foo@1.2.3", ...], ... }`.
fn bun_lock(content: &str) -> Result<Pairs, String> {
    let cleaned = strip_jsonc_trailing_commas(content);
    let val: serde_json::Value = serde_json::from_str(&cleaned)
        .map_err(|e| format!("not a bun.lock GitGo can read: {e}"))?;
    let mut out = Vec::new();
    if let Some(pkgs) = val.get("packages").and_then(serde_json::Value::as_object) {
        for (_, entry) in pkgs {
            if out.len() >= MAX_RAW_ENTRIES {
                break;
            }
            let Some(spec) = entry
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            if spec.contains("@workspace:") || spec.contains("@link:") || spec.contains("@file:") {
                continue;
            }
            if let Some((name, version)) = split_name_at(spec) {
                push_npm(&mut out, name, version);
            }
        }
    }
    Ok(out)
}

fn strip_jsonc_trailing_commas(input: &str) -> String {
    // Pass 1: strip `//` line comments and `/* ... */` block comments outside strings.
    let bytes = input.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            no_comments.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            no_comments.push(b);
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        no_comments.push(b);
        i += 1;
    }

    // Pass 2: remove trailing commas before `]` or `}` outside strings.
    let mut out = Vec::with_capacity(no_comments.len());
    let mut j = 0usize;
    in_str = false;
    escaped = false;
    while j < no_comments.len() {
        let b = no_comments[j];
        if in_str {
            out.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            j += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push(b);
            j += 1;
            continue;
        }
        if b == b',' {
            let mut k = j + 1;
            while k < no_comments.len() && no_comments[k].is_ascii_whitespace() {
                k += 1;
            }
            if matches!(no_comments.get(k), Some(b']' | b'}')) {
                j += 1;
                continue;
            }
        }
        out.push(b);
        j += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn push_npm(out: &mut Pairs, name: &str, version: &str) {
    if let Some(alias) = version.strip_prefix("npm:") {
        if let Some((real, v)) = split_name_at(alias) {
            out.push((real.to_owned(), v.to_owned()));
        }
        return;
    }
    out.push((name.to_owned(), version.to_owned()));
}

fn split_name_at(spec: &str) -> Option<(&str, &str)> {
    let idx = spec.get(1..)?.find('@')? + 1;
    Some((&spec[..idx], &spec[idx + 1..]))
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches(|c| c == '"' || c == '\'')
}

fn yarn_spec_name(spec: &str) -> Option<String> {
    let spec = unquote(spec);
    let Some((name, range)) = split_name_at(spec) else {
        return (!spec.is_empty()).then(|| spec.to_owned());
    };
    if let Some(target) = range.strip_prefix("npm:")
        && let Some((real, _)) = split_name_at(target)
        && !real.starts_with(|c: char| {
            c.is_ascii_digit() || matches!(c, '^' | '~' | '<' | '>' | '=' | '*')
        })
    {
        return Some(real.to_owned());
    }
    Some(name.to_owned())
}

fn yaml_uncomment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev = ' ';
    for (i, c) in line.char_indices() {
        match quote {
            Some('"') if escaped => escaped = false,
            Some('"') if c == '\\' => escaped = true,
            Some(q) if c == q => quote = None,
            None if c == '#' && matches!(prev, ' ' | '\t') => return &line[..i],
            None if matches!(c, '"' | '\'') && matches!(prev, ' ' | '\t' | '[' | '{' | ',') => {
                quote = Some(c);
            }
            None if c == '\'' && prev == '\'' => quote = Some(c),
            _ => {}
        }
        prev = c;
    }
    line
}

fn yaml_lines(content: &str) -> impl Iterator<Item = Result<(usize, usize, &str), String>> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    content.lines().enumerate().filter_map(|(n, raw)| {
        if raw.contains('\r') {
            return Some(Err(format!(
                "line {}: a carriage return ends no line",
                n + 1
            )));
        }
        let line = yaml_uncomment(raw).trim_end();
        let text = line.trim_start_matches(' ');
        if text.is_empty() {
            None
        } else if text.starts_with('\t') {
            Some(Err(format!(
                "line {}: a tab indents it, which YAML does not read",
                n + 1
            )))
        } else {
            Some(Ok((n + 1, line.len() - text.len(), text)))
        }
    })
}

fn yaml_key(text: &str) -> Result<(Cow<'_, str>, &str), String> {
    let (key, rest): (Cow<'_, str>, &str) = match text.chars().next() {
        Some('\'') => {
            let inner = &text[1..];
            let mut end = 0;
            loop {
                let Some(at) = inner[end..].find('\'') else {
                    return Err("a quoted key is not closed".to_owned());
                };
                end += at;
                if !inner[end + 1..].starts_with('\'') {
                    break;
                }
                end += 2;
            }
            (
                Cow::Owned(inner[..end].replace("''", "'")),
                &inner[end + 1..],
            )
        }
        Some('"') => {
            let inner = &text[1..];
            let end = inner.find('"').ok_or("a quoted key is not closed")?;
            if inner[..end].contains('\\') {
                return Err("a quoted key has an escape, which is not read".to_owned());
            }
            (Cow::Borrowed(&inner[..end]), &inner[end + 1..])
        }
        Some(
            '?' | '&' | '*' | '!' | '|' | '>' | '[' | ']' | '{' | '}' | ',' | '%' | '@' | '`' | '#',
        ) => {
            return Err("a line holds no plain or quoted key".to_owned());
        }
        Some('-') if text.len() == 1 || text[1..].starts_with(' ') => {
            return Err("a line is a list item, not a key".to_owned());
        }
        _ => {
            let end = text
                .match_indices(':')
                .map(|(i, _)| i)
                .find(|&i| text[i + 1..].is_empty() || text[i + 1..].starts_with(' '))
                .ok_or("a line holds no `key:`")?;
            (Cow::Borrowed(text[..end].trim_end()), &text[end..])
        }
    };
    let rest = rest.trim_start();
    match rest.strip_prefix(':') {
        Some(value) if value.is_empty() || value.starts_with(' ') => Ok((key, value.trim())),
        _ => Err("a key is not followed by `:`".to_owned()),
    }
}

fn yarn_field(text: &str) -> Result<(&str, &str), String> {
    let (key, rest) = if let Some(quote @ ('"' | '\'')) = text.chars().next() {
        let quoted = &text[1..];
        let end = quoted.find(quote).ok_or("a quoted key is not closed")?;
        let escaped = if quote == '"' {
            quoted[..end].contains('\\')
        } else {
            quoted[end + 1..].starts_with('\'')
        };
        if escaped {
            return Err("a quoted key has an escape, which is not read".to_owned());
        }
        (&quoted[..end], &quoted[end + 1..])
    } else {
        text.split_at(
            text.find(|c: char| c == ':' || c.is_whitespace())
                .unwrap_or(text.len()),
        )
    };
    let rest = rest.trim_start();
    Ok((key, rest.strip_prefix(':').unwrap_or(rest).trim()))
}

fn yarn_scalar(value: &str) -> Result<&str, String> {
    let quoted = |quote: char| {
        value
            .strip_prefix(quote)
            .and_then(|v| v.strip_suffix(quote))
            .filter(|inner| !inner.contains([quote, '\\']))
    };
    match value.chars().next() {
        Some(quote @ ('"' | '\'')) => {
            quoted(quote).ok_or_else(|| "a quoted value is not closed or has an escape".to_owned())
        }
        Some('&' | '*' | '!' | '|' | '>' | '[' | '{' | '%' | '@' | '`') => Err(
            "a value is an alias, anchor, tag, block or flow value, which is not read".to_owned(),
        ),
        _ => Ok(value),
    }
}

fn yarn_lock(content: &str) -> Result<Pairs, String> {
    #[derive(Default)]
    struct Entry {
        name: Option<String>,
        version: Option<String>,
        resolution: bool,
        skip: bool,
        indent: Option<usize>,
    }
    fn flush(entry: &mut Entry, out: &mut Pairs) {
        let e = std::mem::take(entry);
        if let (Some(name), Some(version), false) = (e.name, e.version, e.skip)
            && version != "0.0.0-use.local"
        {
            out.push((name, version));
        }
    }
    let mut out = Vec::new();
    let mut entry = Entry::default();
    let mut has_header = false;
    for line in yaml_lines(content) {
        let (number, depth, text) = line?;
        if out.len() >= MAX_RAW_ENTRIES {
            break;
        }
        let at = |e: &str| format!("line {number}: {e}");
        if depth == 0 {
            has_header = true;
            flush(&mut entry, &mut out);
            let Some(header) = text.strip_suffix(':') else {
                return Err(at(
                    "an entry's header does not end with `:`, so its fields are not on lines of their own",
                ));
            };
            let header = header.trim_end();
            if header.starts_with(['&', '*', '!', '?', '[', '{', '<', '-']) {
                return Err(at("an entry's header is not a list of package ranges"));
            }
            if unquote(header) == "__metadata" {
                entry.skip = true;
                continue;
            }
            let first = header.split(',').next().unwrap_or(header);
            entry.name = yarn_spec_name(first);
            continue;
        }
        if !has_header {
            return Err(at(
                "a line is indented before the first entry's header, so the entries are not read",
            ));
        }
        let indent = *entry.indent.get_or_insert(depth);
        if depth > indent {
            continue;
        }
        if depth < indent {
            return Err(at("a line is less indented than its entry's fields"));
        }
        let (key, value) = yarn_field(text).map_err(|e| at(&e))?;
        match key {
            "<<" => return Err(at("a merge key in an entry")),
            "version" => {
                if entry.version.is_some() {
                    return Err(at("`version` is set twice"));
                }
                entry.version = Some(yarn_scalar(value).map_err(|e| at(&e))?.to_owned());
            }
            "resolution" => {
                if entry.resolution {
                    return Err(at("`resolution` is set twice"));
                }
                entry.resolution = true;
                let resolution = yarn_scalar(value).map_err(|e| at(&e))?;
                if ["@workspace:", "@link:", "@portal:", "@file:", "@exec:"]
                    .iter()
                    .any(|p| resolution.contains(p))
                {
                    entry.skip = true;
                } else if let Some(idx) = resolution.get(1..).and_then(|r| r.find("@npm:")) {
                    entry.name = Some(resolution[..=idx].to_owned());
                }
            }
            _ => {}
        }
    }
    flush(&mut entry, &mut out);
    Ok(out)
}

fn pnpm_lock(content: &str) -> Result<Pairs, String> {
    let mut out = Vec::new();
    let mut v5 = false;
    let mut rooted = false;
    let mut named = false;
    let mut in_packages = false;
    let mut indent: Option<usize> = None;
    for line in yaml_lines(content) {
        let (number, depth, text) = line?;
        if out.len() >= MAX_RAW_ENTRIES {
            break;
        }
        let at = |e: &str| format!("line {number}: {e}");
        if depth == 0 {
            in_packages = false;
            if text == "---" {
                named = false;
                rooted = false;
                continue;
            }
            if text == "..." {
                rooted = false;
                continue;
            }
            if text.starts_with('%') {
                continue;
            }
            if text.starts_with("--- ") {
                return Err(at("a document starts on its `---` line"));
            }
            if rooted && !in_packages && (text == "-" || text.starts_with("- ")) {
                // Zero-indented YAML sequence item belonging to an earlier top-level mapping key
                // (e.g. `onlyBuiltDependencies:\n- esbuild` in pnpm v9/v10).
                continue;
            }
            rooted = true;
            let (key, value) = yaml_key(text).map_err(|e| at(&e))?;
            if key == "<<" || value.starts_with(['&', '*', '!']) {
                return Err(at(
                    "a top-level key is a merge key, or its value an anchor, alias or tag",
                ));
            }
            match &*key {
                "lockfileVersion" => v5 = unquote(value).starts_with('5'),
                "packages" if named => return Err(at("`packages` is named twice")),
                "packages" if value.is_empty() => {
                    named = true;
                    in_packages = true;
                    indent = None;
                }
                "packages" if value == "{}" => named = true,
                "packages" => return Err(at("`packages` is not a block of entries")),
                _ => {}
            }
            continue;
        }
        if !rooted {
            return Err(at(
                "a line is indented before the document's first top-level key, so its keys are not read",
            ));
        }
        if !in_packages {
            continue;
        }
        let entries = *indent.get_or_insert(depth);
        if depth > entries {
            continue;
        }
        if depth < entries {
            return Err(at(
                "a line under `packages` is less indented than its entries",
            ));
        }
        let key = if let Some(explicit) = text.strip_prefix("? ") {
            Cow::Borrowed(unquote(explicit.trim()))
        } else if text == "?" || text.starts_with(": ") || text == ":" {
            continue;
        } else {
            let (k, _) = yaml_key(text).map_err(|e| at(&e))?;
            k
        };
        if key == "<<" {
            return Err(at("a merge key under `packages`"));
        }
        if let Some(pair) = pnpm_key(&key, v5) {
            out.push(pair);
        }
    }
    Ok(out)
}

fn pnpm_key(key: &str, v5: bool) -> Option<(String, String)> {
    let mut key = key.strip_prefix('/').unwrap_or(key);
    // Strip custom registry host prefixes such as `registry.npmjs.org/foo@1.0.0`
    // or `npm.pkg.github.com/@scope/pkg@1.0.0` (and v5 `registry.npmjs.org/foo/1.0.0`).
    if !key.starts_with('@')
        && let Some((head, tail)) = key.split_once('/')
    {
        let is_registry_prefix = if v5 {
            tail.contains('/')
        } else {
            tail.contains('@')
        };
        if is_registry_prefix && (head.contains('.') || head.contains(':')) {
            key = tail;
        }
    }
    if v5 {
        let parts: Vec<&str> = key.split('/').collect();
        let (name, rest) = match parts.as_slice() {
            [scope, name, rest, ..] if scope.starts_with('@') => (format!("{scope}/{name}"), *rest),
            [name, rest, ..] => ((*name).to_owned(), *rest),
            _ => return None,
        };
        let version = rest.split('_').next().unwrap_or(rest);
        return Some((name, version.to_owned()));
    }
    let key = key.split('(').next().unwrap_or(key);
    let (name, version) = split_name_at(key)?;
    Some((name.to_owned(), version.to_owned()))
}

// ---- TOML lockfiles ---------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum TomlLock {
    Cargo,
    Poetry,
    Uv,
}

#[derive(Clone, Copy)]
enum TomlPlace {
    Top,
    Package,
    Source,
    Other,
}

#[derive(Clone, Copy, Default)]
#[allow(clippy::struct_excessive_bools)]
struct TomlEntry<'a> {
    name: Option<&'a str>,
    version: Option<&'a str>,
    source: Option<&'a str>,
    registry: bool,
    non_registry: bool,
    whole: bool,
    part: bool,
}

impl<'a> TomlEntry<'a> {
    fn pair(&mut self, key: &[&str], value: &'a str, lock: TomlLock) -> Result<(), String> {
        match key {
            ["name"] => toml_once(&mut self.name, value, "name"),
            ["version"] => toml_once(&mut self.version, value, "version"),
            ["name" | "version", ..] => Err("`name` or `version` is set as a table".to_owned()),
            ["source", rest @ ..] => self.set_source(rest, value, lock),
            _ => Ok(()),
        }
    }

    fn set_source(&mut self, rest: &[&str], value: &'a str, lock: TomlLock) -> Result<(), String> {
        match (lock, rest) {
            (_, []) if self.whole || self.part => Err("`source` is set twice".to_owned()),
            (TomlLock::Cargo, []) => {
                self.whole = true;
                toml_once(&mut self.source, value, "source")
            }
            (TomlLock::Uv, []) => {
                self.whole = true;
                self.registry = toml_inline_keys(value)?.contains(&"registry");
                Ok(())
            }
            (TomlLock::Uv, [first, ..]) if !self.whole => {
                self.part = true;
                self.registry |= *first == "registry";
                Ok(())
            }
            (TomlLock::Poetry, []) => {
                self.whole = true;
                if let Some(kind) = toml_inline_string(value, "type")? {
                    self.non_registry |= is_poetry_non_registry(kind);
                }
                Ok(())
            }
            (TomlLock::Poetry, ["type"]) if !self.whole => {
                self.part = true;
                if let Ok(kind) = toml_text(value) {
                    self.non_registry |= is_poetry_non_registry(kind);
                }
                Ok(())
            }
            (TomlLock::Poetry, [_, ..]) if !self.whole => {
                self.part = true;
                Ok(())
            }
            _ => Err("a package's `source` is set in a form that is not read".to_owned()),
        }
    }

    fn flush(self, lock: TomlLock, out: &mut Pairs) {
        let registry = match lock {
            TomlLock::Cargo => self
                .source
                .is_some_and(|s| s.contains("crates.io-index") || s.contains("index.crates.io")),
            TomlLock::Poetry => !self.non_registry,
            TomlLock::Uv => self.registry,
        };
        if let (Some(name), Some(version), true) = (self.name, self.version, registry)
            && out.len() < MAX_RAW_ENTRIES
        {
            out.push((name.to_owned(), version.to_owned()));
        }
    }
}

fn is_poetry_non_registry(kind: &str) -> bool {
    matches!(
        kind.to_ascii_lowercase().as_str(),
        "directory" | "file" | "git" | "url"
    )
}

fn toml_once<'a>(slot: &mut Option<&'a str>, value: &'a str, key: &str) -> Result<(), String> {
    let text = toml_text(value).map_err(|e| format!("`{key}`: {e}"))?;
    if slot.replace(text).is_some() {
        return Err(format!("`{key}` is set twice"));
    }
    Ok(())
}

fn toml_packages(content: &str, lock: TomlLock) -> Result<Pairs, String> {
    let mut out = Vec::new();
    let mut entry: Option<TomlEntry<'_>> = None;
    let mut place = TomlPlace::Top;
    toml_walk(content, |item| {
        match item {
            TomlItem::Header(key, array) => {
                place = toml_header(&key, array, lock, &mut entry, &mut out)?;
            }
            TomlItem::Pair(key, value) => match (place, entry.as_mut()) {
                (TomlPlace::Top, _) if key.first() == Some(&"package") => {
                    if lock == TomlLock::Poetry
                        && key.as_slice() == ["package"]
                        && value.trim() == "[]"
                    {
                        return Ok(());
                    }
                    return Err("`package` is set as a key, not as `[[package]]` tables".to_owned());
                }
                (TomlPlace::Package, Some(e)) => e.pair(&key, value, lock)?,
                (TomlPlace::Source, Some(e)) => {
                    if lock == TomlLock::Poetry {
                        if key.as_slice() == ["type"]
                            && let Ok(kind) = toml_text(value)
                        {
                            e.non_registry |= is_poetry_non_registry(kind);
                        }
                    } else {
                        e.registry |= key.first() == Some(&"registry");
                    }
                }
                _ => {}
            },
        }
        Ok(())
    })?;
    if let Some(last) = entry {
        last.flush(lock, &mut out);
    }
    Ok(out)
}

fn toml_header(
    key: &[&str],
    array: bool,
    lock: TomlLock,
    entry: &mut Option<TomlEntry<'_>>,
    out: &mut Pairs,
) -> Result<TomlPlace, String> {
    match key {
        ["package"] if array => {
            if let Some(last) = entry.replace(TomlEntry::default()) {
                last.flush(lock, out);
            }
            Ok(TomlPlace::Package)
        }
        ["package"] => Err("`[package]` is a plain table, not the list of packages".to_owned()),
        ["package", sub, rest @ ..] => {
            let Some(e) = entry.as_mut() else {
                return Err("a `[package.…]` table comes before any `[[package]]`".to_owned());
            };
            if *sub != "source" {
                return Ok(TomlPlace::Other);
            }
            if lock == TomlLock::Cargo || array || !rest.is_empty() || e.whole || e.part {
                return Err(
                    "a package's `source` is set in a form that is not read, or twice".to_owned(),
                );
            }
            e.whole = true;
            Ok(TomlPlace::Source)
        }
        _ => Ok(TomlPlace::Other),
    }
}

enum TomlItem<'a> {
    Header(Vec<&'a str>, bool),
    Pair(Vec<&'a str>, &'a str),
}

fn toml_walk<'a>(
    content: &'a str,
    mut each: impl FnMut(TomlItem<'a>) -> Result<(), String>,
) -> Result<(), String> {
    let text = content.strip_prefix('\u{feff}').unwrap_or(content);
    let at = |i: usize, e: &str| {
        format!(
            "line {}: {e}",
            text[..i].bytes().filter(|&c| c == b'\n').count() + 1
        )
    };
    let mut i = 0;
    loop {
        i = toml_blank(text, i).map_err(|e| at(i, &e))?;
        if i >= text.len() {
            return Ok(());
        }
        let (item, next) = toml_item(text, i).map_err(|e| at(i, &e))?;
        each(item).map_err(|e| at(i, &e))?;
        i = next;
    }
}

fn toml_item(text: &str, i: usize) -> Result<(TomlItem<'_>, usize), String> {
    let bytes = text.as_bytes();
    if bytes.get(i) == Some(&b'[') {
        let array = bytes.get(i + 1) == Some(&b'[');
        let (key, end) = toml_key(text, toml_spaces(text, i + 1 + usize::from(array)))?;
        let end = toml_spaces(text, end);
        let close: &[u8] = if array { b"]]" } else { b"]" };
        if !bytes.get(end..).unwrap_or_default().starts_with(close) {
            return Err("a table header is not closed".to_owned());
        }
        return Ok((
            TomlItem::Header(key, array),
            toml_line_end(text, end + close.len())?,
        ));
    }
    let (key, end) = toml_key(text, i)?;
    let eq = toml_spaces(text, end);
    if bytes.get(eq) != Some(&b'=') {
        return Err("a line is neither a table header nor `key = value`".to_owned());
    }
    let start = toml_spaces(text, eq + 1);
    let end = toml_value(text, start, false)?;
    Ok((
        TomlItem::Pair(key, &text[start..end]),
        toml_line_end(text, end)?,
    ))
}

fn toml_blank(text: &str, mut i: usize) -> Result<usize, String> {
    let bytes = text.as_bytes();
    loop {
        match bytes.get(i) {
            Some(b' ' | b'\t' | b'\n') => i += 1,
            Some(b'\r') if bytes.get(i + 1) == Some(&b'\n') => i += 2,
            Some(b'\r') => return Err("a carriage return ends no line".to_owned()),
            Some(b'#') => i = text[i..].find('\n').map_or(text.len(), |n| i + n),
            _ => return Ok(i),
        }
    }
}

fn toml_spaces(text: &str, i: usize) -> usize {
    i + text
        .as_bytes()
        .get(i..)
        .unwrap_or_default()
        .iter()
        .take_while(|&&c| c == b' ' || c == b'\t')
        .count()
}

fn toml_line_end(text: &str, i: usize) -> Result<usize, String> {
    let bytes = text.as_bytes();
    let mut i = toml_spaces(text, i);
    if bytes.get(i) == Some(&b'#') {
        i = text[i..].find('\n').map_or(text.len(), |n| i + n);
    }
    match bytes.get(i) {
        None => Ok(i),
        Some(b'\n') => Ok(i + 1),
        Some(b'\r') if bytes.get(i + 1) == Some(&b'\n') => Ok(i + 2),
        Some(_) => Err("more follows on the line".to_owned()),
    }
}

fn toml_key(text: &str, mut i: usize) -> Result<(Vec<&str>, usize), String> {
    let bytes = text.as_bytes();
    let mut parts = Vec::new();
    loop {
        let end = if let Some(&quote @ (b'"' | b'\'')) = bytes.get(i) {
            let rest = &text[i + 1..];
            let len = rest
                .find([char::from(quote), '\n'])
                .filter(|&n| rest.as_bytes()[n] == quote)
                .ok_or("a quoted key is not closed on its line")?;
            if quote == b'"' && rest[..len].contains('\\') {
                return Err("a quoted key has an escape, which is not read".to_owned());
            }
            parts.push(&rest[..len]);
            i + len + 2
        } else {
            let len = bytes
                .get(i..)
                .unwrap_or_default()
                .iter()
                .take_while(|&&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
                .count();
            if len == 0 {
                return Err("a key is missing".to_owned());
            }
            parts.push(&text[i..i + len]);
            i + len
        };
        let dot = toml_spaces(text, end);
        if bytes.get(dot) != Some(&b'.') {
            return Ok((parts, end));
        }
        i = toml_spaces(text, dot + 1);
    }
}

fn toml_string(text: &str, i: usize) -> Result<usize, String> {
    let bytes = text.as_bytes();
    let quote = bytes[i];
    let triple = [quote; 3];
    let multi = bytes.get(i..i + 3) == Some(&triple[..]);
    let mut j = i + if multi { 3 } else { 1 };
    loop {
        match bytes.get(j) {
            None => return Err("a string is not closed".to_owned()),
            Some(b'\\') if quote == b'"' => j += 2,
            Some(b'\n') if !multi => return Err("a string is not closed on its line".to_owned()),
            Some(&c) if c == quote && !multi => return Ok(j + 1),
            Some(&c) if c == quote && bytes.get(j..j + 3) == Some(&triple[..]) => {
                let more = bytes
                    .get(j + 3..)
                    .unwrap_or_default()
                    .iter()
                    .take(2)
                    .take_while(|&&next| next == quote)
                    .count();
                return Ok(j + 3 + more);
            }
            Some(_) => j += 1,
        }
    }
}

fn toml_value(text: &str, i: usize, inline: bool) -> Result<usize, String> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut j = i;
    while let Some(&c) = bytes.get(j) {
        match c {
            b'"' | b'\'' => j = toml_string(text, j)?,
            b',' | b'}' if inline && depth == 0 => break,
            b'\r' if bytes.get(j + 1) != Some(&b'\n') => {
                return Err("a carriage return ends no line".to_owned());
            }
            b'\n' | b'\r' | b'#' if depth == 0 => break,
            b'#' => j = text[j..].find('\n').map_or(text.len(), |n| j + n),
            b'[' | b'{' => {
                depth += 1;
                j += 1;
            }
            b']' | b'}' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or("a bracket closes that was not opened")?;
                j += 1;
            }
            _ => j += 1,
        }
    }
    if depth > 0 {
        return Err("an array or inline table is not closed".to_owned());
    }
    let end = i + text[i..j].trim_end_matches([' ', '\t']).len();
    if end == i {
        return Err("a value is missing".to_owned());
    }
    Ok(end)
}

fn toml_text(value: &str) -> Result<&str, String> {
    ['"', '\'']
        .into_iter()
        .find_map(|quote| {
            value
                .strip_prefix(quote)?
                .strip_suffix(quote)
                .filter(|inner| !inner.contains([quote, '\\']))
        })
        .ok_or_else(|| "it is not a plain one-line string".to_owned())
}

fn toml_inline_keys(value: &str) -> Result<Vec<&str>, String> {
    let inner = value
        .strip_prefix('{')
        .and_then(|v| v.strip_suffix('}'))
        .ok_or("a value is not an inline table")?;
    let mut keys = Vec::new();
    let mut i = toml_blank(inner, 0)?;
    while i < inner.len() {
        let (key, end) = toml_key(inner, i)?;
        let eq = toml_spaces(inner, end);
        if inner.as_bytes().get(eq) != Some(&b'=') {
            return Err("an inline table's key has no value".to_owned());
        }
        let end = toml_value(inner, toml_spaces(inner, eq + 1), true)?;
        keys.extend(key.first().copied());
        i = toml_blank(inner, end)?;
        if inner.as_bytes().get(i) == Some(&b',') {
            i = toml_blank(inner, i + 1)?;
        } else if i < inner.len() {
            return Err("an inline table's values are not separated by `,`".to_owned());
        }
    }
    Ok(keys)
}

fn toml_inline_string<'a>(value: &'a str, target: &str) -> Result<Option<&'a str>, String> {
    let inner = value
        .strip_prefix('{')
        .and_then(|v| v.strip_suffix('}'))
        .ok_or("a value is not an inline table")?;
    let mut found = None;
    let mut i = toml_blank(inner, 0)?;
    while i < inner.len() {
        let (key, end) = toml_key(inner, i)?;
        let eq = toml_spaces(inner, end);
        if inner.as_bytes().get(eq) != Some(&b'=') {
            return Err("an inline table's key has no value".to_owned());
        }
        let val_start = toml_spaces(inner, eq + 1);
        let val_end = toml_value(inner, val_start, true)?;
        if key.as_slice() == [target]
            && let Ok(text) = toml_text(&inner[val_start..val_end])
        {
            found = Some(text);
        }
        i = toml_blank(inner, val_end)?;
        if inner.as_bytes().get(i) == Some(&b',') {
            i = toml_blank(inner, i + 1)?;
        } else if i < inner.len() {
            return Err("an inline table's values are not separated by `,`".to_owned());
        }
    }
    Ok(found)
}

#[derive(Deserialize)]
struct PipfileLock<'a> {
    #[serde(borrow, default)]
    default: Option<Entries<'a, PipfilePackage<'a>>>,
    #[serde(borrow, default)]
    develop: Option<Entries<'a, PipfilePackage<'a>>>,
}

#[derive(Deserialize)]
struct PipfilePackage<'a> {
    #[serde(borrow, default)]
    version: Scalar<'a>,
}

fn pipfile_lock(content: &str) -> Result<Pairs, String> {
    let doc: PipfileLock<'_> =
        serde_json::from_str(content).map_err(|e| format!("not a lockfile GitGo can read: {e}"))?;
    let mut out = Vec::new();
    for section in [&doc.default, &doc.develop] {
        for (name, pkg) in section.iter().flat_map(|Entries(entries)| entries) {
            if out.len() >= MAX_RAW_ENTRIES {
                break;
            }
            if let Some(version) = pkg.version.as_str().and_then(|v| v.strip_prefix("==")) {
                out.push((name.clone().into_owned(), version.to_owned()));
            }
        }
    }
    Ok(out)
}

const PIP_BREAKS: &[char] = &[
    '\n', '\r', '\u{0b}', '\u{0c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2028}', '\u{2029}',
];

fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

fn after_space(line: &str, mark: char, first: bool) -> usize {
    let mut spaced = first;
    for (i, c) in line.char_indices() {
        if c == mark && spaced {
            return i;
        }
        spaced = py_space(c);
    }
    line.len()
}

fn requirements(content: &str) -> Pairs {
    let mut out = Vec::new();
    for line in content.split(PIP_BREAKS) {
        if out.len() >= MAX_RAW_ENTRIES {
            break;
        }
        let line = line[..after_space(line, '#', true)].trim_matches(py_space);
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        let line = &line[..after_space(line, '-', false)];
        let spec = line.split(';').next().unwrap_or(line);
        let spec: String = spec.chars().filter(|&c| !py_space(c)).collect();
        let Some(idx) = spec.find("==") else { continue };
        let name = spec[..idx].split('[').next().unwrap_or("").trim();
        let rest = &spec[idx + 2..];
        if rest.starts_with('=') || name.is_empty() {
            continue;
        }
        let version = rest.split([',', '\\']).next().unwrap_or("");
        if version.contains('*')
            || !version
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '!' | '+' | '-' | '_'))
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            continue;
        }
        out.push((name.to_owned(), version.to_owned()));
    }
    out
}

fn go_sum(content: &str) -> Pairs {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in content.lines() {
        if out.len() >= MAX_RAW_ENTRIES {
            break;
        }
        let mut fields = line.split_whitespace();
        let (Some(module), Some(version)) = (fields.next(), fields.next()) else {
            continue;
        };
        if version.ends_with("/go.mod") {
            continue;
        }
        let version = version.strip_prefix('v').unwrap_or(version);
        if seen.insert((module.to_owned(), version.to_owned())) {
            out.push((module.to_owned(), version.to_owned()));
        }
    }
    out
}

fn gemfile_lock(content: &str) -> Pairs {
    let mut out = Vec::new();
    let mut in_gem = false;
    let mut in_specs = false;
    for line in content.lines() {
        if out.len() >= MAX_RAW_ENTRIES {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            in_gem = line.trim_end() == "GEM";
            in_specs = false;
            continue;
        }
        if !in_gem {
            continue;
        }
        if line.starts_with("  ") && !line.starts_with("   ") {
            in_specs = line.trim() == "specs:";
            continue;
        }
        if !in_specs || !line.starts_with("    ") || line.starts_with("     ") {
            continue;
        }
        let trimmed = line.trim();
        let Some((name, rest)) = trimmed.split_once(" (") else {
            continue;
        };
        let Some(version) = rest.strip_suffix(')') else {
            continue;
        };
        let version = version.split('-').next().unwrap_or(version);
        out.push((name.to_owned(), version.to_owned()));
    }
    out
}

#[derive(Deserialize)]
struct ComposerLock<'a> {
    #[serde(borrow, default)]
    packages: Option<Vec<ComposerPackage<'a>>>,
    #[serde(borrow, default, rename = "packages-dev")]
    packages_dev: Option<Vec<ComposerPackage<'a>>>,
}

#[derive(Deserialize)]
struct ComposerPackage<'a> {
    #[serde(borrow, default)]
    name: Scalar<'a>,
    #[serde(borrow, default)]
    version: Scalar<'a>,
}

fn composer_lock(content: &str) -> Result<Pairs, String> {
    let doc: ComposerLock<'_> =
        serde_json::from_str(content).map_err(|e| format!("not a lockfile GitGo can read: {e}"))?;
    let mut out = Vec::new();
    for section in [&doc.packages, &doc.packages_dev] {
        for pkg in section.iter().flatten() {
            if out.len() >= MAX_RAW_ENTRIES {
                break;
            }
            let (Some(name), Some(version)) = (pkg.name.as_str(), pkg.version.as_str()) else {
                continue;
            };
            let version = match version.strip_prefix('v') {
                Some(rest) if rest.starts_with(|c: char| c.is_ascii_digit()) => rest,
                _ => version,
            };
            out.push((name.to_owned(), version.to_owned()));
        }
    }
    Ok(out)
}

/// Bounded XML tag extractor for Maven `pom.xml` `<dependency>` blocks
/// (stripping XML `<!-- ... -->` comments and `<exclusions>` sub-blocks).
fn pom_xml(content: &str) -> Pairs {
    let cleaned = strip_xml_comments(content);
    let mut out = Vec::new();
    let mut rest = cleaned.as_str();
    while let Some(start) = rest.find("<dependency>") {
        if out.len() >= MAX_RAW_ENTRIES {
            break;
        }
        let after = &rest[start + "<dependency>".len()..];
        let Some(end) = after.find("</dependency>") else {
            break;
        };
        let block = strip_xml_section(&after[..end], "exclusions");
        let group = xml_tag(&block, "groupId");
        let artifact = xml_tag(&block, "artifactId");
        let version = xml_tag(&block, "version");
        if let (Some(g), Some(a), Some(v)) = (group, artifact, version)
            && !v.contains("${")
        {
            out.push((format!("{g}:{a}"), v.to_owned()));
        }
        rest = &after[end + "</dependency>".len()..];
    }
    out
}

fn strip_xml_comments(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut rest = content;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        if let Some(end) = after.find("-->") {
            rest = &after[end + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn strip_xml_section(block: &str, tag: &str) -> String {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = String::with_capacity(block.len());
    let mut rest = block;
    while let Some(start) = rest.find(&open) {
        out.push_str(&rest[..start]);
        let after = &rest[start + open.len()..];
        if let Some(end) = after.find(&close) {
            rest = &after[end + close.len()..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn xml_tag<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)?;
    let text = block[start..start + end].trim();
    (!text.is_empty()).then_some(text)
}

/// `gradle.lockfile`: `group:artifact:version=compileClasspath,runtimeClasspath`.
fn gradle_lockfile(content: &str) -> Pairs {
    let mut out = Vec::new();
    for raw in content.lines() {
        if out.len() >= MAX_RAW_ENTRIES {
            break;
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("empty=") {
            continue;
        }
        let Some((coord, _)) = line.split_once('=') else {
            continue;
        };
        let parts: Vec<&str> = coord.trim().split(':').collect();
        if parts.len() == 3 && !parts[0].is_empty() && !parts[1].is_empty() {
            out.push((format!("{}:{}", parts[0], parts[1]), parts[2].to_owned()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ecosystem::Ecosystem;

    #[test]
    fn parses_bun_pom_gradle_and_go_work_sum() {
        let bun = r#"{
            "lockfileVersion": 1,
            "packages": {
                "stripe": ["stripe@17.3.0", "", {}, "sha512-abc"],
            },
        }"#;
        let pkgs = parse_lockfile("bun.lock", bun).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].ecosystem, Ecosystem::Npm);
        assert_eq!(pkgs[0].name, "stripe");
        assert_eq!(pkgs[0].version, "17.3.0");

        let pom = "<dependencies><dependency><groupId>com.stripe</groupId><artifactId>stripe-java</artifactId><version>28.0.0</version></dependency></dependencies>";
        let pkgs = parse_lockfile("pom.xml", pom).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].ecosystem, Ecosystem::Maven);
        assert_eq!(pkgs[0].name, "com.stripe:stripe-java");

        let gradle = "# comment\ncom.google.guava:guava:33.2.0-jre=compileClasspath\nempty=\n";
        let pkgs = parse_lockfile("gradle.lockfile", gradle).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "com.google.guava:guava");
        assert_eq!(pkgs[0].version, "33.2.0-jre");

        let gws = "golang.org/x/net v0.29.0 h1:abc=\ngolang.org/x/net v0.29.0/go.mod h1:def=\n";
        let pkgs = parse_lockfile("go.work.sum", gws).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].ecosystem, Ecosystem::Go);
        assert_eq!(pkgs[0].version, "0.29.0");
    }
}
