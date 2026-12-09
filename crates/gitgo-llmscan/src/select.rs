//! Which files the model reads: the walk, each file's language, the
//! config's filters and the marker words that make a file worth a call.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use gitgo_core::languages::{self, LanguageKind};
use gitgo_core::{LangId, Language, SpecDiff, Surface};
use globset::{GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};

use crate::config::{ConfigError, ModelConfig};

/// A file chosen for the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// Repository-relative, `/`-separated.
    pub path: String,
    pub text: String,
    pub language: Language,
    /// True when no table names the language: the model is asked what it is.
    pub guessed: bool,
    /// The config's note for this language, if any.
    pub hint: Option<String>,
}

/// Why a file the config would read was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum SkipReason {
    TooLarge {
        bytes: u64,
        limit: u64,
    },
    Minified,
    Generated,
    /// Past `max_files` or `max_calls`.
    Budget,
    /// The scan stopped (cancelled, or the model was out of reach) first.
    Stopped,
    /// The model gave no usable answer for it.
    ModelError,
}

impl std::fmt::Display for SkipReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { bytes, limit } => {
                write!(f, "too large ({bytes} bytes, limit {limit})")
            }
            Self::Minified => f.write_str("minified or bundled"),
            Self::Generated => f.write_str("marked as generated"),
            Self::Budget => f.write_str("over the scan's file or model-call limit"),
            Self::Stopped => f.write_str("the scan stopped before reading it"),
            Self::ModelError => f.write_str("the model gave no usable answer"),
        }
    }
}

/// A file the model did not read, and why.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Skipped {
    pub path: String,
    #[serde(flatten)]
    pub reason: SkipReason,
}

/// What the walk found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    /// Sorted by path, at most `max_files`.
    pub sources: Vec<Source>,
    /// Text files in a language and kind the config reads (marked or not).
    pub files_considered: u64,
    pub skipped: Vec<Skipped>,
    /// Files and directories the walk could not read.
    pub errors: Vec<(String, String)>,
}

/// A language as the config resolves it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Resolved {
    language: Language,
    kind: LanguageKind,
    guessed: bool,
    /// A custom language's note for the model.
    hint: Option<String>,
}

/// The config, compiled: language lookups, filters and marker words.
#[derive(Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent switches copied from the config"
)]
pub(crate) struct Selector {
    all_languages: bool,
    languages: Vec<LangKey>,
    exclude_languages: Vec<LangKey>,
    kinds: Vec<LanguageKind>,
    unknown_files: bool,
    parsed_languages: bool,
    include: Option<GlobSet>,
    exclude: GlobSet,
    include_tests: bool,
    extensions: HashMap<String, Resolved>,
    filenames: HashMap<String, Resolved>,
    hints: HashMap<&'static str, String>,
    markers: Option<AhoCorasick>,
    max_files: usize,
    max_file_bytes: u64,
}

/// A language named in the config: its id, so `golang` and `go` match.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LangKey(&'static str);

impl LangKey {
    fn new(name: &str) -> Option<Self> {
        Language::from_name(name).map(|l| Self(l.as_str()))
    }
}

impl Selector {
    /// Compiles `config` for a scan of `vendor`'s `diff`.
    pub(crate) fn new(
        config: &ModelConfig,
        vendor: &str,
        diff: &SpecDiff,
    ) -> Result<Self, ConfigError> {
        config.validate()?;
        let all_languages = config.languages.iter().any(|l| l.trim() == "*");
        let names = |list: &[String]| -> Vec<LangKey> {
            list.iter()
                .filter(|l| l.trim() != "*")
                .filter_map(|l| LangKey::new(l))
                .collect()
        };
        let mut extensions = HashMap::new();
        let mut filenames = HashMap::new();
        let mut hints = HashMap::new();
        for custom in &config.language {
            let Some(id) = LangId::new(&custom.id) else {
                continue;
            };
            let language = Language::from(id);
            let kind = custom
                .kind
                .or_else(|| id.info().map(|i| i.kind))
                .unwrap_or(LanguageKind::Programming);
            let resolved = Resolved {
                language,
                kind,
                guessed: false,
                hint: custom.hint.clone(),
            };
            for ext in &custom.extensions {
                extensions.insert(normal_ext(ext), resolved.clone());
            }
            for name in &custom.filenames {
                filenames.insert(name.trim().to_ascii_lowercase(), resolved.clone());
            }
        }
        for (ext, name) in &config.extensions {
            if let Some(resolved) = resolve_name(name) {
                extensions.insert(normal_ext(ext), resolved);
            }
        }
        for (file, name) in &config.filenames {
            if let Some(resolved) = resolve_name(name) {
                filenames.insert(file.trim().to_ascii_lowercase(), resolved);
            }
        }
        for (name, hint) in &config.hints {
            if let Some(language) = Language::from_name(name)
                && language != Language::Other(LangId::UNKNOWN)
            {
                hints.insert(language.as_str(), hint.clone());
            }
        }
        let limits = config.limits();
        Ok(Self {
            all_languages: all_languages || config.languages.is_empty(),
            languages: names(&config.languages),
            exclude_languages: names(&config.exclude_languages),
            kinds: config.kinds.clone(),
            unknown_files: config.unknown_files,
            parsed_languages: config.parsed_languages,
            include: (!config.include.is_empty())
                .then(|| glob_set(&config.include))
                .transpose()?,
            exclude: glob_set(&config.exclude)?,
            include_tests: config.include_tests,
            extensions,
            filenames,
            hints,
            markers: markers(vendor, diff, &config.terms),
            max_files: limits.max_files,
            max_file_bytes: limits.max_file_bytes,
        })
    }

    /// Walks `root` the way the syntax-tree scanner does (`.gitignore` and
    /// `.ignore` inside the root respected, dependency, build and hidden
    /// directories pruned, links never followed) and keeps the files the
    /// config reads that mention a marker word.
    pub(crate) fn select(&self, root: &Path) -> Selection {
        let mut selection = Selection::default();
        let mut found = Vec::new();
        if root.is_file() {
            // A single file: its name is its path.
            let name = root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            found.push((name, root.to_path_buf()));
            return self.read_found(found, selection);
        }
        let mut walk = ignore::WalkBuilder::new(root);
        walk.standard_filters(false)
            .git_ignore(true)
            .ignore(true)
            .require_git(false)
            .parents(false)
            .git_global(false)
            .git_exclude(false)
            .hidden(false)
            .follow_links(false)
            .filter_entry(|entry| {
                let is_dir = entry.file_type().is_some_and(|t| t.is_dir());
                if !is_dir || entry.depth() == 0 {
                    return true;
                }
                let name = entry.file_name().to_string_lossy();
                if gitgo_ast::EXCLUDED_DIRS.contains(&name.as_ref()) {
                    return false;
                }
                !name.starts_with('.')
                    || gitgo_ast::SOURCE_DOT_DIRS.contains(&name.as_ref())
                    || CI_DOT_DIRS.contains(&name.as_ref())
            });
        for entry in walk.build() {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    selection.errors.push((String::new(), e.to_string()));
                    continue;
                }
            };
            if !entry.file_type().is_some_and(|t| t.is_file()) {
                continue;
            }
            let rel = relative(root, entry.path());
            if rel.is_empty() {
                continue;
            }
            found.push((rel, entry.into_path()));
        }
        found.sort();
        self.read_found(found, selection)
    }

    /// Reads the walked files and keeps the ones the config reads.
    fn read_found(
        &self,
        found: Vec<(String, std::path::PathBuf)>,
        mut selection: Selection,
    ) -> Selection {
        for (rel, path) in found {
            if !self.path_allowed(&rel) {
                continue;
            }
            let head = read_head(&path);
            let Some(resolved) = self.resolve(&rel, &head) else {
                continue;
            };
            if !self.reads(&rel, &resolved) {
                continue;
            }
            // Measured on the file that is read (through a link given as
            // the scan root too), and never read past the limit, so a file
            // that grows after it was measured is still refused.
            let bytes = match read_capped(&path, self.max_file_bytes) {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(bytes)) => {
                    selection.files_considered += 1;
                    selection.skipped.push(Skipped {
                        path: rel,
                        reason: SkipReason::TooLarge {
                            bytes,
                            limit: self.max_file_bytes,
                        },
                    });
                    continue;
                }
                Err(e) => {
                    selection.errors.push((rel, e.to_string()));
                    continue;
                }
            };
            if is_binary(&bytes) {
                continue;
            }
            selection.files_considered += 1;
            if gitgo_ast::looks_minified(&rel, &bytes) {
                selection.skipped.push(Skipped {
                    path: rel,
                    reason: SkipReason::Minified,
                });
                continue;
            }
            if gitgo_ast::looks_generated(&rel, &bytes) {
                selection.skipped.push(Skipped {
                    path: rel,
                    reason: SkipReason::Generated,
                });
                continue;
            }
            let text = String::from_utf8(bytes)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
            if !self.marked(&text) {
                continue;
            }
            if selection.sources.len() >= self.max_files {
                selection.skipped.push(Skipped {
                    path: rel,
                    reason: SkipReason::Budget,
                });
                continue;
            }
            let hint = resolved
                .hint
                .clone()
                .or_else(|| self.hints.get(resolved.language.as_str()).cloned());
            selection.sources.push(Source {
                path: rel,
                text,
                language: resolved.language,
                guessed: resolved.guessed,
                hint,
            });
        }
        selection
    }

    /// True when the include and exclude globs and the test rule let `rel` in.
    fn path_allowed(&self, rel: &str) -> bool {
        if self.include.as_ref().is_some_and(|set| !set.is_match(rel)) {
            return false;
        }
        if self.exclude.is_match(rel) {
            return false;
        }
        self.include_tests || !is_test_path(rel)
    }

    /// The language of `rel`: secret files never resolve; then the config's
    /// file names and extensions; then the table; then, for text in no known
    /// language, [`LangId::UNKNOWN`].
    fn resolve(&self, rel: &str, head: &[u8]) -> Option<Resolved> {
        let detected = languages::detect(rel, head);
        let name = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
        if detected.is_some_and(|info| info.kind == LanguageKind::Secret)
            || secret_name(&name, detected.map(|info| info.kind))
        {
            return None;
        }
        if let Some(found) = self.filenames.get(&name) {
            return Some(found.clone());
        }
        let body = name.strip_prefix('.').unwrap_or(&name);
        for (at, _) in body.match_indices('.') {
            if let Some(found) = self.extensions.get(&body[at + 1..]) {
                return Some(found.clone());
            }
        }
        match detected {
            Some(info) => Some(Resolved {
                language: Language::from(LangId::new(info.id)?),
                kind: info.kind,
                guessed: false,
                hint: None,
            }),
            None => Some(Resolved {
                language: Language::Other(LangId::UNKNOWN),
                kind: LanguageKind::Programming,
                guessed: true,
                hint: None,
            }),
        }
    }

    /// True when the config reads `rel`, a file of this language and kind.
    fn reads(&self, rel: &str, resolved: &Resolved) -> bool {
        if resolved.kind == LanguageKind::Secret || !self.kinds.contains(&resolved.kind) {
            return false;
        }
        if resolved.guessed && !self.unknown_files {
            return false;
        }
        let id = resolved.language.as_str();
        if Language::from_path(rel).is_some() && !self.parsed_languages {
            // The syntax-tree scanner parses this file (by its extension),
            // unless the config names the language itself. Python or
            // JavaScript it does not parse (`.pyw`, `#!/usr/bin/env node`
            // scripts) is read here.
            if !self.languages.iter().any(|k| k.0 == id) {
                return false;
            }
        }
        if self.exclude_languages.iter().any(|k| k.0 == id) {
            return false;
        }
        self.all_languages
            || (resolved.guessed && self.unknown_files)
            || self.languages.iter().any(|k| k.0 == id)
    }

    /// True when `text` mentions a marker word (without case). With no
    /// marker words at all, every file counts.
    fn marked(&self, text: &str) -> bool {
        self.markers
            .as_ref()
            .is_none_or(|ac| ac.find(text).is_some())
    }

    /// The marker automaton, for tests.
    #[cfg(test)]
    fn marker_count(&self) -> usize {
        self.markers.as_ref().map_or(0, AhoCorasick::patterns_len)
    }
}

fn resolve_name(name: &str) -> Option<Resolved> {
    let language = Language::from_name(name)?;
    let info = languages::by_id_or_name(language.as_str());
    Some(Resolved {
        language,
        kind: info.map_or(LanguageKind::Programming, |i| i.kind),
        guessed: false,
        hint: None,
    })
}

/// Hidden directories that hold CI and tooling files, which often call
/// vendor APIs (`curl` in a workflow). Other hidden directories are pruned.
const CI_DOT_DIRS: &[&str] = &[
    ".github",
    ".gitlab",
    ".circleci",
    ".buildkite",
    ".devcontainer",
    ".storybook",
];

/// Name parts of keys, certificates, credential stores, environment files
/// and Terraform variable files (`prod.tfvars`, `terraform.tfvars.json`),
/// wherever they appear in a file name (`server.key.old`, `prod.env.bak`).
const SECRET_PARTS: &[&str] = &[
    "env",
    "pem",
    "key",
    "crt",
    "cer",
    "der",
    "p12",
    "pfx",
    "jks",
    "jceks",
    "bks",
    "pkcs12",
    "pk8",
    "keystore",
    "p8",
    "ppk",
    "gpg",
    "kdb",
    "kdbx",
    "ovpn",
    "age",
    "tfstate",
    "tfvars",
    "vault-token",
    "pgpass",
    "s3cfg",
    "netrc",
    "npmrc",
    "pypirc",
    "htpasswd",
];

/// File names that hold credentials whatever their extension.
const SECRET_STEMS: &[&str] = &[
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "kubeconfig",
    "pgpass",
    "s3cfg",
    "netrc",
    "npmrc",
    "pypirc",
    "htpasswd",
];

/// Stems (or `-`/`_`-delimited tokens) of files that hold credentials when they
/// are config or data (`secrets.yml`, `prod-secrets.yaml`, `gcp-service-account.json`),
/// not code (`secrets.go`).
const SECRET_CONFIG_STEMS: &[&str] = &[
    "secret",
    "secrets",
    "credential",
    "credentials",
    "kubeconfig",
    "service-account",
    "service_account",
];

fn secret_name(name: &str, kind: Option<LanguageKind>) -> bool {
    let code = kind == Some(LanguageKind::Programming);
    if name.starts_with(".env") || (name.starts_with("env.") && !code) {
        return true;
    }
    if ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
        .iter()
        .any(|p| {
            name.starts_with(p)
                && !Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("pub"))
        })
    {
        return true;
    }
    let body = name.strip_prefix('.').unwrap_or(name);
    let mut parts = body.split('.');
    let stem = parts.next().unwrap_or_default();
    if SECRET_STEMS.contains(&stem) {
        return true;
    }
    if parts.any(|part| SECRET_PARTS.contains(&part)) {
        return true;
    }
    if code {
        return false;
    }
    SECRET_CONFIG_STEMS.contains(&stem)
        || stem.contains("service-account")
        || stem.contains("service_account")
        || stem
            .split(['-', '_'])
            .any(|tok| SECRET_CONFIG_STEMS.contains(&tok))
}

/// Vendor ids too common to pick out a file.
const GENERIC_WORDS: &[&str] = &[
    "api", "apis", "the", "openapi", "swagger", "rest", "graphql", "http", "https", "service",
    "server", "client", "admin", "public", "private", "internal", "web", "app", "v1", "v2", "v3",
    "sdk", "spec", "schema", "platform", "cloud", "data",
];

/// A vendor id from an API's title: its first word that is not generic
/// (`Stripe` in "The Stripe REST API"), lower case; `api` when none is.
pub fn vendor_from_title(title: Option<&str>) -> String {
    title
        .unwrap_or_default()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .find(|w| distinctive_vendor(w))
        .map_or_else(|| "api".to_owned(), str::to_ascii_lowercase)
}

/// False for a vendor id that would match almost every file.
pub(crate) fn distinctive_vendor(vendor: &str) -> bool {
    let vendor = vendor.trim().to_ascii_lowercase();
    vendor.len() >= 3 && !GENERIC_WORDS.contains(&vendor.as_str())
}

fn normal_ext(ext: &str) -> String {
    let ext = ext.trim().to_ascii_lowercase();
    ext.strip_prefix('.').unwrap_or(&ext).to_owned()
}

fn glob_set(globs: &[String]) -> Result<GlobSet, ConfigError> {
    let mut builder = GlobSetBuilder::new();
    for glob in globs {
        builder.add(
            globset::GlobBuilder::new(glob)
                .literal_separator(false)
                .build()
                .map_err(|e| ConfigError::Invalid(format!("glob {glob:?}: {e}")))?,
        );
    }
    builder
        .build()
        .map_err(|e| ConfigError::Invalid(format!("globs: {e}")))
}

/// Words that make a file worth reading: the vendor's id, the static part
/// of each changed path (`/v1/invoices/upcoming`), each operation id and
/// webhook name long enough not to match by chance, and the config's terms.
pub(crate) fn marker_words(vendor: &str, diff: &SpecDiff, terms: &[String]) -> Vec<String> {
    let mut words = BTreeSet::new();
    let mut add = |word: &str, min: usize| {
        let word = word.trim().to_ascii_lowercase();
        if word.len() >= min {
            words.insert(word);
        }
    };
    if distinctive_vendor(vendor) {
        add(vendor, 3);
    }
    for term in terms {
        add(term, 3);
    }
    for change in &diff.changes {
        match &change.location.surface {
            Surface::Operation {
                path, operation_id, ..
            } => {
                let fixed = path.split('{').next().unwrap_or(path).trim_end_matches('/');
                let segment = fixed.trim_start_matches('/').to_ascii_lowercase();
                // `/v1` or `/graphql.json` alone would match too much; a
                // path with a real resource segment (`/orders`, `/v1/invoices/upcoming`)
                // does not.
                let is_graphql_endpoint = matches!(segment.as_str(), "graphql" | "graphql.json");
                let single_resource = fixed.starts_with('/')
                    && fixed.len() >= 6
                    && !segment.contains('/')
                    && distinctive_vendor(&segment);
                if !is_graphql_endpoint
                    && (fixed.matches('/').count() >= 2 || fixed.len() >= 8 || single_resource)
                {
                    add(fixed, 6);
                }
                if let Some(id) = operation_id {
                    add(id, 8);
                }
            }
            Surface::Webhook {
                name, operation_id, ..
            } => {
                add(name, 6);
                if let Some(id) = operation_id {
                    add(id, 8);
                }
            }
        }
    }
    words.into_iter().collect()
}

fn markers(vendor: &str, diff: &SpecDiff, terms: &[String]) -> Option<AhoCorasick> {
    let words = marker_words(vendor, diff, terms);
    if words.is_empty() {
        return None;
    }
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .match_kind(MatchKind::LeftmostFirst)
        .build(words)
        .ok()
}

/// True for test code in the common layouts of many languages: `test/`,
/// `tests/`, `spec/`, `__tests__/` directories, and names such as
/// `*_test.go`, `*Test.java`, `*_spec.rb`, `*.test.ts`, `test_*.py`.
pub fn is_test_path(rel: &str) -> bool {
    if gitgo_ast::is_test_path(rel) {
        return true;
    }
    let lower = rel.to_ascii_lowercase();
    let mut segments = lower.split('/').collect::<Vec<_>>();
    let name = segments.pop().unwrap_or_default();
    if segments.iter().any(|s| {
        matches!(
            *s,
            "test"
                | "tests"
                | "spec"
                | "specs"
                | "__tests__"
                | "testdata"
                | "fixtures"
                | "__fixtures__"
        )
    }) {
        return true;
    }
    let file = rel.rsplit('/').next().unwrap_or(rel);
    let raw_stem = file.split('.').next().unwrap_or(file);
    let stem = name.split('.').next().unwrap_or(name);
    stem.ends_with("_test")
        || stem.ends_with("_spec")
        || stem.ends_with("_tests")
        || stem.starts_with("test_")
        // `PaymentTest.java`, `PaymentTests.cs`: a capital `T` after the name.
        || (raw_stem.len() > 4 && raw_stem.ends_with("Test"))
        || (raw_stem.len() > 5 && raw_stem.ends_with("Tests"))
}

fn relative(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn read_head(path: &Path) -> Vec<u8> {
    use std::io::Read as _;
    let mut head = Vec::with_capacity(512);
    if let Ok(file) = std::fs::File::open(path) {
        let _ = file.take(4096).read_to_end(&mut head);
    }
    head
}

/// The file at `path` when it holds at most `limit` bytes, else
/// `Err(size)`. The size comes from the open file, so a link is measured by
/// what it points at, and the read stops past `limit` whatever the size.
fn read_capped(path: &Path, limit: u64) -> std::io::Result<Result<Vec<u8>, u64>> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)?;
    let size = file.metadata()?.len();
    if size > limit {
        return Ok(Err(size));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    let read = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    Ok(if read > limit { Err(read) } else { Ok(bytes) })
}

/// A NUL byte in the first 8 KiB: not text.
fn is_binary(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(8192)].contains(&0)
}

#[cfg(test)]
mod tests {
    use gitgo_core::{
        ApiLocation, ChangeKind, ContractPart, FieldPath, HttpMethod, SemanticChange, Severity,
    };

    use super::*;

    fn test_op(path: &str, id: &str) -> SemanticChange {
        SemanticChange {
            severity: Severity::Breaking,
            direction: None,
            kind: ChangeKind::OperationRemoved,
            location: ApiLocation {
                surface: Surface::Operation {
                    method: HttpMethod::Get,
                    path: path.to_owned(),
                    operation_id: Some(id.to_owned()),
                },
                part: ContractPart::Operation,
                field_path: FieldPath::root(),
                schema: None,
            },
            message: "removed".to_owned(),
        }
    }

    fn diff() -> SpecDiff {
        SpecDiff {
            title: None,
            from_version: "1".to_owned(),
            to_version: "2".to_owned(),
            changes: vec![
                test_op("/v1/invoices/upcoming", "GetInvoicesUpcoming"),
                test_op("/v1", "x"),
            ],
        }
    }

    fn write(root: &Path, files: &[(&str, &str)]) {
        for (path, text) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
    }

    fn temp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("gitgo-llmscan-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn markers_skip_short_paths_and_keep_the_vendor() {
        let words = marker_words("stripe", &diff(), &["BillingClient".to_owned()]);
        assert_eq!(
            words,
            [
                "/v1/invoices/upcoming",
                "billingclient",
                "getinvoicesupcoming",
                "stripe"
            ]
        );
    }

    #[test]
    fn markers_keep_distinctive_single_segment_resource_paths() {
        let spec_diff = SpecDiff {
            title: None,
            from_version: "1".to_owned(),
            to_version: "2".to_owned(),
            changes: vec![
                test_op("/orders/{orderId}", "getOrder"),
                test_op("/users/{id}", "getUser"),
                test_op("/v1", "root"),
                test_op("/graphql.json", "graphql"),
            ],
        };
        let words = marker_words("api", &spec_diff, &[]);
        assert!(words.contains(&"/orders".to_owned()), "{words:?}");
        assert!(words.contains(&"/users".to_owned()), "{words:?}");
        assert!(!words.contains(&"/v1".to_owned()), "{words:?}");
        assert!(!words.contains(&"/graphql.json".to_owned()), "{words:?}");
    }

    #[test]
    fn generic_vendor_names_are_not_markers() {
        assert_eq!(vendor_from_title(Some("The Stripe REST API")), "stripe");
        assert_eq!(vendor_from_title(Some("API v2")), "api");
        assert_eq!(vendor_from_title(None), "api");
        let words = marker_words("api", &diff(), &[]);
        assert!(!words.contains(&"api".to_owned()));
        assert!(!distinctive_vendor("The"));
        assert!(distinctive_vendor("stripe"));
    }

    #[test]
    fn secret_names() {
        let programming = Some(LanguageKind::Programming);
        for name in [
            ".env",
            ".env-prod",
            ".envrc",
            "server.key.old",
            "prod.env.bak",
            "id_rsa.bak",
            ".pgpass",
            ".s3cfg",
        ] {
            assert!(secret_name(name, None), "{name}");
        }
        assert!(secret_name("secrets.yml", Some(LanguageKind::Config)));
        assert!(!secret_name("secrets.go", programming));
        assert!(!secret_name("env.go", programming));
        assert!(!secret_name("keys.go", programming));
        assert!(!secret_name("main.go", programming));
    }

    /// Terraform variable files hold the values of secret variables
    /// (`db_password = "..."`): they are never read, whatever they are named.
    #[test]
    fn terraform_variable_files_are_never_selected() {
        for name in ["prod.tfvars", "terraform.tfvars.json", "prod.auto.tfvars"] {
            assert!(secret_name(name, Some(LanguageKind::Config)), "{name}");
        }
        let root = temp("tfvars");
        write(
            &root,
            &[
                ("infra/main.tf", "variable \"stripe_key\" {}\n# stripe\n"),
                (
                    "infra/prod.tfvars",
                    "stripe_webhook_secret = \"S3cr3tP@ss\"\n",
                ),
                (
                    "infra/terraform.tfvars.json",
                    "{\"stripe_password\": \"S3cr3tP@ss\"}\n",
                ),
                ("infra/prod.auto.tfvars", "stripe_token = \"S3cr3tP@ss\"\n"),
            ],
        );
        let selector = Selector::new(&ModelConfig::default(), "stripe", &diff()).unwrap();
        let picked = selector.select(&root);
        let paths: Vec<&str> = picked.sources.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(paths, ["infra/main.tf"]);
    }

    #[test]
    fn selects_marked_files_in_any_language_and_never_secrets() {
        let root = temp("select");
        let pem_fixture = format!("{}PRIVATE KEY----- stripe\n", "-----BEGIN ");
        write(
            &root,
            &[
                (
                    "cmd/pay/main.go",
                    "package main\n// stripe.Invoice.Upcoming\n",
                ),
                ("app/pay.rb", "Stripe::Invoice.upcoming\n"),
                ("lib/Pay.cs", "var x = 1; // nothing here\n"),
                ("src/pay.ts", "import Stripe from 'stripe'\n"),
                ("web/Pay.vue", "<script>stripe.invoices</script>\n"),
                ("tools/fetch.zz", "GET /v1/invoices/upcoming\n"),
                (".env", "STRIPE_KEY=sk_live_x\n"),
                ("certs/stripe.pem", &pem_fixture),
                ("README.md", "We use Stripe.\n"),
                ("node_modules/stripe/lib.go", "stripe\n"),
                ("pay_test.go", "stripe\n"),
                ("spec/pay_spec.rb", "stripe\n"),
                ("bin/charge", "#!/usr/bin/env ruby\nStripe::Charge.create\n"),
                ("bin/sync", "#!/usr/bin/env node\nstripe.invoices\n"),
                ("tools/gui.pyw", "import stripe\n"),
                (
                    ".github/workflows/pay.yml",
                    "run: curl https://api.stripe.com/v1/invoices/upcoming\n",
                ),
                (".idea/stripe.xml", "stripe\n"),
                (".env-prod", "STRIPE=1\n"),
                (".envrc", "export STRIPE_KEY=1\n"),
                ("deploy/server.key.old", "stripe\n"),
                ("config/prod.env.bak", "stripe\n"),
                ("config/secrets.yml", "stripe: x\n"),
                (".pgpass", "stripe\n"),
                ("app/secrets.rb", "Stripe.api_key = ENV['K']\n"),
            ],
        );
        let selector = Selector::new(&ModelConfig::default(), "stripe", &diff()).unwrap();
        let picked = selector.select(&root);
        let paths: Vec<(&str, &str)> = picked
            .sources
            .iter()
            .map(|s| (s.path.as_str(), s.language.as_str()))
            .collect();
        assert_eq!(
            paths,
            [
                (".github/workflows/pay.yml", "yaml"),
                ("app/pay.rb", "ruby"),
                ("app/secrets.rb", "ruby"),
                ("bin/charge", "ruby"),
                ("bin/sync", "javascript"),
                ("cmd/pay/main.go", "go"),
                ("tools/fetch.zz", "unknown"),
                ("tools/gui.pyw", "python"),
                ("web/Pay.vue", "vue"),
            ]
        );
        assert!(picked.sources.iter().any(|s| s.guessed));
        assert_eq!(selector.marker_count(), 3);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A file given through a link is measured by the file read, not by
    /// the link: a link to a large file does not pass `max_file_bytes`.
    #[cfg(unix)]
    #[test]
    fn a_linked_file_is_measured_by_the_file_it_points_at() {
        let root = temp("linked");
        let big = format!("package main\n// stripe\n{}", "// x\n".repeat(400));
        write(&root, &[("real/pay.go", big.as_str())]);
        std::os::unix::fs::symlink(root.join("real/pay.go"), root.join("pay.go")).unwrap();
        let config = ModelConfig {
            max_file_bytes: 1024,
            ..ModelConfig::default()
        };
        let selector = Selector::new(&config, "stripe", &diff()).unwrap();

        let picked = selector.select(&root.join("pay.go"));
        assert!(picked.sources.is_empty(), "{:?}", picked.sources.len());
        assert_eq!(picked.skipped.len(), 1);
        assert!(
            matches!(
                picked.skipped[0].reason,
                SkipReason::TooLarge { bytes, limit: 1024 } if Some(bytes) == u64::try_from(big.len()).ok()
            ),
            "{:?}",
            picked.skipped[0].reason
        );
        // In a walk, links are never followed: the link is not read at all.
        let walked = selector.select(&root);
        assert!(walked.sources.is_empty(), "{:?}", walked.sources);
        assert_eq!(
            walked
                .skipped
                .iter()
                .map(|s| s.path.as_str())
                .collect::<Vec<_>>(),
            ["real/pay.go"]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn config_picks_languages_extensions_and_paths() {
        let root = temp("config");
        write(
            &root,
            &[
                ("a/pay.go", "stripe\n"),
                ("a/pay.rb", "stripe\n"),
                ("a/pay.inc", "stripe\n"),
                ("b/pay.go", "stripe\n"),
                ("a/pay.py", "stripe\n"),
                ("a/pay.zu", "stripe\n"),
                ("a/pay_test.go", "stripe\n"),
            ],
        );
        let config = ModelConfig {
            languages: vec![
                "golang".into(),
                "php".into(),
                "python".into(),
                "zimbu".into(),
            ],
            include: vec!["a/**".into()],
            extensions: [("inc".to_owned(), "php".to_owned())].into(),
            language: vec![crate::config::CustomLanguage {
                id: "zimbu".into(),
                extensions: vec![".zu".into()],
                hint: Some("zimbu note".into()),
                ..Default::default()
            }],
            include_tests: true,
            ..ModelConfig::default()
        };
        let selector = Selector::new(&config, "stripe", &diff()).unwrap();
        let picked = selector.select(&root);
        let paths: Vec<(&str, &str)> = picked
            .sources
            .iter()
            .map(|s| (s.path.as_str(), s.language.as_str()))
            .collect();
        assert_eq!(
            paths,
            [
                ("a/pay.go", "go"),
                ("a/pay.inc", "php"),
                ("a/pay.py", "python"),
                ("a/pay.zu", "zimbu"),
                ("a/pay_test.go", "go"),
            ]
        );
        assert_eq!(picked.sources[3].hint.as_deref(), Some("zimbu note"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn backup_and_dotless_credential_files_are_excluded() {
        for name in [
            ".npmrc.bak",
            ".pypirc.old",
            ".netrc.bak",
            ".htpasswd.bak",
            "npmrc",
            "netrc",
            "pypirc",
            "htpasswd",
        ] {
            assert!(
                secret_name(name, None),
                "{name} must be treated as a secret file"
            );
        }
    }

    #[test]
    fn test_paths_in_many_languages() {
        for path in [
            "pkg/pay_test.go",
            "src/test/java/PayTest.java",
            "PaymentTests.cs",
            "spec/pay_spec.rb",
            "tests/test_pay.py",
            "src/pay.test.ts",
            "lib/pay_test.exs",
        ] {
            assert!(is_test_path(path), "{path}");
        }
        for path in [
            "pkg/pay.go",
            "src/Contest.java",
            "app/latest.rb",
            "attest.cs",
        ] {
            assert!(!is_test_path(path), "{path}");
        }
    }
}
