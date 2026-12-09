//! The scanner config: which languages and files the model reads, extra
//! languages and extensions, notes for the model, and limits.
//!
//! A repository keeps it in `.gitgo/scanner.toml` under a `[model]` table;
//! every field is optional:
//!
//! ```toml
//! [model]
//! languages = ["*"]                 # ids, names or aliases; "*" is every language
//! exclude_languages = ["php"]
//! kinds = ["programming", "markup", "config"]
//! unknown_files = true              # text files in languages no table names
//! parsed_languages = false          # also read TypeScript, JavaScript and Python
//! include = ["services/**"]         # globs; empty means everything
//! exclude = ["legacy/**"]
//! include_tests = false
//! terms = ["BillingClient"]         # extra words that make a file worth reading
//! max_files = 300
//! max_calls = 150
//!
//! [model.extensions]
//! inc = "php"
//!
//! [model.filenames]
//! "Fastfile.custom" = "ruby"
//!
//! [model.hints]
//! go = "Stripe calls go through internal/billing.Client."
//!
//! [[model.language]]
//! id = "zimbu"
//! name = "Zimbu"
//! extensions = ["zu"]
//! hint = "HTTP calls use the fetch builtin."
//! ```
//!
//! Secret files (`.env`, keys, certificates, credential files) are never
//! read, whatever the config says.
//!
//! The repository's own file ([`ScannerConfig::for_repo`]) may lower the
//! limits but not raise them past the defaults, since whoever runs the scan
//! pays for the calls; a file the operator names ([`ScannerConfig::load`])
//! may raise them up to the hard ceilings.

use std::collections::BTreeMap;
use std::path::Path;

use gitgo_core::languages::LanguageKind;
use serde::{Deserialize, Serialize};

/// Where a repository keeps its scanner config, relative to its root.
pub const CONFIG_PATH: &str = ".gitgo/scanner.toml";

/// Largest config file read. A real one is a few hundred bytes.
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;

/// Hard ceilings, whatever a config asks for.
pub const MAX_FILES_LIMIT: usize = 5_000;
pub const MAX_CALLS_LIMIT: usize = 2_000;
pub const MAX_FILE_BYTES_LIMIT: u64 = 2 * 1024 * 1024;
pub const MAX_CONCURRENCY: usize = 16;
pub const MAX_CHANGES_LIMIT: usize = 1_000;

/// The whole config file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScannerConfig {
    pub model: ModelConfig,
    /// Limits the repository's own file asked to raise and that were kept
    /// at the defaults ([`Self::for_repo`]). Not part of the file.
    #[serde(skip)]
    pub held_back: Vec<&'static str>,
}

/// The `[model]` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent switches of a config file"
)]
pub struct ModelConfig {
    /// `false` turns the model-backed scan off for this repository.
    pub enabled: bool,
    /// Languages to read, by id, name or alias. `"*"` (the default) reads
    /// every language.
    pub languages: Vec<String>,
    pub exclude_languages: Vec<String>,
    /// Kinds of file to read. Default: programming, markup and config.
    /// `secret` is ignored.
    pub kinds: Vec<LanguageKind>,
    /// Read text files whose language no table names, and let the model say
    /// what it is.
    pub unknown_files: bool,
    /// Also read TypeScript, JavaScript and Python, which the syntax-tree
    /// scanner already covers.
    pub parsed_languages: bool,
    /// Globs over repository-relative paths. Empty: every file.
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub include_tests: bool,
    /// Extra words (wrapper names, internal client names) that make a file
    /// worth sending, on top of the vendor and the changed endpoints.
    pub terms: Vec<String>,
    /// Extension (without the dot) to language.
    pub extensions: BTreeMap<String, String>,
    /// Whole file name to language.
    pub filenames: BTreeMap<String, String>,
    /// Language to a note the model reads with each file in it.
    pub hints: BTreeMap<String, String>,
    /// Languages to add or redefine.
    pub language: Vec<CustomLanguage>,
    pub max_files: usize,
    pub max_file_bytes: u64,
    /// Model calls per scan, retries included.
    pub max_calls: usize,
    /// Lines per model call; longer files are read in overlapping parts.
    pub chunk_lines: usize,
    pub concurrency: usize,
    /// Changes listed to the model, breaking first.
    pub max_changes: usize,
    /// Also list changes of `info` severity.
    pub info_changes: bool,
}

impl Default for ModelConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            languages: vec!["*".to_owned()],
            exclude_languages: Vec::new(),
            kinds: vec![
                LanguageKind::Programming,
                LanguageKind::Markup,
                LanguageKind::Config,
            ],
            unknown_files: true,
            parsed_languages: false,
            include: Vec::new(),
            exclude: Vec::new(),
            include_tests: false,
            terms: Vec::new(),
            extensions: BTreeMap::new(),
            filenames: BTreeMap::new(),
            hints: BTreeMap::new(),
            language: Vec::new(),
            max_files: 300,
            max_file_bytes: 1024 * 1024,
            max_calls: 150,
            chunk_lines: 400,
            concurrency: 4,
            max_changes: 300,
            info_changes: false,
        }
    }
}

/// A language the config adds, or redefines when `id` is in the table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CustomLanguage {
    pub id: String,
    pub name: Option<String>,
    pub kind: Option<LanguageKind>,
    pub extensions: Vec<String>,
    pub filenames: Vec<String>,
    /// A note the model reads with each file in this language.
    pub hint: Option<String>,
}

/// A config that could not be read or used.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("could not read {path}: {message}")]
    Read { path: String, message: String },
    #[error("{path}: {message}")]
    Parse { path: String, message: String },
    #[error("{0}")]
    Invalid(String),
}

impl ScannerConfig {
    /// Parses TOML text. `path` names the source in errors.
    pub fn parse(text: &str, path: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(text).map_err(|e| ConfigError::Parse {
            path: path.to_owned(),
            message: e.message().to_owned(),
        })?;
        config.model.validate()?;
        Ok(config)
    }

    /// Reads `path`, at most [`MAX_CONFIG_BYTES`].
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        use std::io::Read as _;
        let shown = path.display().to_string();
        let read_error = |message: String| ConfigError::Read {
            path: shown.clone(),
            message,
        };
        let file = std::fs::File::open(path).map_err(|e| read_error(e.to_string()))?;
        let mut bytes = Vec::new();
        let cap = u64::try_from(MAX_CONFIG_BYTES).unwrap_or(u64::MAX);
        file.take(cap.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| read_error(e.to_string()))?;
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(read_error(format!(
                "the file is larger than {MAX_CONFIG_BYTES} bytes"
            )));
        }
        let text =
            String::from_utf8(bytes).map_err(|_| read_error("the file is not UTF-8".to_owned()))?;
        Self::parse(&text, &shown)
    }

    /// The repository's own config (`<root>/.gitgo/scanner.toml`) when it has
    /// one, else the defaults. Limits it raises past the defaults (and a
    /// smaller `chunk_lines`, which means more calls) are kept at the
    /// defaults and named in [`Self::held_back`].
    ///
    /// The file is read only as a regular file inside the repository: when
    /// `.gitgo` or the file is a symbolic link, this is an error, since the
    /// link could reach any file on the machine.
    pub fn for_repo(root: &Path) -> Result<Self, ConfigError> {
        let mut path = root.to_path_buf();
        for component in Path::new(CONFIG_PATH).components() {
            path.push(component);
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                return Ok(Self::default());
            };
            if meta.file_type().is_symlink() {
                return Err(ConfigError::Read {
                    path: CONFIG_PATH.to_owned(),
                    message: format!(
                        "{} is a symbolic link; GitGo reads only a regular file in the repository",
                        path.strip_prefix(root).unwrap_or(&path).display()
                    ),
                });
            }
            if path.ends_with(CONFIG_PATH) && !meta.is_file() {
                return Ok(Self::default());
            }
        }
        let mut config = Self::load(&path)?;
        config.hold_back();
        Ok(config)
    }

    /// Lowers every limit this config raises past the defaults.
    fn hold_back(&mut self) {
        let defaults = ModelConfig::default();
        let model = &mut self.model;
        let mut held = Vec::new();
        if model.max_files > defaults.max_files {
            model.max_files = defaults.max_files;
            held.push("max_files");
        }
        if model.max_file_bytes > defaults.max_file_bytes {
            model.max_file_bytes = defaults.max_file_bytes;
            held.push("max_file_bytes");
        }
        if model.max_calls > defaults.max_calls {
            model.max_calls = defaults.max_calls;
            held.push("max_calls");
        }
        if model.chunk_lines < defaults.chunk_lines {
            model.chunk_lines = defaults.chunk_lines;
            held.push("chunk_lines");
        }
        if model.concurrency > defaults.concurrency {
            model.concurrency = defaults.concurrency;
            held.push("concurrency");
        }
        if model.max_changes > defaults.max_changes {
            model.max_changes = defaults.max_changes;
            held.push("max_changes");
        }
        self.held_back = held;
    }
}

impl ModelConfig {
    /// Checks names, globs and limits. Limits above the hard ceilings are
    /// lowered by [`Self::limits`], not rejected.
    pub fn validate(&self) -> Result<(), ConfigError> {
        for glob in self.include.iter().chain(&self.exclude) {
            globset::Glob::new(glob)
                .map_err(|e| ConfigError::Invalid(format!("glob {glob:?}: {e}")))?;
        }
        for custom in &self.language {
            if gitgo_core::LangId::new(&custom.id).is_none() {
                return Err(ConfigError::Invalid(format!(
                    "[[model.language]] id {:?} is not a usable language name",
                    custom.id
                )));
            }
        }
        for (key, name) in self.extensions.iter().chain(&self.filenames) {
            if key.trim().is_empty() || gitgo_core::LangId::new(name).is_none() {
                return Err(ConfigError::Invalid(format!(
                    "{key:?} = {name:?} does not name a language"
                )));
            }
        }
        if self.chunk_lines == 0 || self.concurrency == 0 {
            return Err(ConfigError::Invalid(
                "chunk_lines and concurrency must be at least 1".to_owned(),
            ));
        }
        Ok(())
    }

    /// The limits in force: each one lowered to its hard ceiling.
    pub fn limits(&self) -> Limits {
        Limits {
            max_files: self.max_files.min(MAX_FILES_LIMIT),
            max_file_bytes: self.max_file_bytes.min(MAX_FILE_BYTES_LIMIT),
            max_calls: self.max_calls.min(MAX_CALLS_LIMIT),
            chunk_lines: self.chunk_lines.clamp(40, 2_000),
            concurrency: self.concurrency.clamp(1, MAX_CONCURRENCY),
            max_changes: self.max_changes.clamp(1, MAX_CHANGES_LIMIT),
        }
    }
}

/// [`ModelConfig`] limits after the hard ceilings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_calls: usize,
    pub chunk_lines: usize,
    pub concurrency: usize,
    pub max_changes: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_full_configs_parse() {
        assert_eq!(
            ScannerConfig::parse("", "x").unwrap(),
            ScannerConfig::default()
        );
        let config = ScannerConfig::parse(
            r#"
[model]
languages = ["go", "Ruby", "C#"]
kinds = ["programming", "data"]
unknown_files = false
include = ["services/**"]
terms = ["BillingClient"]
max_calls = 99999

[model.extensions]
inc = "php"

[model.hints]
go = "Calls go through internal/billing."

[[model.language]]
id = "zimbu"
name = "Zimbu"
extensions = ["zu"]
"#,
            "scanner.toml",
        )
        .unwrap();
        assert_eq!(config.model.languages.len(), 3);
        assert_eq!(
            config.model.kinds,
            [LanguageKind::Programming, LanguageKind::Data]
        );
        assert_eq!(config.model.limits().max_calls, MAX_CALLS_LIMIT);
        assert_eq!(config.model.language[0].extensions, ["zu"]);
    }

    /// A fresh directory under the system temp directory.
    fn temp_repo(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-llmscan-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(dir.join(".gitgo")).unwrap();
        dir
    }

    #[test]
    fn a_repository_config_cannot_raise_limits() {
        let defaults = ModelConfig::default().limits();
        let repo = temp_repo("raise");
        let text = "[model]\nmax_calls = 2000\nconcurrency = 16\nmax_files = 5000\n\
                    max_file_bytes = 2097152\nmax_changes = 1000\nchunk_lines = 40\n";
        std::fs::write(repo.join(CONFIG_PATH), text).unwrap();
        let config = ScannerConfig::for_repo(&repo).unwrap();
        assert_eq!(config.model.limits(), defaults);
        assert_eq!(
            config.held_back,
            [
                "max_files",
                "max_file_bytes",
                "max_calls",
                "chunk_lines",
                "concurrency",
                "max_changes"
            ]
        );

        // Lower limits are kept.
        let text = "[model]\nmax_calls = 20\nconcurrency = 2\nchunk_lines = 800\n";
        std::fs::write(repo.join(CONFIG_PATH), text).unwrap();
        let config = ScannerConfig::for_repo(&repo).unwrap();
        let limits = config.model.limits();
        assert_eq!(
            (limits.max_calls, limits.concurrency, limits.chunk_lines),
            (20, 2, 800)
        );
        assert!(config.held_back.is_empty(), "{:?}", config.held_back);

        // A file the operator names still reaches the hard ceilings.
        let path = repo.join("operator.toml");
        std::fs::write(&path, "[model]\nmax_calls = 99999\nconcurrency = 16\n").unwrap();
        let config = ScannerConfig::load(&path).unwrap();
        let limits = config.model.limits();
        assert_eq!(
            (limits.max_calls, limits.concurrency),
            (MAX_CALLS_LIMIT, MAX_CONCURRENCY)
        );
        assert!(config.held_back.is_empty(), "{:?}", config.held_back);
        let _ = std::fs::remove_dir_all(&repo);
    }

    /// The repository's config is read only as a regular file inside
    /// the repository, and only up to a size cap.
    #[cfg(unix)]
    #[test]
    fn a_repository_config_through_a_link_or_too_large_is_refused() {
        let repo = temp_repo("link");
        let outside = repo.join("outside.toml");
        std::fs::write(&outside, "[model]\nmax_calls = 20\n").unwrap();
        std::os::unix::fs::symlink(&outside, repo.join(CONFIG_PATH)).unwrap();
        let err = ScannerConfig::for_repo(&repo).unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");

        // `.gitgo` itself a link to a directory elsewhere.
        let elsewhere = repo.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("scanner.toml"), "[model]\nmax_calls = 20\n").unwrap();
        std::fs::remove_file(repo.join(CONFIG_PATH)).unwrap();
        std::fs::remove_dir(repo.join(".gitgo")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, repo.join(".gitgo")).unwrap();
        let err = ScannerConfig::for_repo(&repo).unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");

        // A regular file over the cap, here and through `load`.
        std::fs::remove_file(repo.join(".gitgo")).unwrap();
        std::fs::create_dir_all(repo.join(".gitgo")).unwrap();
        let big = format!(
            "# {}\n[model]\nmax_calls = 20\n",
            "x".repeat(MAX_CONFIG_BYTES)
        );
        std::fs::write(repo.join(CONFIG_PATH), &big).unwrap();
        let err = ScannerConfig::for_repo(&repo).unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
        let err = ScannerConfig::load(&repo.join(CONFIG_PATH)).unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");

        // A regular file under the cap is read; no file means the defaults.
        std::fs::write(repo.join(CONFIG_PATH), "[model]\nmax_calls = 20\n").unwrap();
        assert_eq!(
            ScannerConfig::for_repo(&repo)
                .unwrap()
                .model
                .limits()
                .max_calls,
            20
        );
        std::fs::remove_file(repo.join(CONFIG_PATH)).unwrap();
        assert_eq!(
            ScannerConfig::for_repo(&repo).unwrap(),
            ScannerConfig::default()
        );
        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn mistakes_are_reported() {
        let err = ScannerConfig::parse("[model]\nlanguagez = []\n", "s.toml").unwrap_err();
        assert!(err.to_string().contains("languagez"), "{err}");
        let err = ScannerConfig::parse("[model]\ninclude = [\"a/[\"]\n", "s.toml").unwrap_err();
        assert!(err.to_string().contains("glob"), "{err}");
        let err = ScannerConfig::parse("[model]\nkinds = [\"code\"]\n", "s.toml").unwrap_err();
        assert!(err.to_string().contains("s.toml"), "{err}");
        let err = ScannerConfig::parse("[model.extensions]\nx = \"\"\n", "s.toml").unwrap_err();
        assert!(err.to_string().contains("does not name"), "{err}");
    }
}
