//! Model-backed code scanning for every programming language.
//!
//! The syntax-tree scanner (`gitgo-ast`) traces SDK calls in TypeScript,
//! JavaScript and Python. This crate covers every other language, and files
//! whose language no table names: it walks the repository, keeps the files
//! that mention the vendor or a changed endpoint, and asks a model, part by
//! part, which lines a [`SpecDiff`](gitgo_core::SpecDiff)'s changes reach.
//! Each answer is checked before it becomes an
//! [`Impact`](gitgo_core::Impact): the cited lines must lie inside the part
//! the model read and contain words of the change it names, and the
//! certainty the model claims is lowered to what those lines show.
//!
//! What it reads is set by a [`ScannerConfig`] (a repository's
//! `.gitgo/scanner.toml`): languages, kinds of file, globs, extra extensions
//! and languages, notes for the model, and limits on files and calls. Keys,
//! certificates and environment files are never read, and secrets in the
//! text that is sent are masked first.
//!
//! The model is any [`ScanModel`]: the `gitgo` CLI brings one over `curl`;
//! other callers can bring their own.

mod answer;
pub mod config;
mod model;
mod prompt;
mod redact;
mod scan;
mod select;

pub use answer::MAX_SITE_LINES;
pub use config::{CONFIG_PATH, ConfigError, CustomLanguage, Limits, ModelConfig, ScannerConfig};
pub use model::{BoxFuture, ModelAnswer, ModelError, ModelRequest, ScanModel, TokenUsage, Turn};
pub use redact::{MASK, redact};
pub use scan::{
    FileError, ModelFinding, ModelScan, ModelScanReport, scan_repo, scan_selection, select,
};
pub use select::{Selection, SkipReason, Skipped, Source, is_test_path, vendor_from_title};
