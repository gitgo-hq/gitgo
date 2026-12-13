//! Version changes in the files a pull request touches.
//!
//! Give [`detect`] each candidate file ([`is_candidate`]) with its content
//! on the base and head side. It reports SDK version changes found in
//! manifests and lockfiles ([`SdkChange`]) and API versions pinned in code
//! that changed ([`PinChange`]). Every finding carries the head-side line
//! (one-based) to point a reviewer at.

mod cargo;
mod npm;
pub(crate) mod pins;
mod python;

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;

use crate::vendor::{Ecosystem, Sdk, Vendor};
use crate::version::SdkVersion;

pub use pins::{Pin, null_api_version_lines, pins_in};

/// One file of the pull request. `None` on a side where the file does not
/// exist (added or deleted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    pub path: String,
    pub base: Option<String>,
    pub head: Option<String>,
}

/// What kind of file a version came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// A requirement as written (`package.json`, `requirements.txt`,
    /// `pyproject.toml`): may be a range.
    Manifest,
    /// The version installed (`package-lock.json`, `pnpm-lock.yaml`,
    /// `yarn.lock`, `poetry.lock`, `uv.lock`).
    Lockfile,
}

/// An SDK whose version differs between base and head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SdkChange {
    pub sdk: Sdk,
    pub vendor: Vendor,
    pub package: String,
    pub path: String,
    pub source: SourceKind,
    /// Head-side line, one-based; on a removal, the base-side line.
    pub line: Option<u32>,
    /// As written: a version from a lockfile, a requirement from a manifest.
    pub from: Option<String>,
    pub to: Option<String>,
    /// The version itself, or the lowest one a requirement allows.
    pub from_version: Option<SdkVersion>,
    pub to_version: Option<SdkVersion>,
}

impl SdkChange {
    /// Both sides name a version and they differ.
    pub fn is_upgrade_or_downgrade(&self) -> bool {
        matches!((self.from_version, self.to_version), (Some(a), Some(b)) if a != b)
    }
}

/// API versions pinned in the pull request's code files that differ
/// between base and head, for one vendor and one ecosystem's code. A pin
/// moved to another file is no change; a pin removed is a change to `to`
/// empty (the SDK's default from then on).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PinChange {
    pub vendor: Vendor,
    /// Python code pins the Python SDK's version, other code the npm SDK's.
    pub ecosystem: Ecosystem,
    /// The file with the first new value; on a removal, the first file that
    /// held a removed one.
    pub path: String,
    /// The first head-side line holding a new value, one-based; on a
    /// removal, the first base-side line that held one.
    pub line: Option<u32>,
    /// Distinct values, sorted.
    pub from: Vec<String>,
    pub to: Vec<String>,
    /// Additional files in the pull request that carry the same pin change
    /// (besides [`Self::path`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also_in: Vec<String>,
}

/// A code site on the head side that explicitly sets `apiVersion: null`
/// (or `null as any`), causing wire requests to use the vendor account default
/// while SDK types and methods follow the installed SDK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NullApiVersion {
    pub vendor: Vendor,
    pub ecosystem: Ecosystem,
    pub path: String,
    /// One-based line number.
    pub line: u32,
    /// Whether this `apiVersion: null` override was newly introduced (or
    /// increased in count) relative to `base`.
    pub introduced: bool,
}

/// Everything [`detect`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Detection {
    pub sdk_changes: Vec<SdkChange>,
    pub pin_changes: Vec<PinChange>,
    /// Code locations explicitly overriding `apiVersion` to `null` / `null as any`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub null_api_versions: Vec<NullApiVersion>,
    /// Files that looked relevant but could not be read, with the reason.
    pub unreadable: Vec<(String, String)>,
}

impl Detection {
    pub fn is_empty(&self) -> bool {
        self.sdk_changes.is_empty()
            && self.pin_changes.is_empty()
            && !self.null_api_versions.iter().any(|n| n.introduced)
    }
}

/// The kind of file at `path`, from its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileKind {
    PackageJson,
    NpmLock,
    PnpmLock,
    YarnLock,
    Requirements,
    Pyproject,
    PyLock,
    CargoToml,
    CargoLock,
    Code,
}

fn kind_of(path: &str) -> Option<FileKind> {
    let path = path.trim_start_matches("./");
    if path.split('/').any(|segment| {
        matches!(
            segment,
            "node_modules" | ".venv" | "venv" | "site-packages" | "target"
        )
    }) {
        return None;
    }
    let mut segments = path.rsplit('/');
    let name = segments.next().unwrap_or(path);
    // pip-tools keeps its inputs as `requirements/base.in` and friends.
    let in_requirements_dir = segments.next() == Some("requirements");
    let kind = match name {
        "package.json" => FileKind::PackageJson,
        "package-lock.json" | "npm-shrinkwrap.json" => FileKind::NpmLock,
        "pnpm-lock.yaml" => FileKind::PnpmLock,
        "yarn.lock" => FileKind::YarnLock,
        "pyproject.toml" => FileKind::Pyproject,
        "poetry.lock" | "uv.lock" => FileKind::PyLock,
        "Cargo.toml" => FileKind::CargoToml,
        "Cargo.lock" => FileKind::CargoLock,
        _ if (name.starts_with("requirements") || in_requirements_dir)
            && Path::new(name)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("txt") || e.eq_ignore_ascii_case("in")) =>
        {
            FileKind::Requirements
        }
        _ if gitgo_core::Language::from_path(path).is_some() => FileKind::Code,
        _ => return None,
    };
    Some(kind)
}

/// Whether a pull request file at `path` can hold an SDK version or a
/// pinned API version, so callers fetch only those.
pub fn is_candidate(path: &str) -> bool {
    kind_of(path).is_some()
}

/// A tracked package's version in one file, with its one-based line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Found {
    pub(crate) raw: String,
    pub(crate) line: Option<u32>,
}

type Versions = BTreeMap<String, Found>;

/// Version changes across `changes`. Files whose kind is not known are
/// ignored; files that do not parse are listed in [`Detection::unreadable`].
pub fn detect(changes: &[FileChange]) -> Detection {
    let mut out = Detection::default();
    let mut code = Vec::new();
    for change in changes {
        let Some(kind) = kind_of(&change.path) else {
            continue;
        };
        if kind == FileKind::Code {
            code.push(change);
            continue;
        }
        let read = |text: Option<&str>| -> Result<Versions, String> {
            text.map_or_else(|| Ok(Versions::new()), |t| versions_in(kind, t))
        };
        match (read(change.base.as_deref()), read(change.head.as_deref())) {
            (Ok(base), Ok(head)) => {
                out.sdk_changes
                    .extend(compare(kind, &change.path, &base, &head));
            }
            (Err(e), _) | (_, Err(e)) => out.unreadable.push((change.path.clone(), e)),
        }
    }
    out.pin_changes = pins::changes(&code);
    out.null_api_versions = pins::null_overrides(&code);
    out
}

/// The version changes upgrading every tracked SDK in `files` (path and
/// text, as one commit has them) to its newest release GitGo knows
/// ([`crate::tables::newest_release`]) would make: the first check of a
/// repository, which has no pull request to compare. An SDK already there,
/// or with no known newest release (Shopify's), is no change. Code files
/// keep their pinned API versions, so there are no pin changes.
pub fn upgrades(files: &[(String, String)]) -> Detection {
    let mut out = Detection::default();
    for (path, text) in files {
        let Some(kind) = kind_of(path) else { continue };
        if kind == FileKind::Code {
            continue;
        }
        let current = match versions_in(kind, text) {
            Ok(found) => found,
            Err(e) => {
                out.unreadable.push((path.clone(), e));
                continue;
            }
        };
        let source = source_of(kind);
        let newest: Versions = current
            .iter()
            .map(|(name, found)| {
                let newer = Sdk::for_package(ecosystem_of(kind), name)
                    .and_then(crate::tables::newest_release)
                    .filter(|newest| {
                        let now = match source {
                            SourceKind::Lockfile => SdkVersion::parse(&found.raw),
                            SourceKind::Manifest => SdkVersion::floor_of(&found.raw),
                        };
                        now.is_some_and(|now| now < *newest)
                    });
                let raw = newer.map_or_else(|| found.raw.clone(), |v| v.to_string());
                (
                    name.clone(),
                    Found {
                        raw,
                        line: found.line,
                    },
                )
            })
            .collect();
        out.sdk_changes
            .extend(compare(kind, path, &current, &newest));
    }
    out
}

fn versions_in(kind: FileKind, text: &str) -> Result<Versions, String> {
    match kind {
        FileKind::PackageJson => npm::package_json(text),
        FileKind::NpmLock => npm::package_lock(text),
        FileKind::PnpmLock => npm::pnpm_lock(text),
        FileKind::YarnLock => Ok(npm::yarn_lock(text)),
        FileKind::Requirements => Ok(python::requirements(text)),
        FileKind::Pyproject => Ok(python::pyproject(text)),
        FileKind::PyLock => Ok(python::lock(text)),
        FileKind::CargoToml => cargo::cargo_toml(text),
        FileKind::CargoLock => cargo::cargo_lock(text),
        FileKind::Code => Ok(Versions::new()),
    }
}

fn ecosystem_of(kind: FileKind) -> Ecosystem {
    match kind {
        FileKind::PackageJson | FileKind::NpmLock | FileKind::PnpmLock | FileKind::YarnLock => {
            Ecosystem::Npm
        }
        FileKind::Requirements | FileKind::Pyproject | FileKind::PyLock | FileKind::Code => {
            Ecosystem::PyPi
        }
        FileKind::CargoToml | FileKind::CargoLock => Ecosystem::Cargo,
    }
}

fn source_of(kind: FileKind) -> SourceKind {
    match kind {
        FileKind::PackageJson
        | FileKind::Requirements
        | FileKind::Pyproject
        | FileKind::CargoToml => SourceKind::Manifest,
        _ => SourceKind::Lockfile,
    }
}

fn compare(kind: FileKind, path: &str, base: &Versions, head: &Versions) -> Vec<SdkChange> {
    let ecosystem = ecosystem_of(kind);
    let source = source_of(kind);
    let parse = |raw: &str| match source {
        SourceKind::Lockfile => SdkVersion::parse(raw),
        SourceKind::Manifest => SdkVersion::floor_of(raw),
    };
    let mut names: Vec<&String> = base.keys().chain(head.keys()).collect();
    names.sort();
    names.dedup();
    names
        .into_iter()
        .filter_map(|name| {
            let sdk = Sdk::for_package(ecosystem, name)?;
            let (old, new) = (base.get(name), head.get(name));
            if old.map(|f| &f.raw) == new.map(|f| &f.raw) {
                return None;
            }
            Some(SdkChange {
                sdk,
                vendor: sdk.vendor(),
                package: name.clone(),
                path: path.to_owned(),
                source,
                line: new.or(old).and_then(|f| f.line),
                from: old.map(|f| f.raw.clone()),
                to: new.map(|f| f.raw.clone()),
                from_version: old.and_then(|f| parse(&f.raw)),
                to_version: new.and_then(|f| parse(&f.raw)),
            })
        })
        .collect()
}

/// The one-based number of the first line containing `needle`.
pub(crate) fn line_of(text: &str, needle: &str) -> Option<u32> {
    text.lines()
        .position(|l| l.contains(needle))
        .and_then(|i| u32::try_from(i + 1).ok())
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;

    use super::*;

    #[test]
    fn candidates() {
        for yes in [
            "package.json",
            "apps/web/package.json",
            "pnpm-lock.yaml",
            "yarn.lock",
            "requirements.txt",
            "requirements-dev.txt",
            "requirements/base.in",
            "pyproject.toml",
            "poetry.lock",
            "uv.lock",
            "Cargo.toml",
            "Cargo.lock",
            "src/pay.ts",
            "app/billing.py",
        ] {
            assert!(is_candidate(yes), "{yes}");
        }
        for no in [
            "README.md",
            "node_modules/stripe/package.json",
            "target/debug/Cargo.toml",
            ".venv/lib/x.py",
            "docs/requirements.md",
            "docs/notes.txt",
        ] {
            assert!(!is_candidate(no), "{no}");
        }
    }

    #[test]
    fn unchanged_and_untracked_packages_are_ignored() {
        let base = r#"{"dependencies": {"stripe": "^16.0.0", "react": "^18.0.0"}}"#;
        let head = r#"{"dependencies": {"stripe": "^16.0.0", "react": "^19.0.0"}}"#;
        let found = detect(&[FileChange {
            path: "package.json".into(),
            base: Some(base.into()),
            head: Some(head.into()),
        }]);
        assert!(found.is_empty(), "{found:?}");
    }

    /// A repository's first check: each tracked SDK moves from what the
    /// commit has to the newest release GitGo knows; one already there, an
    /// untracked package and Shopify's SDK (no known newest) do not.
    #[test]
    fn upgrades_move_each_sdk_to_its_newest_release() {
        let newest = crate::tables::newest_release(Sdk::StripeNode).unwrap();
        let python = crate::tables::newest_release(Sdk::StripePython).unwrap();
        let found = upgrades(&[
            (
                "package.json".into(),
                r#"{"dependencies": {"stripe": "^14.0.0", "react": "^18.0.0"}}"#.into(),
            ),
            (
                "requirements.txt".into(),
                "stripe==7.0.0\nShopifyAPI==12.6.0\n".into(),
            ),
            (
                "apps/new/package.json".into(),
                format!(r#"{{"dependencies": {{"stripe": "^{newest}"}}}}"#),
            ),
            (
                "src/pay.ts".into(),
                "const s = new Stripe(k, { apiVersion: '2023-10-16' });".into(),
            ),
        ]);
        assert!(
            found.pin_changes.is_empty() && found.unreadable.is_empty(),
            "{found:?}"
        );
        let moves: Vec<_> = found
            .sdk_changes
            .iter()
            .map(|c| {
                (
                    c.path.as_str(),
                    c.package.as_str(),
                    c.from.as_deref(),
                    c.to_version,
                )
            })
            .collect();
        assert_eq!(
            moves,
            [
                ("package.json", "stripe", Some("^14.0.0"), Some(newest)),
                ("requirements.txt", "stripe", Some("==7.0.0"), Some(python)),
            ]
        );
        assert_eq!(
            found.sdk_changes[0].from_version,
            Some(SdkVersion::new(14, 0, 0))
        );
    }

    #[test]
    fn unparseable_files_are_reported_not_fatal() {
        let found = detect(&[FileChange {
            path: "package.json".into(),
            base: Some("{".into()),
            head: Some("{}".into()),
        }]);
        assert!(found.is_empty());
        assert_eq!(found.unreadable.len(), 1);
        assert_eq!(found.unreadable[0].0, "package.json");
    }
}
